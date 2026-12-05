//! Release package: `cargo xtask dist` assembles and archives it, `cargo xtask smoke-dist`
//! unpacks an archive elsewhere and checks that it runs.
//!
//! ```text
//! voter-stark-<version>-<linux|windows>-x64/
//!   start.sh | start.cmd    starts the web test bench on http://127.0.0.1:3000
//!   README.txt
//!   bin/                    aggregator, verify-election, voter-stark (CLI)
//!   web/                    Next standalone server (server.js, .next/static, public/)
//! ```

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::runner::{Outcome, cargo_version, exe, root};
use crate::tasks::Values;

fn os_name() -> &'static str {
    if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" }
}

fn archive_ext() -> &'static str {
    if cfg!(windows) { "zip" } else { "tar.gz" }
}

fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        a => a,
    }
}

/// `voter-stark-<version>-<os>-<arch><suffix>`, the suffix naming a non-default CPU build (cpu.rs).
pub fn package_name(version: &str, suffix: &str) -> String {
    format!("voter-stark-{version}-{}-{}{suffix}", os_name(), arch())
}

fn io<T>(r: std::io::Result<T>, what: impl std::fmt::Display) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

/// Next's optional image-optimization dependencies: sharp + its prebuilt libvips (LGPL-3.0), and
/// since Next 16.5 `@next/safe-image-optimization` (declared MIT, but its worker binary bundles
/// the MPL-2.0 `avif-parse`). The app has no next/image and `images.unoptimized` is set, so they
/// are never loaded; Next's server trace still lists sharp, so the package leaves these folders of
/// `web/node_modules` out. The per-platform packages are listed by name (exact paths only).
pub const LEFT_OUT: &[&str] = &[
    "node_modules/sharp",
    "node_modules/@img",
    "node_modules/@next/safe-image-optimization",
    "node_modules/@next/safe-image-optimization-darwin-arm64",
    "node_modules/@next/safe-image-optimization-darwin-x64",
    "node_modules/@next/safe-image-optimization-freebsd-wasm",
    "node_modules/@next/safe-image-optimization-linux-arm64-gnu",
    "node_modules/@next/safe-image-optimization-linux-arm64-musl",
    "node_modules/@next/safe-image-optimization-linux-riscv64-gnu",
    "node_modules/@next/safe-image-optimization-linux-x64-gnu",
    "node_modules/@next/safe-image-optimization-linux-x64-musl",
    "node_modules/@next/safe-image-optimization-webcontainers-wasm",
    "node_modules/@next/safe-image-optimization-win32-arm64-msvc",
    "node_modules/@next/safe-image-optimization-win32-x64-msvc",
];

/// Copies a folder recursively (symlinks are followed: the copy holds plain files).
fn copy_dir(from: &Path, to: &Path) -> Result<u64, String> {
    copy_dir_except(from, to, &[])
}

/// Like `copy_dir`, without the given subfolders (paths relative to `from`).
fn copy_dir_except(from: &Path, to: &Path, skip: &[PathBuf]) -> Result<u64, String> {
    io(std::fs::create_dir_all(to), to.display())?;
    let mut n = 0;
    for e in io(std::fs::read_dir(from), from.display())? {
        let e = io(e, from.display())?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if skip.contains(&src) {
            continue;
        }
        if io(std::fs::metadata(&src), src.display())?.is_dir() {
            n += copy_dir_except(&src, &dst, skip)?;
        } else {
            io(std::fs::copy(&src, &dst), src.display())?;
            n += 1;
        }
    }
    Ok(n)
}

fn sha256_file(p: &Path) -> Result<String, String> {
    let mut f = io(std::fs::File::open(p), p.display())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = io(f.read(&mut buf), p.display())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

// ---------------------------------------------------------------- bundled Node.js

/// The Node.js build that goes into the package: version from `.nvmrc`, official archive from
/// nodejs.org, SHA-256 pinned in `xtask/node-sha256.txt` (update both with `cargo xtask bump-node`).
pub struct NodeDist {
    pub version: String,
    /// `node-v24.23.0-linux-x64`
    pub stem: String,
    /// `node-v24.23.0-linux-x64.tar.xz`
    pub file: String,
}

pub const NODE_HASHES: &str = "xtask/node-sha256.txt";

impl NodeDist {
    pub fn pinned_version() -> Result<String, String> {
        let v = io(std::fs::read_to_string(root().join(".nvmrc")), ".nvmrc")?.trim().trim_start_matches('v').to_string();
        if crate::tasks::is_version(&v) { Ok(v) } else { Err(format!(".nvmrc: `{v}` is not a version")) }
    }

    pub fn here() -> Result<Self, String> {
        let version = Self::pinned_version()?;
        let (platform, ext) = match (os_name(), arch()) {
            ("linux", a) => (format!("linux-{a}"), "tar.xz"),
            ("windows", a) => (format!("win-{a}"), "zip"),
            (o, a) => return Err(format!("no bundled Node.js for {o}-{a}")),
        };
        let stem = format!("node-v{version}-{platform}");
        let file = format!("{stem}.{ext}");
        Ok(Self { version, stem, file })
    }

    pub fn url(&self) -> String {
        format!("https://nodejs.org/dist/v{}/{}", self.version, self.file)
    }

    /// The pinned SHA-256 of this archive.
    fn pinned_sha256(&self) -> Result<String, String> {
        let text = io(std::fs::read_to_string(root().join(NODE_HASHES)), NODE_HASHES)?;
        text.lines()
            .find_map(|l| l.split_once("  ").filter(|(_, f)| f.trim() == self.file).map(|(h, _)| h.trim().to_string()))
            .ok_or_else(|| format!("{NODE_HASHES} has no hash for {} (.nvmrc and {NODE_HASHES} disagree: run `cargo xtask bump-node {}`)", self.file, self.version))
    }

    fn cache() -> PathBuf {
        root().join("dist/.cache")
    }

    /// Where `node` and `LICENSE` are unpacked: `dist/.cache/<stem>/`.
    pub fn unpacked(&self) -> PathBuf {
        Self::cache().join(&self.stem)
    }
}

/// Downloads the pinned Node.js (once; kept in `dist/.cache/`), checks its SHA-256 and unpacks
/// `node` and `LICENSE`.
pub fn fetch_node(_: &Values) -> Result<Outcome, String> {
    let n = NodeDist::here()?;
    let want = n.pinned_sha256()?;
    let cache = NodeDist::cache();
    io(std::fs::create_dir_all(&cache), cache.display())?;
    let archive = cache.join(&n.file);
    if archive.exists() {
        println!("cached: dist/.cache/{}", n.file);
    } else {
        println!("$ curl -fsSL -o dist/.cache/{} {}", n.file, n.url());
        let part = cache.join(format!("{}.part", n.file));
        let s = io(Command::new("curl").args(["-fsSL", "--retry", "3", "-o"]).arg(&part).arg(n.url()).status(), "curl")?;
        if !s.success() {
            let _ = std::fs::remove_file(&part);
            return Err(format!("downloading {} failed", n.url()));
        }
        io(std::fs::rename(&part, &archive), archive.display())?;
    }
    let got = sha256_file(&archive)?;
    if got != want {
        let _ = std::fs::remove_file(&archive);
        return Err(format!("SHA-256 mismatch for {}: got {got}, {NODE_HASHES} pins {want} (the download was deleted)", n.file));
    }
    println!("ok: SHA-256 of {} matches {NODE_HASHES}", n.file);

    let out = n.unpacked();
    let _ = std::fs::remove_dir_all(&out);
    let tmp = cache.join(format!("{}.unpack", n.stem));
    let _ = std::fs::remove_dir_all(&tmp);
    io(std::fs::create_dir_all(&tmp), tmp.display())?;
    let binary = if cfg!(windows) { format!("{}/node.exe", n.stem) } else { format!("{}/bin/node", n.stem) };
    let license = format!("{}/LICENSE", n.stem);
    let flag = if n.file.ends_with(".tar.xz") { "-xJf" } else { "-xf" };
    println!("$ tar {flag} dist/.cache/{} {binary} {license}", n.file);
    let s = io(Command::new("tar").arg(flag).arg(&archive).arg(&binary).arg(&license).current_dir(&tmp).status(), "tar")?;
    if !s.success() {
        return Err(format!("unpacking {} failed", n.file));
    }
    io(std::fs::create_dir_all(&out), out.display())?;
    io(std::fs::rename(tmp.join(&binary), out.join(exe("node"))), "node binary")?;
    io(std::fs::rename(tmp.join(&license), out.join("LICENSE")), "LICENSE")?;
    let _ = std::fs::remove_dir_all(&tmp);
    let v = io(Command::new(out.join(exe("node"))).arg("--version").output(), "node --version")?;
    let v = String::from_utf8_lossy(&v.stdout).trim().to_string();
    if v != format!("v{}", n.version) {
        return Err(format!("the unpacked node reports {v}, expected v{}", n.version));
    }
    println!("ok: Node.js {v} ready in dist/.cache/{}/", n.stem);
    Ok(Outcome::Done)
}

/// `cargo xtask bump-node <version>`: pins a Node.js release (`.nvmrc` + the two SHA-256 lines).
pub fn bump_node(v: &Values) -> Result<Outcome, String> {
    let version = v["version"].trim_start_matches('v');
    let url = format!("https://nodejs.org/dist/v{version}/SHASUMS256.txt");
    println!("$ curl -fsSL {url}");
    let out = io(Command::new("curl").args(["-fsSL", "--retry", "3", &url]).output(), "curl")?;
    if !out.status.success() {
        return Err(format!("could not fetch {url} (is v{version} a Node.js release?)"));
    }
    let sums = String::from_utf8_lossy(&out.stdout);
    let wanted = [format!("node-v{version}-linux-x64.tar.xz"), format!("node-v{version}-win-x64.zip")];
    let lines: Vec<&str> = wanted
        .iter()
        .map(|f| sums.lines().find(|l| l.split_once("  ").is_some_and(|(h, n)| n == f && h.len() == 64)).ok_or_else(|| format!("{f} is not in SHASUMS256.txt")))
        .collect::<Result<_, _>>()?;
    io(std::fs::write(root().join(NODE_HASHES), lines.join("\n") + "\n"), NODE_HASHES)?;
    io(std::fs::write(root().join(".nvmrc"), format!("{version}\n")), ".nvmrc")?;
    println!("wrote .nvmrc ({version}) and {NODE_HASHES}:\n{}", lines.join("\n"));
    println!("CI and the release packages use this Node.js from now on; run `cargo xtask dist` to try it.");
    Ok(Outcome::Done)
}

fn start_sh(version: &str, cpu: &crate::cpu::CpuTarget) -> String {
    // Refuse early, with a clear message, on a CPU without the instructions the programs use
    // (they would die with "Illegal instruction" otherwise).
    let check = if cpu.flags.is_empty() {
        String::new()
    } else {
        format!(
            r#"# This package is built for: {who}.
if [ -r /proc/cpuinfo ]; then
  have="$(grep -m1 '^flags' /proc/cpuinfo)"
  for f in {flags}; do
    case " $have " in
      *" $f "*) ;;
      *) echo "error: this package needs a CPU with '$f' ({id} build), which this machine does not have." >&2
         echo "Use the standard voter-stark package (needs AVX2), or build one for this machine: cargo xtask dist --cpu generic" >&2
         exit 3 ;;
    esac
  done
fi
"#,
            who = cpu.who,
            flags = cpu.flags.join(" "),
            id = cpu.id,
        )
    };
    format!(
        r#"#!/bin/sh
# Starts the voter-stark web test bench on http://127.0.0.1:${{PORT:-3000}} (reachable from this
# machine only: the server starts heavy native jobs on request). Stop it with Ctrl+C.
set -e
{check}HERE="$(cd "$(dirname "$0")" && pwd)"
export VOTER_STARK_HOME="$HERE"
export AGGREGATOR_BIN="$HERE/bin/aggregator"
export VOTER_STARK_VERSION="{version}"
export HOSTNAME=127.0.0.1
export PORT="${{PORT:-3000}}"
export NODE_ENV=production
echo "voter-stark {version}: open http://127.0.0.1:$PORT  (results are saved in $HERE/proofs)"
cd "$HERE/web"
# Node.js is included (node/): no installed Node is needed or used.
exec "$HERE/node/node" server.js
"#
    )
}

fn start_cmd(version: &str) -> String {
    let s = format!(
        r#"@echo off
rem Starts the voter-stark web test bench on http://127.0.0.1:%PORT% (default 3000; reachable from
rem this machine only: the server starts heavy native jobs on request). Stop it with Ctrl+C.
setlocal
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
set "VOTER_STARK_HOME=%HERE%"
set "AGGREGATOR_BIN=%HERE%\bin\aggregator.exe"
set "VOTER_STARK_VERSION={version}"
set "HOSTNAME=127.0.0.1"
if not defined PORT set "PORT=3000"
set "NODE_ENV=production"
echo voter-stark {version}: open http://127.0.0.1:%PORT%  (results are saved in %HERE%\proofs)
cd /d "%HERE%\web"
rem Node.js is included (node\): no installed Node is needed or used.
"%HERE%\node\node.exe" server.js
"#
    );
    s.replace('\n', "\r\n")
}

fn readme(version: &str, node: &str, cpu: &crate::cpu::CpuTarget) -> String {
    let (start, x) = if cfg!(windows) { ("start.cmd", ".exe") } else { ("./start.sh", "") };
    let s = format!(
        "voter-stark {version} ({os}-{arch})
================================

A research proof of concept for private, post-quantum voter eligibility (Plonky3 STARKs,
ML-DSA-65). NOT audited and NOT for real elections.

Requirements
  - CPU: {who} (cpu.txt; build \"{cpu_id}\").
  - Nothing to install: Node.js {node} is included in node/ (its licence: node/LICENSE).
  - RAM: small elections need ~2-3 GB; aggregating 32-ballot groups needs ~8 GB per group.

Web test bench
  {start}
  then open http://127.0.0.1:3000 in a browser. PORT=4000 {start} uses another port.
  The server listens on 127.0.0.1 only. Results are saved in proofs/results/<folder>/.

Command line
  bin/voter-stark{x} [<depth> [<turnout>]]     whole election in the terminal (default depth 3)
  bin/verify-election{x} proofs/results/<folder> [--registrar-key <key.bin>]
                                                independent check of a saved result
  Run them from this folder: they read and write proofs/ here.

Integrity
  The release page lists SHA256SUMS and a GitHub build attestation:
    gh attestation verify <archive> --repo <owner>/<repo>

Licences
  This package: MIT (LICENSE.txt). Third-party components and their licence texts:
  THIRD_PARTY_LICENSES.txt. Node.js: node/LICENSE.

Source and documentation: see the project's repository.
",
        os = os_name(),
        arch = arch(),
        who = cpu.who,
        cpu_id = cpu.id,
    );
    if cfg!(windows) { s.replace('\n', "\r\n") } else { s }
}

/// Assembles `dist/<name>/` from the build outputs and archives it with its `.sha256`.
pub fn assemble(v: &Values) -> Result<Outcome, String> {
    let r = root();
    let version = cargo_version(&r)?;
    let cpu = crate::cpu::of(v);
    let name = package_name(&version, cpu.suffix);
    let dist = r.join("dist");
    let pkg = dist.join(&name);
    if pkg.exists() {
        io(std::fs::remove_dir_all(&pkg), pkg.display())?;
    }
    let bin = pkg.join("bin");
    io(std::fs::create_dir_all(&bin), bin.display())?;
    // Node.js, fetched and verified by the previous step.
    let node = NodeDist::here()?;
    let node_dir = pkg.join("node");
    io(std::fs::create_dir_all(&node_dir), node_dir.display())?;
    for f in [exe("node"), "LICENSE".to_string()] {
        let src = node.unpacked().join(&f);
        io(std::fs::copy(&src, node_dir.join(&f)), format!("{} (run the Node.js step first)", src.display()))?;
    }
    for (from, to) in [("aggregator", "aggregator"), ("verify-election", "verify-election"), ("voter_stark", "voter-stark")] {
        let src = cpu.bin_dir().join(exe(from));
        io(std::fs::copy(&src, bin.join(exe(to))), src.display())?;
    }
    let standalone = r.join("web/.next/standalone");
    if !standalone.join("server.js").is_file() {
        return Err("web/.next/standalone/server.js is missing: `next build` with output: \"standalone\" first".into());
    }
    let web = pkg.join("web");
    let skip: Vec<PathBuf> = LEFT_OUT.iter().map(|d| standalone.join(d)).collect();
    let mut files = copy_dir_except(&standalone, &web, &skip)?;
    files += copy_dir(&r.join("web/.next/static"), &web.join(".next/static"))?;
    files += copy_dir(&r.join("web/public"), &web.join("public"))?;
    if !web.join("public/pkg").is_dir() {
        return Err("web/public/pkg (the wasm package) is missing: build wasm first".into());
    }
    if cfg!(windows) {
        io(std::fs::write(pkg.join("start.cmd"), start_cmd(&version)), "start.cmd")?;
    } else {
        let p = pkg.join("start.sh");
        io(std::fs::write(&p, start_sh(&version, &cpu)), "start.sh")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            io(std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)), "start.sh")?;
        }
    }
    io(std::fs::write(pkg.join("README.txt"), readme(&version, &node.version, &cpu)), "README.txt")?;
    io(std::fs::write(pkg.join("cpu.txt"), crate::cpu::cpu_txt(&cpu)), "cpu.txt")?;
    let components = crate::licenses::write_package_files(&pkg, &name, &node.version)?;
    println!("wrote LICENSE.txt and THIRD_PARTY_LICENSES.txt ({components} third-party components)");
    println!("assembled dist/{name}/ ({files} web files + 3 programs + Node.js {})", node.version);

    let archive = format!("{name}.{}", archive_ext());
    let out = dist.join(&archive);
    let _ = std::fs::remove_file(&out);
    let mut tar = Command::new("tar");
    if cfg!(windows) {
        tar.args(["-a", "-c", "-f", &archive, &name]);
    } else {
        tar.args(["-czf", &archive, &name]);
    }
    println!("$ tar … {archive} {name}   (in dist/)");
    let s = io(tar.current_dir(&dist).status(), "tar")?;
    if !s.success() {
        return Err("tar failed".into());
    }
    let hash = sha256_file(&out)?;
    io(std::fs::write(dist.join(format!("{archive}.sha256")), format!("{hash}  {archive}\n")), "sha256")?;
    let mb = std::fs::metadata(&out).map(|m| m.len() as f64 / 1e6).unwrap_or(0.0);
    println!("wrote dist/{archive} ({mb:.1} MB) and dist/{archive}.sha256\nsha256 {hash}");
    Ok(Outcome::Done)
}

// ---------------------------------------------------------------- smoke-dist

/// A minimal HTTP GET (no dependencies): status code and body. HTTP/1.0, so the body is never
/// chunked.
fn http_get(port: u16, path: &str) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    write!(s, "GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let code = text.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or("bad HTTP response")?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Ok((code, body))
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0)).and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(39_517)
}

fn kill_tree(child: &mut Child) {
    if cfg!(windows) {
        let _ = Command::new("taskkill").args(["/T", "/F", "/PID", &child.id().to_string()]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn result_dirs(pkg: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(pkg.join("proofs/results")).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

fn check(dir: &Path, prog: &Path, args: &[&str]) -> Result<(), String> {
    println!("$ {} {}", prog.file_name().unwrap().to_string_lossy(), args.join(" "));
    let s = io(Command::new(prog).args(args).current_dir(dir).status(), prog.display())?;
    if s.success() { Ok(()) } else { Err(format!("{} failed", prog.display())) }
}

/// Unpacks a release archive into a temporary folder and checks the CLI, `verify-election`
/// and the web server (`start` script, `/`, `/api/info`, the wasm package).
pub fn smoke(v: &Values) -> Result<Outcome, String> {
    let r = root();
    let archive = io(r.join(&v["archive"]).canonicalize(), &v["archive"])?;
    let file = archive.file_name().unwrap().to_string_lossy().to_string();
    let name = file.strip_suffix(".tar.gz").or_else(|| file.strip_suffix(".zip")).ok_or("not a .tar.gz or .zip")?.to_string();
    // voter-stark-<version>-<os>-<arch>[-avx512|-native|-compat]
    let base = ["-avx512", "-native", "-compat"].iter().find_map(|s| name.strip_suffix(s)).unwrap_or(&name);
    let version = base
        .strip_prefix("voter-stark-")
        .and_then(|s| s.rsplitn(3, '-').nth(2))
        .ok_or("archive name must be voter-stark-<version>-<os>-<arch>[-<cpu>]")?
        .to_string();

    let sum = archive.with_file_name(format!("{file}.sha256"));
    if sum.exists() {
        let want = io(std::fs::read_to_string(&sum), sum.display())?;
        let got = sha256_file(&archive)?;
        if want.split_whitespace().next() != Some(got.as_str()) {
            return Err(format!("{file}: SHA-256 does not match {file}.sha256"));
        }
        println!("ok: SHA-256 matches {file}.sha256");
    }

    let tmp = std::env::temp_dir().join(format!("xtask-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    io(std::fs::create_dir_all(&tmp), tmp.display())?;
    let result = (|| {
        println!("$ tar -xf {file}   (in {})", tmp.display());
        let s = io(Command::new("tar").arg("-xf").arg(&archive).current_dir(&tmp).status(), "tar")?;
        if !s.success() {
            return Err("tar -xf failed".to_string());
        }
        let pkg = tmp.join(&name);
        let bin = pkg.join("bin");
        for d in LEFT_OUT {
            if pkg.join("web").join(d).exists() {
                return Err(format!("web/{d} must not be in the package (unused image optimizer with copyleft parts)"));
            }
        }
        println!("ok: no {} in the package", LEFT_OUT.join(" / "));
        for f in ["LICENSE.txt", "THIRD_PARTY_LICENSES.txt", "node/LICENSE"] {
            if std::fs::metadata(pkg.join(f)).map(|m| m.len()).unwrap_or(0) < 500 {
                return Err(format!("{f} is missing or empty in the package"));
            }
        }
        println!("ok: LICENSE.txt, THIRD_PARTY_LICENSES.txt and node/LICENSE are in the package");

        // 0. A package built for a CPU this machine does not have (e.g. AVX-512 on a runner
        //    without it): check the files and that the start script refuses clearly, run nothing else.
        let cpu_txt = io(std::fs::read_to_string(pkg.join("cpu.txt")), "cpu.txt (missing in the package)")?;
        let missing = crate::cpu::missing_flags(&crate::cpu::flags_of_cpu_txt(&cpu_txt));
        if !missing.is_empty() {
            println!("note: this machine lacks {} (needed by this package): partial check only", missing.join(", "));
            for f in ["bin/aggregator", "bin/verify-election", "bin/voter-stark", "README.txt", "node/node"] {
                let p = pkg.join(if cfg!(windows) && f.starts_with("bin/") { format!("{f}.exe") } else { f.to_string() });
                if !p.is_file() {
                    return Err(format!("{f} is missing in the package"));
                }
            }
            println!("ok: programs, README.txt and node/ are in the package");
            if cfg!(windows) {
                println!("note: no start-script CPU check on Windows (the programs check themselves)");
                return Ok(());
            }
            let out = io(Command::new("sh").arg("start.sh").current_dir(&pkg).output(), "start.sh")?;
            let err = String::from_utf8_lossy(&out.stderr);
            if out.status.code() != Some(3) || !err.contains("needs a CPU with") {
                return Err(format!("start.sh should refuse with exit code 3 and a CPU message, got {:?}: {err}", out.status.code()));
            }
            println!("ok: start.sh refuses on this CPU: {}", err.lines().next().unwrap_or(""));
            println!("PARTIAL: the programs were not run (this machine cannot run this build)");
            return Ok(());
        }

        // 1. CLI election, then the independent check of what it saved.
        check(&pkg, &bin.join(exe("voter-stark")), &["1"])?;
        let dir = result_dirs(&pkg).pop().ok_or("the CLI saved no result folder")?;
        let rel = format!("proofs/results/{}", dir.file_name().unwrap().to_string_lossy());
        check(&pkg, &bin.join(exe("verify-election")), &[&rel])?;
        println!("ok: CLI election verifies with the packaged verify-election");

        // 2. The start script and the web server.
        let port = free_port();
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/d", "/c", "start.cmd"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.arg("start.sh");
            c
        };
        cmd.current_dir(&pkg).env("PORT", port.to_string()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
        println!("$ {} (PORT={port})", if cfg!(windows) { "start.cmd" } else { "sh start.sh" });
        let mut child = io(cmd.spawn(), "start script")?;
        let web = (|| {
            let t = Instant::now();
            let html = loop {
                match http_get(port, "/") {
                    Ok((200, body)) => break body,
                    Ok((c, _)) => return Err(format!("GET / returned {c}")),
                    Err(_) if t.elapsed() < Duration::from_secs(60) => {
                        if let Ok(Some(s)) = child.try_wait() {
                            return Err(format!("the server exited ({s})"));
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    Err(e) => return Err(format!("the server did not answer within 60 s: {e}")),
                }
            };
            println!("ok: GET / → 200 after {:.1} s", t.elapsed().as_secs_f64());
            // The page's scripts come from .next/static, which the standalone output leaves out.
            let asset = html
                .split('"')
                .find(|s| s.starts_with("/_next/static/") && s.ends_with(".js"))
                .ok_or("the page references no /_next/static/*.js")?
                .to_string();
            match http_get(port, &asset)? {
                (200, _) => println!("ok: GET {asset} → 200"),
                (c, _) => return Err(format!("GET {asset} returned {c} (.next/static missing?)")),
            }
            let (code, body) = http_get(port, "/api/info")?;
            let info: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("/api/info: {e}"))?;
            if code != 200 || info["version"] != version.as_str() || info["aggregatorBuiltAt"].is_null() {
                return Err(format!("/api/info: expected version {version} and a built aggregator, got {code} {body}"));
            }
            println!("ok: GET /api/info → version {version}, aggregator binary found");
            // The server must run on the bundled Node, not on one installed on this machine.
            let out = io(Command::new(pkg.join("node").join(exe("node"))).arg("--version").output(), "node/node --version")?;
            let bundled = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if bundled.is_empty() || info["node"] != bundled.as_str() {
                return Err(format!("/api/info: the server runs on Node {} instead of the bundled {bundled}", info["node"]));
            }
            println!("ok: the server runs on the bundled Node.js {bundled}");
            if let Ok(pinned) = NodeDist::pinned_version()
                && bundled != format!("v{pinned}")
            {
                return Err(format!("the package has Node {bundled}, .nvmrc pins {pinned}"));
            }
            for p in ["/worker.js", "/pkg/voter_stark_wasm_bg.wasm"] {
                let (c, _) = http_get(port, p)?;
                if c != 200 {
                    return Err(format!("GET {p} returned {c}"));
                }
                println!("ok: GET {p} → 200");
            }
            Ok(())
        })();
        kill_tree(&mut child);
        web
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    result.map(|_| Outcome::Done)
}
