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

pub fn package_name(version: &str) -> String {
    format!("voter-stark-{version}-{}-{}", os_name(), arch())
}

fn io<T>(r: std::io::Result<T>, what: impl std::fmt::Display) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

/// Copies a folder recursively (symlinks are followed: the copy holds plain files).
fn copy_dir(from: &Path, to: &Path) -> Result<u64, String> {
    io(std::fs::create_dir_all(to), to.display())?;
    let mut n = 0;
    for e in io(std::fs::read_dir(from), from.display())? {
        let e = io(e, from.display())?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if io(std::fs::metadata(&src), src.display())?.is_dir() {
            n += copy_dir(&src, &dst)?;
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

fn start_sh(version: &str) -> String {
    format!(
        r#"#!/bin/sh
# Starts the voter-stark web test bench on http://127.0.0.1:${{PORT:-3000}} (reachable from this
# machine only: the server starts heavy native jobs on request). Stop it with Ctrl+C.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 20.9 or newer is required: https://nodejs.org" >&2; exit 1
fi
if ! node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>20||(a===20&&b>=9)?0:1)'; then
  echo "Node.js 20.9 or newer is required (found $(node -v))" >&2; exit 1
fi
export VOTER_STARK_HOME="$HERE"
export AGGREGATOR_BIN="$HERE/bin/aggregator"
export VOTER_STARK_VERSION="{version}"
export HOSTNAME=127.0.0.1
export PORT="${{PORT:-3000}}"
export NODE_ENV=production
echo "voter-stark {version}: open http://127.0.0.1:$PORT  (results are saved in $HERE/proofs)"
cd "$HERE/web"
exec node server.js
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
where node >nul 2>nul || (echo Node.js 20.9 or newer is required: https://nodejs.org & exit /b 1)
node -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>20||(a===20&&b>=9)?0:1)" || (echo Node.js 20.9 or newer is required & exit /b 1)
set "VOTER_STARK_HOME=%HERE%"
set "AGGREGATOR_BIN=%HERE%\bin\aggregator.exe"
set "VOTER_STARK_VERSION={version}"
set "HOSTNAME=127.0.0.1"
if not defined PORT set "PORT=3000"
set "NODE_ENV=production"
echo voter-stark {version}: open http://127.0.0.1:%PORT%  (results are saved in %HERE%\proofs)
cd /d "%HERE%\web"
node server.js
"#
    );
    s.replace('\n', "\r\n")
}

fn readme(version: &str) -> String {
    let (start, x) = if cfg!(windows) { ("start.cmd", ".exe") } else { ("./start.sh", "") };
    let s = format!(
        "voter-stark {version} ({os}-{arch})
================================

A research proof of concept for private, post-quantum voter eligibility (Plonky3 STARKs,
ML-DSA-65). NOT audited and NOT for real elections.

Requirements
  - Node.js 20.9 or newer (https://nodejs.org), for the web test bench.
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

Source, documentation and licence (MIT): see the project's repository.
",
        os = os_name(),
        arch = arch(),
    );
    if cfg!(windows) { s.replace('\n', "\r\n") } else { s }
}

/// Assembles `dist/<name>/` from the build outputs and archives it with its `.sha256`.
pub fn assemble(_: &Values) -> Result<Outcome, String> {
    let r = root();
    let version = cargo_version(&r)?;
    let name = package_name(&version);
    let dist = r.join("dist");
    let pkg = dist.join(&name);
    if pkg.exists() {
        io(std::fs::remove_dir_all(&pkg), pkg.display())?;
    }
    let bin = pkg.join("bin");
    io(std::fs::create_dir_all(&bin), bin.display())?;
    for (from, to) in [("aggregator", "aggregator"), ("verify-election", "verify-election"), ("voter_stark", "voter-stark")] {
        let src = r.join("target/release").join(exe(from));
        io(std::fs::copy(&src, bin.join(exe(to))), src.display())?;
    }
    let standalone = r.join("web/.next/standalone");
    if !standalone.join("server.js").is_file() {
        return Err("web/.next/standalone/server.js is missing: `next build` with output: \"standalone\" first".into());
    }
    let web = pkg.join("web");
    let mut files = copy_dir(&standalone, &web)?;
    files += copy_dir(&r.join("web/.next/static"), &web.join(".next/static"))?;
    files += copy_dir(&r.join("web/public"), &web.join("public"))?;
    if !web.join("public/pkg").is_dir() {
        return Err("web/public/pkg (the wasm package) is missing: build wasm first".into());
    }
    if cfg!(windows) {
        io(std::fs::write(pkg.join("start.cmd"), start_cmd(&version)), "start.cmd")?;
    } else {
        let p = pkg.join("start.sh");
        io(std::fs::write(&p, start_sh(&version)), "start.sh")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            io(std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)), "start.sh")?;
        }
    }
    io(std::fs::write(pkg.join("README.txt"), readme(&version)), "README.txt")?;
    println!("assembled dist/{name}/ ({files} web files + 3 programs)");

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
    let version = name
        .strip_prefix("voter-stark-")
        .and_then(|s| s.rsplitn(3, '-').nth(2))
        .ok_or("archive name must be voter-stark-<version>-<os>-<arch>")?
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
