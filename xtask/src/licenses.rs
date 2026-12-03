//! Licences of everything the release package ships, and the package's licence files.
//!
//! - `cargo xtask licenses` checks that every shipped dependency has a licence from `ALLOWED`
//!   (permissive licences that ask only for attribution): Rust crates compiled into the native
//!   programs and into the wasm, and the npm packages of the web server (`web/package-lock.json`,
//!   production dependencies, without the folders `dist::LEFT_OUT` drops).
//! - `cargo xtask dist` writes `LICENSE.txt` (this project's MIT licence) and
//!   `THIRD_PARTY_LICENSES.txt` (every shipped component with its licence text) into the package.
//!   Node.js keeps its own `node/LICENSE`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::runner::{Outcome, root};
use crate::tasks::Values;

/// SPDX ids that are fine for an MIT project distributing binaries (attribution only).
pub const ALLOWED: &[&str] = &[
    "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Zlib", "CC0-1.0", "CC-BY-4.0",
    "Unlicense", "Unicode-3.0", "Unicode-DFS-2016", "BSL-1.0", "BlueOak-1.0.0",
];
/// SPDX exceptions that only relax a licence.
const ALLOWED_EXCEPTIONS: &[&str] = &["LLVM-exception"];

/// One shipped component.
pub struct Component {
    pub group: &'static str,
    pub name: String,
    pub version: String,
    /// SPDX expression, or the kind detected from the licence text (vendored code).
    pub license: String,
    /// Licence files found for it: (file name, text).
    pub texts: Vec<(String, String)>,
}

fn io<T>(r: std::io::Result<T>, what: impl std::fmt::Display) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

// ---------------------------------------------------------------- SPDX expressions

/// Is this SPDX expression satisfiable with `ALLOWED` licences? (`A OR B` needs one, `A AND B`
/// both; `A WITH exc` needs A and an allowed exception; the legacy `A/B` means `A OR B`.)
pub fn spdx_allowed(expr: &str) -> bool {
    let spaced = expr.replace('(', " ( ").replace(')', " ) ").replace('/', " OR ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut pos = 0;
    let ok = or_expr(&tokens, &mut pos);
    ok == Some(true) && pos == tokens.len()
}

fn or_expr(t: &[&str], p: &mut usize) -> Option<bool> {
    let mut v = and_expr(t, p)?;
    while t.get(*p) == Some(&"OR") {
        *p += 1;
        v |= and_expr(t, p)?;
    }
    Some(v)
}

fn and_expr(t: &[&str], p: &mut usize) -> Option<bool> {
    let mut v = atom(t, p)?;
    while t.get(*p) == Some(&"AND") {
        *p += 1;
        v &= atom(t, p)?;
    }
    Some(v)
}

fn atom(t: &[&str], p: &mut usize) -> Option<bool> {
    let tok = *t.get(*p)?;
    *p += 1;
    if tok == "(" {
        let v = or_expr(t, p)?;
        if t.get(*p) != Some(&")") {
            return None;
        }
        *p += 1;
        return Some(v);
    }
    if matches!(tok, ")" | "AND" | "OR" | "WITH") {
        return None;
    }
    let mut ok = ALLOWED.contains(&tok);
    if t.get(*p) == Some(&"WITH") {
        let exc = *t.get(*p + 1)?;
        *p += 2;
        ok &= ALLOWED_EXCEPTIONS.contains(&exc);
    }
    Some(ok)
}

// ---------------------------------------------------------------- Rust crates

fn host_triple() -> Result<String, String> {
    let out = io(Command::new("rustc").arg("-vV").output(), "rustc -vV")?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host: ").map(String::from))
        .ok_or_else(|| "rustc -vV printed no host".into())
}

/// Licence files of a crate or npm package folder (LICENSE*, LICENCE*, COPYING*, NOTICE*, UNLICENSE).
fn license_files(dir: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().is_file())
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    let up = name.to_uppercase();
                    let hit = ["LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE"].iter().any(|k| up.starts_with(k));
                    let text = hit.then(|| std::fs::read_to_string(e.path()).ok()).flatten()?;
                    Some((name, text.replace("\r\n", "\n").trim_end().to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Licence files for packages published without them, by source repository: the project's own
/// files (copied into `xtask/licenses/` or taken from an installed sibling package).
const FALLBACK: &[(&str, &str)] = &[
    // The p3-* crates on crates.io carry no licence files; Plonky3's root LICENSE-MIT/-APACHE.
    ("github.com/plonky3/plonky3", "xtask/licenses/plonky3"),
    // @next/env and other next.js monorepo packages: next's licence.
    ("github.com/vercel/next.js", "web/node_modules/next"),
    // client-only (React's marker package): React's licence.
    ("github.com/facebook/react", "web/node_modules/react"),
];

fn fallback_texts(urls: &[&str]) -> Vec<(String, String)> {
    for url in urls {
        let u = url.to_lowercase();
        if let Some((_, dir)) = FALLBACK.iter().find(|(repo, _)| u.contains(repo)) {
            let texts = license_files(&root().join(dir));
            if !texts.is_empty() {
                return texts;
            }
        }
    }
    Vec::new()
}

/// A git dependency's licence files usually sit at the repository root, above the crate folder
/// (`~/.cargo/git/checkouts/<repo>/<rev>/<crate>/`).
fn git_root_texts(crate_dir: &Path) -> Vec<(String, String)> {
    let mut dir = crate_dir.parent();
    while let Some(d) = dir {
        let texts = license_files(d);
        if !texts.is_empty() {
            return texts;
        }
        // Stop at the checkout root: <checkouts>/<repo>/<rev>.
        if d.parent().and_then(Path::parent).and_then(Path::file_name).is_some_and(|n| n == "checkouts") {
            break;
        }
        dir = d.parent();
    }
    Vec::new()
}

/// Registry crates linked into the programs of `manifest` (normal dependencies, as resolved for
/// `platform`; build scripts and dev-dependencies are not shipped).
pub fn rust_components(group: &'static str, manifest: &str, platform: &str) -> Result<Vec<Component>, String> {
    let out = io(
        Command::new("cargo")
            .args(["metadata", "--format-version", "1", "--locked", "--filter-platform", platform, "--manifest-path"])
            .arg(root().join(manifest))
            .output(),
        "cargo metadata",
    )?;
    if !out.status.success() {
        return Err(format!("cargo metadata for {manifest} failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let meta: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    let pkgs: BTreeMap<&str, &Value> = meta["packages"].as_array().unwrap().iter().map(|p| (p["id"].as_str().unwrap(), p)).collect();
    let nodes: BTreeMap<&str, &Value> =
        meta["resolve"]["nodes"].as_array().unwrap().iter().map(|n| (n["id"].as_str().unwrap(), n)).collect();
    let mut seen = BTreeSet::new();
    let mut stack = vec![meta["resolve"]["root"].as_str().ok_or("no resolve root")?];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        for d in nodes[id]["deps"].as_array().unwrap() {
            if d["dep_kinds"].as_array().unwrap().iter().any(|k| k["kind"].is_null()) {
                stack.push(d["pkg"].as_str().unwrap());
            }
        }
    }
    let mut v: Vec<Component> = seen
        .iter()
        .map(|id| pkgs[id])
        .filter(|p| !p["source"].is_null())
        .map(|p| {
            let dir = Path::new(p["manifest_path"].as_str().unwrap()).parent().unwrap().to_path_buf();
            let mut texts = license_files(&dir);
            if texts.is_empty()
                && let Some(f) = p["license_file"].as_str()
                && let Ok(t) = std::fs::read_to_string(dir.join(f))
            {
                texts.push((f.to_string(), t.trim_end().to_string()));
            }
            if texts.is_empty() && p["source"].as_str().is_some_and(|s| s.starts_with("git+")) {
                texts = git_root_texts(&dir);
            }
            if texts.is_empty() {
                texts = fallback_texts(&[p["repository"].as_str().unwrap_or("")]);
            }
            Component {
                group,
                name: p["name"].as_str().unwrap().to_string(),
                version: p["version"].as_str().unwrap().to_string(),
                license: p["license"].as_str().unwrap_or("").to_string(),
                texts,
            }
        })
        .collect();
    v.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Ok(v)
}

// ---------------------------------------------------------------- npm

/// Production npm packages from `web/package-lock.json`, without `dist::LEFT_OUT`:
/// (lock path, name, version, licence).
pub fn npm_from_lock() -> Result<Vec<(String, String, String, String)>, String> {
    let p = root().join("web/package-lock.json");
    let lock: Value = serde_json::from_str(&io(std::fs::read_to_string(&p), p.display())?).map_err(|e| e.to_string())?;
    let mut v = Vec::new();
    for (path, e) in lock["packages"].as_object().ok_or("package-lock.json has no packages")? {
        if path.is_empty() || e["dev"] == true || e["devOptional"] == true {
            continue;
        }
        if crate::dist::LEFT_OUT.iter().any(|d| path == d || path.starts_with(&format!("{d}/"))) {
            continue;
        }
        let name = e["name"].as_str().map(String::from).unwrap_or_else(|| path.rsplit("node_modules/").next().unwrap().to_string());
        v.push((path.clone(), name, e["version"].as_str().unwrap_or("").to_string(), e["license"].as_str().unwrap_or("").to_string()));
    }
    Ok(v)
}

/// npm packages in a package's `web/node_modules`, with licence texts from the installed copy in
/// `web/node_modules` (the standalone copy leaves licence files out).
fn npm_shipped(shipped: &Path) -> Vec<Component> {
    let src = root().join("web/node_modules");
    let mut dirs = Vec::new();
    for e in std::fs::read_dir(shipped).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if name.starts_with('@') {
            for s in std::fs::read_dir(e.path()).into_iter().flatten().flatten() {
                dirs.push(format!("{name}/{}", s.file_name().to_string_lossy()));
            }
        } else {
            dirs.push(name);
        }
    }
    dirs.sort();
    dirs.iter()
        .filter_map(|d| {
            let pj: Value = serde_json::from_str(&std::fs::read_to_string(src.join(d).join("package.json")).ok()?).ok()?;
            let license = match &pj["license"] {
                Value::String(s) => s.clone(),
                Value::Object(o) => o.get("type").and_then(|t| t.as_str()).unwrap_or("").to_string(),
                _ => String::new(),
            };
            let mut texts = license_files(&src.join(d));
            if texts.is_empty() {
                let url = |v: &Value| v.as_str().or_else(|| v["url"].as_str()).unwrap_or("").to_string();
                let urls = [url(&pj["repository"]), url(&pj["bugs"]), url(&pj["homepage"])];
                texts = fallback_texts(&urls.iter().map(String::as_str).collect::<Vec<_>>());
            }
            Some(Component { group: "npm", name: d.clone(), version: pj["version"].as_str().unwrap_or("").to_string(), license, texts })
        })
        .collect()
}

/// The licence kind of a text, for vendored code that has no package metadata.
fn detect(text: &str) -> &'static str {
    let t = text.to_lowercase();
    if t.contains("gnu general public") || t.contains("gnu lesser") || t.contains("gnu affero") || t.contains("mozilla public license") {
        "REVIEW (copyleft text)"
    } else if t.contains("apache license") && t.contains("version 2.0") {
        "Apache-2.0"
    } else if t.contains("permission is hereby granted, free of charge") {
        "MIT"
    } else if t.contains("permission to use, copy, modify, and/or distribute this software for any") {
        "ISC"
    } else if t.contains("redistribution and use in source and binary forms") {
        "BSD"
    } else if t.contains("blue oak") {
        "BlueOak-1.0.0"
    } else if t.contains("cc0") {
        "CC0-1.0"
    } else {
        "REVIEW (unknown text)"
    }
}

/// Code Next bundles inside itself (`next/dist/compiled/*`) that a build ships: the folders present
/// under `shipped` (a standalone `node_modules`), with licence texts from the installed copy.
fn next_vendored(shipped: &Path) -> Vec<Component> {
    let installed = root().join("web/node_modules/next/dist/compiled");
    let base = shipped.join("next/dist/compiled");
    let mut dirs: Vec<PathBuf> = Vec::new();
    for e in std::fs::read_dir(&base).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().starts_with('@') {
            dirs.extend(std::fs::read_dir(e.path()).into_iter().flatten().flatten().map(|s| s.path()));
        } else {
            dirs.push(e.path());
        }
    }
    dirs.sort();
    dirs.iter()
        .filter(|d| d.is_dir())
        .filter_map(|d| {
            let rel = d.strip_prefix(&base).unwrap();
            let texts = license_files(&installed.join(rel));
            // Folders without a licence file are parts of Next itself (MIT).
            let first = texts.first()?.1.clone();
            Some(Component {
                group: "npm (vendored by next)",
                name: rel.to_string_lossy().replace('\\', "/"),
                version: String::new(),
                license: detect(&first).to_string(),
                texts,
            })
        })
        .collect()
}

// ---------------------------------------------------------------- check

/// `cargo xtask licenses`.
pub fn check(_: &Values) -> Result<Outcome, String> {
    let host = host_triple()?;
    let mut bad = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut tally = |what: &str, name: String, lic: &str, ok: bool| {
        *counts.entry(if lic.is_empty() { "(none)".into() } else { lic.to_string() }).or_default() += 1;
        if !ok {
            bad.push(format!("{what}: {name}: {}", if lic.is_empty() { "no licence declared" } else { lic }));
        }
    };
    let rust = rust_components("rust", "Cargo.toml", &host)?;
    let wasm = rust_components("wasm", "wasm/Cargo.toml", "wasm32-unknown-unknown")?;
    for c in rust.iter().chain(&wasm) {
        tally(c.group, format!("{} {}", c.name, c.version), &c.license, spdx_allowed(&c.license));
    }
    let npm = npm_from_lock()?;
    for (_, name, version, lic) in &npm {
        tally("npm", format!("{name} {version}"), lic, spdx_allowed(lic));
    }
    // Vendored code is checked against a production build's standalone output (test web, dist).
    let standalone = root().join("web/.next/standalone/node_modules");
    let vendored = next_vendored(&standalone);
    for c in &vendored {
        tally("npm (vendored by next)", c.name.clone(), &c.license, !c.license.starts_with("REVIEW"));
    }
    println!(
        "{} Rust crates (programs), {} Rust crates (wasm), {} npm packages (production, web/package-lock.json){}",
        rust.len(),
        wasm.len(),
        npm.len(),
        if vendored.is_empty() { ", code vendored by next not checked (no web/.next/standalone yet: test web / dist check it)".to_string() } else { format!(", {} vendored by next", vendored.len()) }
    );
    for (lic, n) in counts.iter().rev() {
        println!("  {n:4}  {lic}");
    }
    if bad.is_empty() {
        println!("ok: every shipped dependency has a permissive licence ({})", ALLOWED.join(", "));
        Ok(Outcome::Done)
    } else {
        Err(format!(
            "{} shipped dependenc{} without an allowed licence:\n  {}\n(allowed: {}; see xtask/src/licenses.rs)",
            bad.len(),
            if bad.len() == 1 { "y" } else { "ies" },
            bad.join("\n  "),
            ALLOWED.join(", ")
        ))
    }
}

// ---------------------------------------------------------------- package files

/// Writes `LICENSE.txt` and `THIRD_PARTY_LICENSES.txt` into the assembled package `pkg`.
pub fn write_package_files(pkg: &Path, title: &str, node_version: &str) -> Result<usize, String> {
    let r = root();
    let own = io(std::fs::read_to_string(r.join("License")), "License")?;
    let host = host_triple()?;
    let mut all = rust_components("Rust crates in bin/ (aggregator, verify-election, voter-stark)", "Cargo.toml", &host)?;
    all.extend(rust_components("Rust crates in the browser's WebAssembly (web/public/pkg)", "wasm/Cargo.toml", "wasm32-unknown-unknown")?);
    let shipped = pkg.join("web/node_modules");
    let mut npm = npm_shipped(&shipped);
    for c in &mut npm {
        c.group = "npm packages of the web server and its browser code (web/)";
    }
    all.extend(npm);
    let mut vendored = next_vendored(&shipped);
    for c in &mut vendored {
        c.group = "Code bundled inside Next.js (next/dist/compiled), web/";
    }
    all.extend(vendored);
    let review: Vec<String> = all.iter().filter(|c| c.license.starts_with("REVIEW") || c.license.is_empty() && c.texts.is_empty()).map(|c| c.name.clone()).collect();
    if !review.is_empty() {
        return Err(format!("licence unclear for: {} (run `cargo xtask licenses`)", review.join(", ")));
    }

    let mut s = String::new();
    s.push_str(&format!("Third-party software in {title}\n{}\n\n", "=".repeat(24 + title.len())));
    s.push_str("This package is MIT-licensed (LICENSE.txt). It contains the third-party components below,\n");
    s.push_str("each under its own licence. Node.js (node/) has its own licence file: node/LICENSE\n");
    s.push_str(&format!("(Node.js {node_version}, with the licences of the libraries it includes).\n\n"));
    s.push_str("Part 1 lists every component and its licence. Part 2 holds the licence texts; identical\n");
    s.push_str("texts are printed once, followed by the components they belong to.\n\n");
    s.push_str("PART 1: COMPONENTS\n\n");
    let mut groups: Vec<&str> = all.iter().map(|c| c.group).collect();
    groups.dedup();
    for g in &groups {
        s.push_str(&format!("{g}\n"));
        for c in all.iter().filter(|c| c.group == *g) {
            let label = if c.version.is_empty() { c.name.clone() } else { format!("{} {}", c.name, c.version) };
            s.push_str(&format!("  {label:<48} {}\n", c.license));
        }
        s.push('\n');
    }
    // Identical texts once: text → components.
    let mut by_text: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut no_text = Vec::new();
    for c in &all {
        let label = if c.version.is_empty() { c.name.clone() } else { format!("{} {}", c.name, c.version) };
        if c.texts.is_empty() {
            no_text.push(format!("{label} ({})", c.license));
        }
        for (_, t) in &c.texts {
            by_text.entry(t.as_str()).or_default().push(label.clone());
        }
    }
    s.push_str("PART 2: LICENCE TEXTS\n\n");
    let mut texts: Vec<(&str, Vec<String>)> = by_text.into_iter().collect();
    texts.sort_by(|a, b| a.1.cmp(&b.1));
    for (t, mut users) in texts {
        users.dedup();
        s.push_str(&format!("{}\nUsed by: {}\n{}\n\n{t}\n\n", "-".repeat(78), users.join(", "), "-".repeat(78)));
    }
    if !no_text.is_empty() {
        s.push_str(&format!(
            "{}\nThese components declare their licence but ship no licence file; the standard texts of\nthose licences (MIT, Apache-2.0, ...) are printed above for other components:\n  {}\n",
            "-".repeat(78),
            no_text.join("\n  ")
        ));
    }
    let crlf = |x: String| if cfg!(windows) { x.replace('\n', "\r\n") } else { x };
    io(std::fs::write(pkg.join("LICENSE.txt"), crlf(own.replace("\r\n", "\n"))), "LICENSE.txt")?;
    io(std::fs::write(pkg.join("THIRD_PARTY_LICENSES.txt"), crlf(s)), "THIRD_PARTY_LICENSES.txt")?;
    Ok(all.len())
}

#[cfg(test)]
mod tests {
    use super::spdx_allowed;

    #[test]
    fn spdx_expressions() {
        for ok in ["MIT", "MIT OR Apache-2.0", "(MIT OR Apache-2.0) AND Unicode-3.0", "Apache-2.0 WITH LLVM-exception OR MIT", "MIT/Apache-2.0", "MIT OR LGPL-2.1-or-later"] {
            assert!(spdx_allowed(ok), "{ok}");
        }
        for bad in ["", "GPL-3.0", "LGPL-3.0-or-later", "Apache-2.0 AND LGPL-3.0-or-later", "MPL-2.0", "MIT AND (", "MIT OR", "Apache-2.0 WITH Foo"] {
            assert!(!spdx_allowed(bad), "{bad}");
        }
    }
}
