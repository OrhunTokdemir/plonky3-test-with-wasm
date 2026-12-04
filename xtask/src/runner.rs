//! Runs a task's steps and holds the built-in steps (checks written in Rust).

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use crate::tasks::{Cmd, Step, Task, Values, argv};

pub enum Outcome {
    Done,
    Skipped(String),
}

/// The repository root (the folder that holds `xtask/`).
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask/ has a parent").to_path_buf()
}

/// Runs every step in order, stops at the first failure and prints a timing table.
pub fn run(task: &Task, values: &Values) -> ExitCode {
    let steps = (task.steps)(values);
    println!("xtask: {}  ({} step{})", argv(task, values).join(" "), steps.len(), if steps.len() == 1 { "" } else { "s" });
    let start = Instant::now();
    let mut rows: Vec<(String, &str, Duration)> = Vec::new();
    let mut failed = None;
    for (i, step) in steps.iter().enumerate() {
        println!("\n==> [{}/{}] {}", i + 1, steps.len(), step.label());
        let t = Instant::now();
        let r = match step {
            Step::Run(c) => run_cmd(c),
            Step::Builtin { f, .. } => f(values),
        };
        let took = t.elapsed();
        match r {
            Ok(Outcome::Done) => rows.push((step.label(), "ok", took)),
            Ok(Outcome::Skipped(why)) => {
                println!("skipped: {why}");
                rows.push((step.label(), "skipped", took));
            }
            Err(e) => {
                eprintln!("error: {e}");
                rows.push((step.label(), "FAILED", took));
                failed = Some(e);
                break;
            }
        }
    }
    println!("\n---- {} ----", task.id);
    for (label, status, took) in &rows {
        let label = if label.chars().count() > 70 { format!("{}…", label.chars().take(69).collect::<String>()) } else { label.clone() };
        println!("{status:<8} {:>8}  {label}", secs(*took));
    }
    let total = secs(start.elapsed());
    match failed {
        None => {
            println!("result: PASSED in {total}");
            ExitCode::SUCCESS
        }
        Some(e) => {
            println!("result: FAILED after {total}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn secs(d: Duration) -> String {
    let s = d.as_secs_f64();
    if s < 60.0 { format!("{s:.1} s") } else { format!("{}m{:02}s", (s / 60.0) as u64, s as u64 % 60) }
}

/// `npm` and `npx` are `.cmd` scripts on Windows.
fn program(prog: &str) -> String {
    if cfg!(windows) && matches!(prog, "npm" | "npx") { format!("{prog}.cmd") } else { prog.to_string() }
}

fn command(c: &Cmd) -> Command {
    let mut cmd = Command::new(program(c.prog));
    cmd.args(&c.args).current_dir(root().join(c.dir));
    for (k, v) in &c.env {
        cmd.env(k, v);
    }
    if c.agent_env_off {
        // Next's CLI stops `next dev` with an upgrade advisory when it sees these.
        for k in ["AI_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"] {
            cmd.env_remove(k);
        }
    }
    cmd
}

fn run_cmd(c: &Cmd) -> Result<Outcome, String> {
    match command(c).status() {
        Ok(s) if s.success() => Ok(Outcome::Done),
        Ok(s) => Err(format!("`{}` exited with {}", c.line(), code(s))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match c.skip_if_missing {
            Some(why) => Ok(Outcome::Skipped(why.to_string())),
            None => Err(format!("`{}` is not installed or not on PATH", c.prog)),
        },
        Err(e) => Err(format!("could not start `{}`: {e}", c.prog)),
    }
}

fn code(s: std::process::ExitStatus) -> String {
    s.code().map_or_else(|| "a signal".to_string(), |c| format!("code {c}"))
}

/// Runs a program and returns its stdout (stderr goes to the terminal).
fn output(dir: &Path, prog: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program(prog))
        .args(args)
        .current_dir(dir)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("could not start `{prog}`: {e}"))?;
    if !out.status.success() {
        return Err(format!("`{prog} {}` exited with {}", args.join(" "), code(out.status)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn status(dir: &Path, prog: &str, args: &[&str]) -> Result<(), String> {
    println!("$ {prog} {}", args.join(" "));
    let s = Command::new(program(prog)).args(args).current_dir(dir).status().map_err(|e| format!("could not start `{prog}`: {e}"))?;
    if s.success() { Ok(()) } else { Err(format!("`{prog} {}` exited with {}", args.join(" "), code(s))) }
}

pub fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

// ---------------------------------------------------------------- built-in steps

/// AGENTS.md: the recursion crates must never reach the wasm build.
pub fn wasm_guard(_: &Values) -> Result<Outcome, String> {
    let tree = output(&root().join("wasm"), "cargo", &["tree", "--target", "wasm32-unknown-unknown"])?;
    let bad: Vec<&str> = ["p3-recursion", "p3-circuit", "p3-batch-stark"].into_iter().filter(|c| tree.contains(c)).collect();
    if bad.is_empty() {
        println!("ok: no {} in the wasm dependency tree", ["p3-recursion", "p3-circuit", "p3-batch-stark"].join(" / "));
        Ok(Outcome::Done)
    } else {
        Err(format!("the wasm build depends on {} (AGENTS.md: no recursion crates in wasm)", bad.join(", ")))
    }
}

fn result_dirs() -> Vec<PathBuf> {
    std::fs::read_dir(root().join("proofs/results"))
        .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect())
        .unwrap_or_default()
}

/// The CLI demo at depth 1, then `verify-election` on the folder it saved.
pub fn smoke_cli(_: &Values) -> Result<Outcome, String> {
    let r = root();
    let bin = r.join("target/release");
    let before = result_dirs();
    status(&r, bin.join(exe("voter_stark")).to_str().unwrap(), &["1"])?;
    let mut new: Vec<PathBuf> = result_dirs().into_iter().filter(|d| !before.contains(d)).collect();
    new.sort();
    let dir = new.pop().ok_or("the demo saved no folder in proofs/results/")?;
    let rel = dir.strip_prefix(&r).unwrap_or(&dir).to_string_lossy().replace('\\', "/");
    println!();
    status(&r, bin.join(exe("verify-election")).to_str().unwrap(), &[&rel])?;
    println!("ok: the CLI election in {rel} verifies");
    Ok(Outcome::Done)
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, s: &str) -> Result<(), String> {
    std::fs::write(path, s).map_err(|e| format!("{}: {e}", path.display()))
}

/// Replaces the value of the first `version = "…"` line (the `[package]` version).
fn set_toml_version(text: &str, version: &str) -> Result<String, String> {
    let mut done = false;
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            if !done && l.starts_with("version = \"") {
                done = true;
                format!("version = \"{version}\"")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !done {
        return Err("no `version = \"…\"` line".into());
    }
    Ok(lines.join("\n") + if text.ends_with('\n') { "\n" } else { "" })
}

/// Replaces the first `count` occurrences of `"version": "<old>"`.
fn set_json_version(text: &str, old: &str, version: &str, count: usize) -> Result<String, String> {
    let from = format!("\"version\": \"{old}\"");
    if text.matches(&from).count() < count {
        return Err(format!("expected {from} {count}×"));
    }
    Ok(text.replacen(&from, &format!("\"version\": \"{version}\""), count))
}

/// The `[package]` version of `Cargo.toml`.
pub fn cargo_version(r: &Path) -> Result<String, String> {
    read(&r.join("Cargo.toml"))?
        .lines()
        .find_map(|l| l.strip_prefix("version = \"").and_then(|s| s.strip_suffix('"')).map(String::from))
        .ok_or_else(|| "Cargo.toml has no version".into())
}

fn web_version(r: &Path) -> Result<String, String> {
    let pkg: serde_json::Value = serde_json::from_str(&read(&r.join("web/package.json"))?).map_err(|e| e.to_string())?;
    pkg["version"].as_str().map(String::from).ok_or_else(|| "web/package.json has no version".into())
}

pub fn bump(v: &Values) -> Result<Outcome, String> {
    let r = root();
    let version = &v["version"];
    let old_web = web_version(&r)?;
    // wasm/ is its own workspace (own lock file), so it is bumped and refreshed separately.
    for f in ["Cargo.toml", "xtask/Cargo.toml", "wasm/Cargo.toml"] {
        let p = r.join(f);
        write(&p, &set_toml_version(&read(&p)?, version).map_err(|e| format!("{f}: {e}"))?)?;
        println!("{f}: version = \"{version}\"");
    }
    let p = r.join("web/package.json");
    write(&p, &set_json_version(&read(&p)?, &old_web, version, 1)?)?;
    println!("web/package.json: \"version\": \"{version}\"");
    let lock = r.join("web/package-lock.json");
    if lock.exists() {
        // The lock file repeats the version at the top and under packages[""].
        write(&lock, &set_json_version(&read(&lock)?, &old_web, version, 2)?)?;
        println!("web/package-lock.json: \"version\": \"{version}\"");
    }
    status(&r, "cargo", &["update", "--workspace", "--offline"])?;
    status(&r.join("xtask"), "cargo", &["update", "--workspace", "--offline"])?;
    // The wasm lock file records both its own version and the path dependency voter_stark's.
    status(&r.join("wasm"), "cargo", &["update", "-p", "voter_stark_wasm", "-p", "voter_stark", "--offline"])?;
    println!("\nnext: commit, then `git tag v{version}` and `git push origin <branch> v{version}`");
    Ok(Outcome::Done)
}

pub fn release_check(v: &Values) -> Result<Outcome, String> {
    let r = root();
    let tag = &v["tag"];
    let (cargo, web, wasm) = (cargo_version(&r)?, web_version(&r)?, cargo_version(&r.join("wasm"))?);
    if *tag != format!("v{cargo}") || cargo != web || cargo != wasm {
        return Err(format!(
            "tag {tag} vs Cargo.toml {cargo}, wasm/Cargo.toml {wasm} and web/package.json {web}: run `cargo xtask bump <version>` and tag v<version>"
        ));
    }
    println!("ok: {tag} = v{cargo} (Cargo.toml, wasm/Cargo.toml and web/package.json)");
    Ok(Outcome::Done)
}

fn gh_ready() -> Result<(), String> {
    match Command::new("gh").args(["auth", "status"]).stdout(Stdio::null()).stderr(Stdio::null()).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(_) => Err("the GitHub CLI is not logged in: run `gh auth login`".into()),
        Err(_) => Err("the GitHub CLI (gh) is not installed: https://cli.github.com".into()),
    }
}

/// Starts a workflow on the current branch and follows it until it ends.
fn remote(workflow: &str, inputs: &[String]) -> Result<Outcome, String> {
    gh_ready()?;
    let r = root();
    let branch = output(&r, "git", &["rev-parse", "--abbrev-ref", "HEAD"])?.trim().to_string();
    let newest = |r: &Path| -> Result<String, String> {
        Ok(output(r, "gh", &["run", "list", "--workflow", workflow, "--branch", &branch, "--limit", "1", "--json", "databaseId", "--jq", ".[0].databaseId // \"\""])?
            .trim()
            .to_string())
    };
    let before = newest(&r)?;
    let mut args = vec!["workflow", "run", workflow, "--ref", &branch];
    for i in inputs {
        args.push("-f");
        args.push(i);
    }
    status(&r, "gh", &args)?;
    // The new run shows up in the list after a few seconds.
    let mut id = String::new();
    for _ in 0..30 {
        std::thread::sleep(Duration::from_secs(2));
        id = newest(&r)?;
        if !id.is_empty() && id != before {
            break;
        }
    }
    if id.is_empty() || id == before {
        return Err("the new run did not appear; see `gh run list`".into());
    }
    status(&r, "gh", &["run", "watch", &id, "--exit-status"])?;
    Ok(Outcome::Done)
}

pub fn remote_ci(v: &Values) -> Result<Outcome, String> {
    let inputs = if v.contains_key("windows") { vec!["windows=true".to_string()] } else { vec![] };
    remote("ci.yml", &inputs)
}

pub fn remote_heavy(v: &Values) -> Result<Outcome, String> {
    remote("heavy.yml", &[format!("os={}", v["os"])])
}
