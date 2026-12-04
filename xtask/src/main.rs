//! `cargo xtask`: the project's tasks in one place, for people, for GitHub Actions and for the
//! developer panel (`devtools/`).
//!
//! ```text
//! cargo xtask help                 every task with its arguments
//! cargo xtask test fast            a task (see `tasks.rs`)
//! cargo xtask plan <task> [args]   the exact commands a task would run (JSON), without running it
//! cargo xtask list --json          every task: tab, title, what it does, arguments, commands
//! ```
//!
//! A task is a list of steps; each step is one external command or one built-in check. The
//! steps are built from the task's arguments, so `plan` and the panel show exactly what `run`
//! executes. Workflows call these tasks instead of repeating commands in YAML.

mod cpu;
mod dist;
mod licenses;
mod runner;
mod tasks;

use std::collections::BTreeMap;
use std::process::ExitCode;

use tasks::{ArgKind, Task, Values};

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["help" | "-h" | "--help"] => {
            print_help();
            ExitCode::SUCCESS
        }
        ["panel"] => {
            // The developer panel (devtools/panel.mjs) runs these tasks; it is not a task itself.
            match std::process::Command::new("node").arg("devtools/panel.mjs").current_dir(runner::root()).status() {
                Ok(s) if s.success() => ExitCode::SUCCESS,
                Ok(_) => ExitCode::FAILURE,
                Err(e) => usage_error(&format!("could not start node (Node.js 20 or newer is needed): {e}")),
            }
        }
        ["list", "--json"] => {
            println!("{}", serde_json::to_string_pretty(&tasks::list_json()).expect("json"));
            ExitCode::SUCCESS
        }
        ["plan", rest @ ..] => match parse(rest) {
            Ok((task, values)) => {
                println!("{}", serde_json::to_string_pretty(&tasks::plan_json(task, &values)).expect("json"));
                ExitCode::SUCCESS
            }
            Err(e) => usage_error(&e),
        },
        rest => match parse(rest) {
            Ok((task, values)) => runner::run(task, &values),
            Err(e) => usage_error(&e),
        },
    }
}

fn usage_error(e: &str) -> ExitCode {
    eprintln!("error: {e}\n(run `cargo xtask help` for the list of tasks)");
    ExitCode::from(2)
}

/// `<task id words> [positional args] [--flag [value]]` → task and validated argument values.
fn parse(words: &[&str]) -> Result<(&'static Task, Values), String> {
    let all = tasks::all();
    // Longest id first: "test fast" before "test".
    let (task, used) = [2usize, 1]
        .iter()
        .filter(|&&n| words.len() >= n)
        .find_map(|&n| {
            let id = words[..n].join(" ");
            all.iter().find(|t| t.id == id).map(|t| (t, n))
        })
        .ok_or_else(|| format!("unknown task `{}`", words.join(" ")))?;
    let mut values = BTreeMap::new();
    let mut positional = task.args.iter().filter(|a| a.flag.is_none());
    let mut rest = words[used..].iter();
    while let Some(&w) = rest.next() {
        if let Some(name) = w.strip_prefix("--") {
            let spec = task
                .args
                .iter()
                .find(|a| a.flag == Some(name))
                .ok_or_else(|| format!("`{}` has no option --{name}", task.id))?;
            let value = if spec.kind == ArgKind::Flag {
                "true".to_string()
            } else {
                rest.next().ok_or_else(|| format!("--{name} needs a value"))?.to_string()
            };
            values.insert(spec.name.to_string(), value);
        } else {
            let spec = positional.next().ok_or_else(|| format!("`{}` takes no argument `{w}`", task.id))?;
            values.insert(spec.name.to_string(), w.to_string());
        }
    }
    for spec in task.args {
        match values.get(spec.name) {
            Some(v) => tasks::validate(spec, v).map_err(|e| format!("{}: {e}", spec.name))?,
            None => {
                if let Some(d) = spec.default {
                    values.insert(spec.name.to_string(), d.to_string());
                } else if !spec.optional {
                    return Err(format!("`{}` needs <{}>: {}", task.id, spec.name, spec.help));
                }
            }
        }
    }
    Ok((task, values))
}

fn print_help() {
    println!("cargo xtask <task> [arguments]   (project tasks; the panel: `cargo xtask panel`)\n");
    for tab in tasks::TABS {
        println!("{tab}:");
        for t in tasks::all().iter().filter(|t| t.tab == *tab) {
            let args: Vec<String> = t
                .args
                .iter()
                .map(|a| match (a.flag, a.kind, a.optional || a.default.is_some()) {
                    (Some(f), ArgKind::Flag, _) => format!("[--{f}]"),
                    (Some(f), _, _) => format!("[--{f} <{}>]", a.name),
                    (None, _, true) => format!("[<{}>]", a.name),
                    (None, _, false) => format!("<{}>", a.name),
                })
                .collect();
            let call = format!("{} {}", t.id, args.join(" "));
            println!("  {:<44} {}", call.trim_end(), t.title);
        }
        println!();
    }
    println!("Also: `cargo xtask plan <task> [args]` prints the commands without running them;");
    println!("      `cargo xtask list --json` describes every task (used by devtools/panel.mjs).");
}
