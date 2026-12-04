//! The task registry: every task's arguments and the steps it runs.
//!
//! To add a task: add a `Task` to `TASKS` with a `steps` function. `cargo xtask help`, `plan`,
//! `list --json` and the developer panel pick it up from here.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};

use crate::runner::{self, Outcome};

/// Argument values by name (validated, defaults filled in).
pub type Values = BTreeMap<String, String>;

pub const TABS: &[&str] = &["Build", "Test", "CLI", "Release", "GitHub"];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ArgKind {
    Int { min: i64, max: i64 },
    /// `1.2.3` or `1.2.3-rc.1`.
    Version,
    /// `v` + version.
    Tag,
    Choice(&'static [&'static str]),
    /// A folder in `proofs/results/`.
    Result,
    /// An archive in `dist/`.
    Dist,
    /// A switch without a value (`--windows`).
    Flag,
}

pub struct Arg {
    pub name: &'static str,
    pub kind: ArgKind,
    pub optional: bool,
    pub default: Option<&'static str>,
    /// `Some("os")` = given as `--os <value>`; `None` = positional.
    pub flag: Option<&'static str>,
    pub help: &'static str,
}

pub struct Task {
    /// One or two words: `test fast`, `demo`.
    pub id: &'static str,
    pub tab: &'static str,
    pub title: &'static str,
    /// What it does and why, in plain words (shown under Details).
    pub what: &'static str,
    pub estimate: &'static str,
    /// Runs until stopped (a server).
    pub long_running: bool,
    pub args: &'static [Arg],
    pub steps: fn(&Values) -> Vec<Step>,
}

/// One external command.
pub struct Cmd {
    pub prog: &'static str,
    pub args: Vec<String>,
    /// Working directory, relative to the repository root.
    pub dir: &'static str,
    /// Run without the AI-agent environment markers (Next's CLI refuses to start `next dev` /
    /// stops with an upgrade advisory when it sees them).
    pub agent_env_off: bool,
    /// If the program is not installed: skip the step with this message instead of failing.
    pub skip_if_missing: Option<&'static str>,
    /// Extra environment variables (e.g. RUSTFLAGS of a `--cpu` build); shown before the command.
    pub env: Vec<(&'static str, String)>,
}

pub enum Step {
    Run(Cmd),
    /// A check written in Rust; `shows` is what it does, for `plan` and the panel.
    Builtin { label: &'static str, shows: Vec<String>, f: fn(&Values) -> Result<Outcome, String> },
}

impl Step {
    pub fn label(&self) -> String {
        match self {
            Step::Run(c) => c.line(),
            Step::Builtin { label, .. } => (*label).to_string(),
        }
    }

    /// The commands this step runs, as text.
    pub fn shows(&self) -> Vec<String> {
        match self {
            Step::Run(c) => vec![c.line()],
            Step::Builtin { shows, .. } => shows.clone(),
        }
    }
}

impl Cmd {
    /// `wasm-pack build … (in wasm/)`.
    pub fn line(&self) -> String {
        let args: Vec<String> = self
            .args
            .iter()
            .map(|a| if a.contains(' ') || a.is_empty() { format!("\"{a}\"") } else { a.clone() })
            .collect();
        let env: String = self.env.iter().map(|(k, v)| if v.contains(' ') { format!("{k}='{v}' ") } else { format!("{k}={v} ") }).collect();
        let mut s = format!("{env}{} {}", self.prog, args.join(" ")).trim_end().to_string();
        if self.dir != "." {
            s.push_str(&format!("   (in {}/)", self.dir));
        }
        s
    }
}

fn cmd(dir: &'static str, prog: &'static str, args: &[&str]) -> Cmd {
    Cmd { prog, args: args.iter().map(|s| s.to_string()).collect(), dir, agent_env_off: false, skip_if_missing: None, env: Vec::new() }
}

/// `--cpu avx2|avx512|native|generic`: which CPU the native programs are built for (xtask/src/cpu.rs).
const CPU_ARG: Arg = Arg {
    name: "cpu",
    kind: ArgKind::Choice(crate::cpu::CHOICES),
    optional: true,
    default: Some("avx2"),
    flag: Some("cpu"),
    help: "avx2 (default, any CPU since ~2013), avx512 (faster on CPUs with AVX-512), native (this machine only), generic (old CPUs)",
};

/// `cargo build --release` of the three native programs for the chosen CPU (own target folder).
fn build_native(v: &Values) -> Step {
    let t = crate::cpu::of(v);
    let mut args = vec!["build", "--release", "--bin", "aggregator", "--bin", "verify-election", "--bin", "voter_stark"];
    if let Some(dir) = t.target_dir {
        args.extend(["--target-dir", dir]);
    }
    let mut c = cmd(".", "cargo", &args);
    if let Some(flags) = t.rustflags {
        c.env.push(("RUSTFLAGS", flags.to_string()));
    }
    Step::Run(c)
}

fn run(dir: &'static str, prog: &'static str, args: &[&str]) -> Step {
    Step::Run(cmd(dir, prog, args))
}

fn npm(args: &[&str]) -> Step {
    Step::Run(Cmd { agent_env_off: true, ..cmd("web", "npm", args) })
}

fn wasm_pack() -> Step {
    run("wasm", "wasm-pack", &["build", "--release", "--target", "web", "--out-dir", "../web/public/pkg", "--no-pack"])
}

/// `npm ci` on CI; locally `npm install` only if `web/node_modules` is missing.
fn npm_install() -> Vec<Step> {
    if std::env::var_os("CI").is_some() {
        vec![npm(&["ci", "--no-audit", "--no-fund"])]
    } else if !runner::root().join("web/node_modules").exists() {
        vec![npm(&["install", "--no-audit", "--no-fund"])]
    } else {
        Vec::new()
    }
}

fn licenses_step() -> Step {
    Step::Builtin {
        label: "licences of shipped dependencies",
        shows: vec![
            "cargo metadata --filter-platform <host> (Cargo.toml) and --filter-platform wasm32-unknown-unknown (wasm/Cargo.toml)".into(),
            "read web/package-lock.json (production packages) and web/node_modules/next/dist/compiled/*/LICENSE".into(),
            "fail unless every licence is in the allow-list of xtask/src/licenses.rs".into(),
        ],
        f: crate::licenses::check,
    }
}

fn steps_of(id: &str, v: &Values) -> Vec<Step> {
    let t = all().iter().find(|t| t.id == id).expect("known task");
    (t.steps)(v)
}

const NONE: &[Arg] = &[];

static TASKS: &[Task] = &[
    // ---- Build ----
    Task {
        id: "build wasm",
        tab: "Build",
        title: "Build the wasm package for the browser",
        what: "Compiles wasm/ (ballot proving, verifying and the receipt check, without the recursion crates) with wasm-pack into web/public/pkg, which the web app's Web Workers load. Needed after any change in src/ or wasm/ that the browser uses.",
        estimate: "~1 min",
        long_running: false,
        args: NONE,
        steps: |_| vec![wasm_pack()],
    },
    Task {
        id: "build native",
        tab: "Build",
        title: "Build the native programs (release)",
        what: "Builds target/release/aggregator (the web app's background aggregation job), verify-election (independent check of a saved result) and voter_stark (the CLI demo). Always --release: recursion is unusably slow in debug builds. The default build uses AVX2 (x86-64-v3, .cargo/config.toml); --cpu avx512 / native / generic build into target/avx512, target/native or target/generic instead and never touch target/release.",
        estimate: "~1–4 min (a new --cpu: ~5 min the first time)",
        long_running: false,
        args: &[CPU_ARG],
        steps: |v| vec![build_native(v)],
    },
    Task {
        id: "build web",
        tab: "Build",
        title: "Production build of the web app",
        what: "Installs the npm packages if they are missing and runs `next build`. Stop a running dev server first: both use web/.next.",
        estimate: "~1 min",
        long_running: false,
        args: NONE,
        steps: |_| {
            let mut s = npm_install();
            s.push(npm(&["run", "build"]));
            s
        },
    },
    Task {
        id: "build all",
        tab: "Build",
        title: "Build everything (wasm, native, web)",
        what: "build wasm, then build native, then build web.",
        estimate: "~3–6 min",
        long_running: false,
        args: NONE,
        steps: |v| ["build wasm", "build native", "build web"].iter().flat_map(|id| steps_of(id, v)).collect(),
    },
    // ---- Test ----
    Task {
        id: "test fast",
        tab: "Test",
        title: "Fast tests (what CI runs on every push)",
        what: "Ballot tests (negative), runtime-depth tests, voter-side package tests and the library unit tests (including in-circuit Poseidon2 = native), then the library without the aggregation feature (what wasm uses), then the wasm build and a check that no recursion crate reached wasm (AGENTS.md rule), then the licence check of shipped dependencies.",
        estimate: "~2–4 min",
        long_running: false,
        args: NONE,
        steps: |_| {
            vec![
                run(".", "cargo", &["test", "--release", "--test", "negative", "--test", "depth", "--test", "package", "--lib"]),
                run(".", "cargo", &["test", "--release", "--no-default-features"]),
                run("wasm", "cargo", &["build", "--release", "--target", "wasm32-unknown-unknown"]),
                Step::Builtin {
                    label: "no recursion crates in wasm",
                    shows: vec!["cargo tree --target wasm32-unknown-unknown   (in wasm/; must not list p3-recursion, p3-circuit, p3-batch-stark)".into()],
                    f: runner::wasm_guard,
                },
                licenses_step(),
                // xtask's own unit tests (SPDX expression evaluation of the licence check).
                run(".", "cargo", &["test", "--quiet", "--manifest-path", "xtask/Cargo.toml"]),
            ]
        },
    },
    Task {
        id: "test heavy",
        tab: "Test",
        title: "Heavy tests: recursive aggregation (~10 min, ~2.5 GB RAM)",
        what: "tests/aggregation.rs (12 tests: honest aggregate verifies with an independently derived key; tampered proof, edited statement, wrong ballot count, duplicate nullifier, mixed elections and invalid child are rejected; receipts) and tests/groups.rs (6 tests: partly filled group, group chain, a double vote across two groups rejected by the circuit alone, odd turnout merged and verified independently, checkpoint resume, aggregator → verify-election end to end). Run these locally before pushing changes to src/ or tests/: GitHub runs them only for releases and on request.",
        estimate: "~10 min",
        long_running: false,
        args: NONE,
        steps: |_| {
            vec![
                run(".", "cargo", &["test", "--release", "--test", "aggregation"]),
                run(".", "cargo", &["test", "--release", "--test", "groups"]),
            ]
        },
    },
    Task {
        id: "test web",
        tab: "Test",
        title: "Web app: wasm build, type check, production build",
        what: "npm packages (npm ci on CI), the wasm package, `next typegen` + `tsc --noEmit` over the whole app, `next build`, then the licence check (now including the code Next vendors into the build).",
        estimate: "~2–3 min",
        long_running: false,
        args: NONE,
        steps: |_| {
            let mut s = npm_install();
            s.push(wasm_pack());
            // Route and layout types (LayoutProps, …) are generated by Next; a clean checkout has none.
            s.push(Step::Run(Cmd { agent_env_off: true, ..cmd("web", "npx", &["next", "typegen"]) }));
            s.push(Step::Run(Cmd { agent_env_off: true, ..cmd("web", "npx", &["tsc", "--noEmit", "-p", "."]) }));
            s.push(npm(&["run", "build"]));
            // Now the standalone output exists, so the code Next vendors into it is checked too.
            s.push(licenses_step());
            s
        },
    },
    Task {
        id: "test chain",
        tab: "Test",
        title: "Ethereum proof storage: contract and uploader tests",
        what: "Foundry tests of ProofRegistry (skipped with a note when forge is not installed) and the voter-chain uploader's unit tests.",
        estimate: "~1–2 min",
        long_running: false,
        args: NONE,
        steps: |_| {
            vec![
                Step::Run(Cmd {
                    skip_if_missing: Some("Foundry (forge) is not installed: contract tests skipped (https://getfoundry.sh)"),
                    ..cmd("chain", "forge", &["test"])
                }),
                run("chain", "cargo", &["test", "--release"]),
            ]
        },
    },
    Task {
        id: "smoke",
        tab: "Test",
        title: "Smoke test: CLI election + independent verification",
        what: "Runs the CLI demo on a tree of depth 1 (2 voters: register, vote, aggregate, save) and checks the folder it saved with verify-election. Quick proof that the native programs work on this OS.",
        estimate: "~1 min",
        long_running: false,
        args: NONE,
        steps: |_| {
            vec![
                run(".", "cargo", &["build", "--release", "--bin", "voter_stark", "--bin", "verify-election"]),
                Step::Builtin {
                    label: "CLI election, then verify-election on its result",
                    shows: vec![
                        "target/release/voter_stark 1".into(),
                        "target/release/verify-election <the result folder it printed>".into(),
                    ],
                    f: runner::smoke_cli,
                },
            ]
        },
    },
    Task {
        id: "licenses",
        tab: "Test",
        title: "Licence check of everything the packages ship",
        what: "Every Rust crate compiled into the native programs and into the wasm (cargo metadata, normal dependencies), every production npm package of the web app (web/package-lock.json, without the unused sharp) and the code Next bundles inside itself must have a permissive licence (MIT, Apache-2.0, BSD, ISC, Zlib, CC0, Unicode, ...). GPL, LGPL, MPL or a missing licence fails. Part of test fast; dist also writes THIRD_PARTY_LICENSES.txt from the same data.",
        estimate: "~2 s",
        long_running: false,
        args: NONE,
        steps: |_| vec![licenses_step()],
    },
    Task {
        id: "ci",
        tab: "Test",
        title: "Everything GitHub CI runs on a push (no heavy tests)",
        what: "test fast, test web, test chain and smoke, in that order.",
        estimate: "~6–10 min",
        long_running: false,
        args: NONE,
        steps: |v| ["test fast", "test web", "test chain", "smoke"].iter().flat_map(|id| steps_of(id, v)).collect(),
    },
    Task {
        id: "all",
        tab: "Test",
        title: "Everything, including the heavy tests",
        what: "ci, then test heavy: what a release runs.",
        estimate: "~20 min",
        long_running: false,
        args: NONE,
        steps: |v| ["ci", "test heavy"].iter().flat_map(|id| steps_of(id, v)).collect(),
    },
    // ---- CLI ----
    Task {
        id: "demo",
        tab: "CLI",
        title: "CLI election demo",
        what: "Registers 2^depth voters, lets `turnout` of them vote (default: all, at most 1,024), tries the attacks, aggregates the ballots in groups with merging, verifies with independently derived keys and saves the result in proofs/results/<folder>/.",
        estimate: "depth 3: ~3 min",
        long_running: false,
        args: &[
            Arg { name: "depth", kind: ArgKind::Int { min: 1, max: 16 }, optional: false, default: Some("3"), flag: None, help: "tree depth (2^depth voters)" },
            Arg { name: "turnout", kind: ArgKind::Int { min: 1, max: 1024 }, optional: true, default: None, flag: None, help: "how many vote (default: all)" },
        ],
        steps: |v| {
            let mut args = vec!["run", "--release", "--bin", "voter_stark", "--", v["depth"].as_str()];
            if let Some(t) = v.get("turnout") {
                args.push(t);
            }
            vec![run(".", "cargo", &args)]
        },
    },
    Task {
        id: "verify",
        tab: "CLI",
        title: "Verify a saved result (verify-election)",
        what: "Checks a result folder without trusting the aggregator: registrar signature, every group proof with a key derived from the circuit alone, the group chain (no nullifier twice), the merge tree, final.bin and the receipt commitment. Prints time and peak memory per step.",
        estimate: "~10 s – 2 min",
        long_running: false,
        args: &[Arg { name: "result", kind: ArgKind::Result, optional: false, default: None, flag: None, help: "a folder in proofs/results/" }],
        steps: |v| vec![run(".", "cargo", &["run", "--release", "--bin", "verify-election", "--", v["result"].as_str()])],
    },
    Task {
        id: "dev",
        tab: "CLI",
        title: "Start the web app (next dev, http://127.0.0.1:3000)",
        what: "Starts the Next.js dev server on 127.0.0.1 only (its API starts heavy native jobs, so it is not opened to the network). Build the wasm package and the native programs first (build wasm, build native). With --cpu avx512 / native / generic the server runs that build's aggregator (AGGREGATOR_BIN; build it first with build native --cpu …). Runs until stopped.",
        estimate: "until stopped",
        long_running: true,
        args: &[CPU_ARG],
        steps: |v| {
            let mut s = npm_install();
            let Step::Run(mut c) = npm(&["run", "dev", "--", "--hostname", "127.0.0.1"]) else { unreachable!() };
            let t = crate::cpu::of(v);
            if t.target_dir.is_some() {
                let exe = if cfg!(windows) { "aggregator.exe" } else { "aggregator" };
                c.env.push(("AGGREGATOR_BIN", t.bin_dir().join(exe).to_string_lossy().into_owned()));
            }
            s.push(Step::Run(c));
            s
        },
    },
    // ---- Release ----
    Task {
        id: "bump",
        tab: "Release",
        title: "Set the version everywhere",
        what: "Writes the version into Cargo.toml, xtask/Cargo.toml, wasm/Cargo.toml and web/package.json and refreshes the lock files (offline). Commit the change, then tag it as v<version>.",
        estimate: "~5 s",
        long_running: false,
        args: &[Arg { name: "version", kind: ArgKind::Version, optional: false, default: None, flag: None, help: "e.g. 0.2.0 or 0.2.0-rc.1" }],
        steps: |v| {
            vec![Step::Builtin {
                label: "set version",
                shows: vec![
                    format!("set version = \"{}\" in Cargo.toml, xtask/Cargo.toml and web/package.json", v["version"]),
                    "cargo update --workspace --offline".into(),
                    "cargo update --workspace --offline   (in xtask/)".into(),
                ],
                f: runner::bump,
            }]
        },
    },
    Task {
        id: "release-check",
        tab: "Release",
        title: "Check that a tag matches the version",
        what: "A release tag must be `v` + the version in Cargo.toml and web/package.json. The release workflow runs this first.",
        estimate: "instant",
        long_running: false,
        args: &[Arg { name: "tag", kind: ArgKind::Tag, optional: false, default: None, flag: None, help: "e.g. v0.2.0" }],
        steps: |v| {
            vec![Step::Builtin {
                label: "tag matches version",
                shows: vec![format!("compare {} with v<version> of Cargo.toml and web/package.json", v["tag"])],
                f: runner::release_check,
            }]
        },
    },
    Task {
        id: "bump-node",
        tab: "Release",
        title: "Pin the Node.js version bundled in the packages",
        what: "Fetches SHASUMS256.txt of that Node.js release from nodejs.org and writes the SHA-256 of the Linux and Windows x64 archives to xtask/node-sha256.txt and the version to .nvmrc. dist bundles exactly that build (and refuses any download with another hash); CI's setup-node reads .nvmrc too. Commit both files.",
        estimate: "~2 s",
        long_running: false,
        args: &[Arg { name: "version", kind: ArgKind::Version, optional: false, default: None, flag: None, help: "a Node.js release, e.g. 24.23.0" }],
        steps: |v| {
            vec![Step::Builtin {
                label: "pin Node.js",
                shows: vec![
                    format!("curl -fsSL https://nodejs.org/dist/v{}/SHASUMS256.txt", v["version"]),
                    format!("write the node-v{0}-linux-x64.tar.xz and node-v{0}-win-x64.zip lines to {1}", v["version"], crate::dist::NODE_HASHES),
                    format!("write {} to .nvmrc", v["version"]),
                ],
                f: crate::dist::bump_node,
            }]
        },
    },
    Task {
        id: "dist",
        tab: "Release",
        title: "Build the release package for this OS",
        what: "Builds the wasm package, the native programs and the web app (Next standalone server), fetches the pinned Node.js (.nvmrc, SHA-256 checked against xtask/node-sha256.txt), then assembles dist/voter-stark-<version>-<os>-x64[-avx512|-native|-compat]/ (start script, README.txt, cpu.txt, bin/, node/, web/) and archives it (.tar.gz on Linux, .zip on Windows) with a .sha256 file. --cpu picks the CPU the programs are built for (default avx2; the start script refuses to run on a CPU without the needed instructions). The release workflow runs this on Linux and Windows, plus --cpu avx512 on Linux. Stop a running dev server first.",
        estimate: "~3–6 min",
        long_running: false,
        args: &[CPU_ARG],
        steps: |v| {
            let mut s: Vec<Step> = ["build wasm", "build native", "build web"].iter().flat_map(|id| steps_of(id, v)).collect();
            // A package must not ship a dependency with a licence outside the allow-list.
            s.push(licenses_step());
            let node = crate::dist::NodeDist::here();
            let (url, file, stem) = match &node {
                Ok(n) => (n.url(), n.file.clone(), n.stem.clone()),
                Err(e) => (format!("({e})"), "<node archive>".into(), "<node>".into()),
            };
            s.push(Step::Builtin {
                label: "fetch and verify Node.js (pinned in .nvmrc)",
                shows: vec![
                    format!("curl -fsSL -o dist/.cache/{file} {url}   (skipped when already in dist/.cache/)"),
                    format!("check its SHA-256 against {}", crate::dist::NODE_HASHES),
                    format!("tar -x{}f dist/.cache/{file} {stem}/{} {stem}/LICENSE", if cfg!(windows) { "" } else { "J" }, if cfg!(windows) { "node.exe" } else { "bin/node" }),
                ],
                f: crate::dist::fetch_node,
            });
            s.push(Step::Builtin {
                label: "assemble and archive the package",
                shows: vec![
                    format!("copy {}/release/{{aggregator, verify-election, voter_stark → voter-stark}} → dist/<name>/bin/", crate::cpu::of(v).target_dir.unwrap_or("target")),
                    "write cpu.txt (the CPU flags the programs need)".into(),
                    "copy web/.next/standalone (without node_modules/sharp and node_modules/@img: unused, LGPL libvips), web/.next/static, web/public → dist/<name>/web/".into(),
                    "copy dist/.cache/<node>/{node, LICENSE} → dist/<name>/node/".into(),
                    "write start.sh (Linux) or start.cmd (Windows) and README.txt".into(),
                    "tar -czf <name>.tar.gz <name>   (Windows: tar -a -c -f <name>.zip <name>; in dist/)".into(),
                    "write <archive>.sha256".into(),
                ],
                f: crate::dist::assemble,
            });
            s
        },
    },
    Task {
        id: "smoke-dist",
        tab: "Release",
        title: "Unpack a release archive and check that it runs",
        what: "Checks the archive's SHA-256, unpacks it into a temporary folder, runs the packaged CLI election and verify-election on its result, starts the web server with the packaged start script and requests /, /api/info (version, aggregator found), /worker.js and the wasm file. Then stops the server and deletes the folder.",
        estimate: "~1 min",
        long_running: false,
        args: &[Arg { name: "archive", kind: ArgKind::Dist, optional: false, default: None, flag: None, help: "an archive in dist/" }],
        steps: |v| {
            vec![Step::Builtin {
                label: "unpack and run the package",
                shows: vec![
                    format!("check {} against its .sha256", v["archive"]),
                    format!("tar -xf {}   (in a temporary folder)", v["archive"]),
                    "bin/voter-stark 1, then bin/verify-election proofs/results/<folder>".into(),
                    "start.sh / start.cmd with PORT=<free port>; GET / , /api/info, /worker.js, /pkg/voter_stark_wasm_bg.wasm".into(),
                ],
                f: crate::dist::smoke,
            }]
        },
    },
    // ---- GitHub ----
    Task {
        id: "remote ci",
        tab: "GitHub",
        title: "Run the CI workflow on GitHub and watch it",
        what: "Starts .github/workflows/ci.yml on the current branch (as pushed to GitHub) and follows it until it ends. --windows also runs the Windows jobs. Uses the GitHub CLI (gh); counts against the Actions usage.",
        estimate: "~6–15 min",
        long_running: false,
        args: &[Arg { name: "windows", kind: ArgKind::Flag, optional: true, default: None, flag: Some("windows"), help: "also run the Windows jobs" }],
        steps: |v| {
            let extra = if v.contains_key("windows") { " -f windows=true" } else { "" };
            vec![Step::Builtin {
                label: "run ci.yml on GitHub",
                shows: vec![
                    format!("gh workflow run ci.yml --ref <current branch>{extra}"),
                    "gh run list --workflow ci.yml --limit 1   (find the new run)".into(),
                    "gh run watch <run id> --exit-status".into(),
                ],
                f: runner::remote_ci,
            }]
        },
    },
    Task {
        id: "remote heavy",
        tab: "GitHub",
        title: "Run the heavy tests on GitHub and watch them",
        what: "Starts .github/workflows/heavy.yml (aggregation + groups tests) on the current branch and follows it. The only way the heavy tests run on GitHub besides a release. Counts against the Actions usage (~20–40 min per OS).",
        estimate: "~20–40 min",
        long_running: false,
        args: &[Arg { name: "os", kind: ArgKind::Choice(&["linux", "windows", "both"]), optional: false, default: Some("linux"), flag: Some("os"), help: "which runners" }],
        steps: |v| {
            vec![Step::Builtin {
                label: "run heavy.yml on GitHub",
                shows: vec![
                    format!("gh workflow run heavy.yml --ref <current branch> -f os={}", v["os"]),
                    "gh run list --workflow heavy.yml --limit 1   (find the new run)".into(),
                    "gh run watch <run id> --exit-status".into(),
                ],
                f: runner::remote_heavy,
            }]
        },
    },
    Task {
        id: "gh-status",
        tab: "GitHub",
        title: "Recent workflow runs",
        what: "Lists the last 10 GitHub Actions runs of this repository (needs the GitHub CLI, logged in with `gh auth login`).",
        estimate: "~2 s",
        long_running: false,
        args: NONE,
        steps: |_| vec![run(".", "gh", &["run", "list", "--limit", "10"])],
    },
];

pub fn all() -> &'static [Task] {
    TASKS
}

pub fn validate(spec: &Arg, v: &str) -> Result<(), String> {
    match spec.kind {
        ArgKind::Int { min, max } => match v.parse::<i64>() {
            Ok(n) if (min..=max).contains(&n) => Ok(()),
            _ => Err(format!("must be an integer in {min}..={max}")),
        },
        ArgKind::Version => is_version(v).then_some(()).ok_or_else(|| "must look like 1.2.3 or 1.2.3-rc.1".into()),
        ArgKind::Tag => v
            .strip_prefix('v')
            .filter(|s| is_version(s))
            .map(|_| ())
            .ok_or_else(|| "must look like v1.2.3 or v1.2.3-rc.1".into()),
        ArgKind::Choice(c) => c.contains(&v).then_some(()).ok_or_else(|| format!("must be one of {}", c.join(", "))),
        ArgKind::Flag => (v == "true").then_some(()).ok_or_else(|| "is a switch without a value".into()),
        ArgKind::Result => inside(v, "proofs/results", |p| p.is_dir() && p.join("election.json").is_file()),
        ArgKind::Dist => inside(v, "dist", |p| {
            p.is_file() && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".tar.gz") || n.ends_with(".zip"))
        }),
    }
}

pub fn is_version(s: &str) -> bool {
    let (core, pre) = s.split_once('-').map_or((s, None), |(c, p)| (c, Some(p)));
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|p| !p.is_empty() && p.len() <= 32 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'))
}

/// `v` must name an existing path directly inside `<root>/<parent>/` that satisfies `ok`.
fn inside(v: &str, parent: &str, ok: impl Fn(&Path) -> bool) -> Result<(), String> {
    let root = runner::root();
    let base = root.join(parent).canonicalize().map_err(|_| format!("{parent}/ does not exist yet"))?;
    let p = root.join(v).canonicalize().map_err(|_| format!("{v} does not exist"))?;
    if p.parent() == Some(base.as_path()) && ok(&p) {
        Ok(())
    } else {
        Err(format!("must be an entry of {parent}/"))
    }
}

/// Every task, for the panel: steps built from the defaults (required arguments as `<name>`).
pub fn list_json() -> Value {
    let tasks: Vec<Value> = all()
        .iter()
        .map(|t| {
            let mut v = Values::new();
            for a in t.args {
                match (a.default, a.optional) {
                    (Some(d), _) => {
                        v.insert(a.name.into(), d.into());
                    }
                    (None, false) => {
                        v.insert(a.name.into(), format!("<{}>", a.name));
                    }
                    (None, true) => {}
                }
            }
            let mut j = plan_json(t, &v);
            let args: Vec<Value> = t
                .args
                .iter()
                .map(|a| {
                    let (kind, extra) = match a.kind {
                        ArgKind::Int { min, max } => ("int", json!({ "min": min, "max": max })),
                        ArgKind::Version => ("version", json!({})),
                        ArgKind::Tag => ("tag", json!({})),
                        ArgKind::Choice(c) => ("choice", json!({ "choices": c })),
                        ArgKind::Result => ("result", json!({})),
                        ArgKind::Dist => ("dist", json!({})),
                        ArgKind::Flag => ("flag", json!({})),
                    };
                    let mut o = json!({ "name": a.name, "kind": kind, "optional": a.optional, "default": a.default, "flag": a.flag, "help": a.help });
                    o.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
                    o
                })
                .collect();
            let o = j.as_object_mut().unwrap();
            o.insert("tab".into(), json!(t.tab));
            o.insert("title".into(), json!(t.title));
            o.insert("what".into(), json!(t.what));
            o.insert("estimate".into(), json!(t.estimate));
            o.insert("longRunning".into(), json!(t.long_running));
            o.insert("args".into(), json!(args));
            j
        })
        .collect();
    json!({ "format": "xtask-tasks/v1", "tabs": TABS, "tasks": tasks })
}

/// The steps of a task for these values: `{ id, argv, steps: [{ label, commands }] }`.
pub fn plan_json(t: &Task, v: &Values) -> Value {
    let steps: Vec<Value> = (t.steps)(v).iter().map(|s| json!({ "label": s.label(), "commands": s.shows() })).collect();
    json!({ "id": t.id, "argv": argv(t, v), "steps": steps })
}

/// The `cargo xtask …` command line that runs this task with these values.
pub fn argv(t: &Task, v: &Values) -> Vec<String> {
    let mut out: Vec<String> = t.id.split(' ').map(String::from).collect();
    for a in t.args.iter().filter(|a| a.flag.is_none()) {
        if let Some(x) = v.get(a.name) {
            out.push(x.clone());
        }
    }
    for a in t.args.iter().filter(|a| a.flag.is_some()) {
        match (a.kind, v.get(a.name)) {
            (ArgKind::Flag, Some(_)) => out.push(format!("--{}", a.flag.unwrap())),
            (_, Some(x)) if a.kind != ArgKind::Flag => {
                out.push(format!("--{}", a.flag.unwrap()));
                out.push(x.clone());
            }
            _ => {}
        }
    }
    out
}
