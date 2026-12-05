# AGENTS.md

Context for AI coding agents working in this repo. Read `README.md` for the full picture.

## What this project is for

A research proof of concept for **private, post-quantum online voting eligibility**. It answers
three questions:

1. Can a registered voter prove "I am on the voter list and have not voted yet" **without revealing
   who they are**, using only hash-based (post-quantum) cryptography, fast enough to run in an
   ordinary browser?
2. Can all ballots of an election be compressed into **one proof** that anyone can verify: the
   right voter list, the right election, no double votes, a correct tally?
3. Can each voter check that **their own** vote was counted, without seeing anyone else's?

It is **not audited and not for real elections**. The cryptography is Plonky3 STARKs (uni-stark
with hiding FRI, Poseidon2 over BabyBear), Plonky3-recursion for aggregation, and ML-DSA-65
(FIPS 204) signatures. There are no elliptic curves or factoring, hence post-quantum.

## How it works (roles and flow)

1. **Registrar.** Gives each of the `2^d` voters a secret and builds a Poseidon2 Merkle tree
   whose leaves are `H(secret)`; the depth `d` is 1–16, default 3 (1–10 recommended, 11–16
   experimental: the web app asks for confirmation). It signs
   `(election_id, depth, root)` with ML-DSA-65.
2. **Voter (browser, wasm).** First checks that the root really comes from the registrar.
   - The registrar publishes its key fingerprint (SHA-256 of the ML-DSA-65 public key) and the
     election id on a trusted channel.
   - The voter's device receives an *election package* (root, signature, registrar key, own
     secret and path) and checks four things: the key matches the fingerprint, the election id
     matches, the signature covers `(election_id, depth, root)`, and its own leaf plus path give
     that root.
   - Otherwise it refuses to prove.
   - Then it proves in zero knowledge "my leaf is in the signed tree" and publishes a nullifier
     `H(secret, election_id)` and a vote. The proof reveals nothing else.
3. **Ballot box (browser worker).** Verifies each ballot STARK against the signed root and
   depth, rejects a nullifier it has already seen, and tallies.
4. **Aggregator (native server job).** Takes any number of ballots up to 1,024. It sorts them by
   nullifier key and splits them into groups of at most 32 slots that fit a memory budget
   (default 24 GB; several groups are proven at once when they fit).
   - Each **group proof** verifies its ballot STARKs *inside* a recursive circuit and proves its
     nullifier keys strictly increase and end below the next group's first key.
   - Group proofs are **merged** pairwise (state-transition composition: left final state ==
     right initial state) into one proof of
     `(eligibility_root, election_id, receipt_commitment, tally, count)`.
   - Each ballot gets a receipt: its group and a Merkle path in that group's receipt tree.
   - So double votes are ruled out *by the proofs*, inside a group and across group borders.
5. **Anyone.** Verifies with keys derived independently from the circuits:
   `verify-election <proofs/results/…>` checks the signature, every group and merge proof, the
   group chain and the receipt roots.
6. **Each voter.** Checks their own `(nullifier, vote)` against their group's receipt root, and
   that the published group roots fold to the proven `receipt_commitment`.
7. **Optional: Ethereum.** `chain/` stores the (merged) aggregate proof permanently on Ethereum:
   SSTORE2 data contracts, plus a `ProofRegistry` keyed by receipt commitment.

## Components

| Part | What it does | Runs where |
|---|---|---|
| `src/` (crate `voter_stark`) | Merkle tree, ballot AIR and STARK, registrar, ballot box, receipts, proof storage. Aggregation is behind feature `aggregation`. | library |
| `src/bin/aggregator.rs` | JSON stdin→stdout aggregation service used by the web app | server, native |
| `src/main.rs` | CLI demo of the whole flow, including attacks | native |
| `wasm/` | wasm-bindgen wrapper (`Election`, `prove_ballot`, `verify_receipt`), built **without** `aggregation` | browser |
| `web/` | Next.js test bench (below), Web Workers, the background aggregation job API | browser + Node server |
| `chain/` | Stores aggregate proofs on Ethereum (Foundry contracts + `voter-chain` CLI); see `chain/README.md` | Ethereum / anvil |
| `xtask/` | `cargo xtask`: every build, test, demo, release and GitHub task (the single source for CI and the panel) | developer machine, CI |
| `devtools/` | Local web panel for the xtask tasks (`node devtools/panel.mjs`) | developer machine |
| `.github/workflows/` | `ci.yml` (fast), `heavy.yml` (by hand), `release.yml` (tag → Linux/Windows packages, plus Linux AVX-512) | GitHub Actions |

### What the web app is for

`web/` is a **test bench**, not a voting product. It has four sections:
- **Run test:** walks through one election in 4 guided steps (setup → ballots → aggregate →
  receipts and verdict). Each step explains what happens and what it proves.
- **Security tests:** a checklist suite of 46 attacks (52 checks with the circuit-only variants)
  that try to sneak false data past the voter's own root check, the ballot box, the aggregator, the aggregate verifier and the
  receipt check. Each must be rejected.
- **Benchmarks:** browser proving with 1 vs N workers, and a depth sweep of aggregation time and
  memory.
- **Reports:** HTML, Excel and JSON reports, run history, comparison.

### Current state and focus

- Done: runtime tree depth; recursive aggregation; per-voter receipts; the web test bench with
  the security suite, benchmarks and reports; aggregate-proof storage on Ethereum.
- Focus: clarity of the web test bench and test coverage of the attack surface.
- Non-goals and simplifications:
  - no anonymous network layer;
  - the demo generates every voter secret in one browser;
  - 3 candidates;
  - at most 1,024 ballots per aggregation (`MAX_TURNOUT_DEPTH = 10`);
  - not audited.

## Map

- `src/tree.rs`: Merkle tree with runtime depth, `DEFAULT_DEPTH`/`MIN_DEPTH`/`MAX_DEPTH` (16),
  `RECOMMENDED_MAX_DEPTH` (10), `MAX_TURNOUT_DEPTH` (10: ≤ 1,024 ballots per aggregation),
  `MAX_GROUP_DEPTH` (5: ≤ 32 slots per group) (`DEPTH`/`NUM_LEAVES` are the default-depth aliases).
- `src/air.rs`: `VoterAir::new(depth)` (`Default` = depth 3), trace generation, ballot
  public-value layout `pv`. Selector columns (`depth + 2`) are the last columns of each row.
- `src/stark.rs`: the leaf (ballot) STARK `Config` and `fri_params`. It holds the
  recursion-only `LeafRecursionParams` behind `#[cfg(feature = "aggregation")]`.
- `src/aggregate.rs` *(feature `aggregation`)*:
  - `FriRecursionConfig for Config`, a BabyBear port of upstream `koala_bear_d4_poseidon2_salted`;
  - the non-hiding output config `AggConfig`;
  - the group circuit `build_group_circuit(tree_depth, group_depth)`: verifies `2^group_depth`
    ballot slots (empty slots repeat slot 0 and are masked by public `act` bits), strictly
    increasing 62-bit nullifier keys (`decompose_to_bits` + bitwise `less_than`), last key <
    public `next_key`, tally onto `init_tally`, group receipt root folded into `init_acc`;
  - statement layout `agg_pv` (45): `[initial state (22), final state (22), count]`, a state being
    `key[2], root[8], election_id, tally[3], acc[8]`; `AggregateStatement` (`for_group`, `chain`,
    `check_election`, `tally()` = final − initial, `receipt_commitment()`);
  - `GroupProver` (one built circuit, many groups), `verified_sorted_children`, `sort_ballots`;
  - `aggregate`, `aggregate_for_root` (one group, ≤ 32), `aggregate_unchecked` (test-only),
    `AggregateVerifier` (`derive_group(tree_depth, group_depth)`, `derive_for(d)` = `(d, d)`).
- `src/merge.rs` *(feature `aggregation`)*: 2→1 merges with the public
  `TrustedPreparedAggregation::new_state_transition` (no fork); merge keys are cached by child
  shapes; `merge_all`, `verify_tree` (rebuilds every merge key from the group key), `pairs`.
- `src/election.rs` *(feature `aggregation`)*: `GROUP_RAM_GB`/`MERGE_RAM_GB` (measured),
  `options_for_budget`, `Plan` (sort and split), `aggregate_election` (parallel groups, checkpoints
  `group-<i>.bin/.json`, reused only if the statement matches and the proof verifies),
  `merge_groups`, `verify_groups`.
- `src/bin/verify_election.rs`: the `verify-election` CLI (independent check of a saved result,
  time and peak RAM per step; `--registrar-key` pins the official key).
- `src/publish.rs`: where results are saved (`RESULTS_DIR`, `WORK_DIR`, `CHECKPOINTS_DIR`),
  `result_dir`, `save_result` (aggregator and CLI), `proof_path` (for `verify-election`),
  `checkpoint_dir` (confines checkpoints to `proofs/work/checkpoints/`),
  `proofs/README.md`.
- `src/receipts.rs`: receipt tree (`Receipts::padded` for groups with empty slots),
  `receipt_commitment(group_roots)`, `verify_receipt_in(…, group, group_roots, commitment)`,
  `verify_receipt`, `encode_path`/`decode_path`
  (`path_u32s(depth) = 9·depth` u32s; the depth follows from the length).
- `src/package.rs`: the voter-side election-package check.
  - `check_election_package`: ML-DSA-65 signature, plus leaf + path → signed root.
  - `prove_with_package`: refuses on any error, otherwise proves against the signed root.
  - `encode_key`/`decode_key`: the 1952-byte registrar key.
  - Comparing the published fingerprint and election id is the caller's job (`worker.js`).
  - `Registrar::sign_root` (`registry.rs`) only stages rogue-registrar attacks.
- `src/hash.rs`: native Poseidon2. Every hash is one width-16 permutation truncated to 8.
- `src/bin/aggregator.rs`: JSON stdin→stdout service run by the web job queue
  (`web/app/api/aggregate/jobs.ts`). Prints `stage: …` progress lines on stderr. Proofs come as
  byte arrays or base64. Options: `budgetGb`, `maxGroupDepth`, `parallel`, `merge`,
  `checkpointDir` (a folder inside `proofs/work/checkpoints/`, set by `jobs.ts`; anything else is
  refused because the folder is deleted after a successful run). The budget is lowered to
  `MemAvailable` at job start (response: `budgetGb`, `budgetRequestedGb`, `freeMemGb`) unless
  `AGGREGATOR_IGNORE_FREE_MEM=1`; the setup step warns when the server has less free. Peak RAM is reset and read per
  stage (`ram.{prove,merge,derive,verify,mergeVerify}Kb`). Saves one result folder
  `proofs/results/<date>_<time>_e<eid>_<n>-ballots_<commitment[..8]>/` (`src/publish.rs`):
  `final.bin|json` (the final proof), `election.json`, `groups/`, `merges/`, `ballots/`. Flags for the attack UI:
  `skipPrechecks` (no native child verification, so the circuits alone must reject a bad batch)
  and `aggregateAttacks` (after the honest verify: flipped bytes in a group proof, edited
  statements, groups out of order, first group dropped, inflated tally on the merged proof; the
  response gets `attacks[{ name, rejected, detail }]`).
  - Optional `registrarKey`: verify the signed root before any proving (also with
    `skipPrechecks`; the web app omits it only for "circuit alone" batch tests).
  - **Parent watchdog** (Unix): exits within about 0.5 s when its parent (the Next server) dies,
    even after `kill -9`. `AGGREGATOR_NO_PARENT_WATCH=1` disables it.
  - Write to stderr after the parent is gone with `let _ = writeln!(…)`, never `eprintln!`:
    stderr is then a broken pipe, and `eprintln!` would panic the watchdog thread instead of
    exiting.
- `wasm/src/lib.rs`: wasm-bindgen API (`Election::new(depth)`, `leaves()`, `submit`,
  `check_proof` (ballot-box checks minus the nullifier set, records nothing),
  `registrar_key()`, `path(i)`, `check_election_package`, `prove_ballot_signed` (the voter
  device; the web app always uses it), `prove_ballot` (unchecked, attack ballots only),
  `rogue_package(leaves, eid, depth, voter)` (security tests: a voter list signed by a new rogue
  registrar; returns that voter's path), `verify_receipt(nf, vote, path, group, group_roots,
  commitment)`, `min_depth`/`max_depth`/`default_depth`/`recommended_max_depth`/
  `max_turnout_depth`/`max_group_depth`).
- `web/app/api/aggregate/jobs.ts`: the background job queue (API contract under Web notes).
  `platform.ts` next to it holds everything OS-specific about the CPU: temperature sensors
  (`readTemps`: package + cores, never throws, 3 s timeout), pause/resume, priority and the
  leftover-aggregator check (Linux and Windows). `web/app/api/thermal/route.ts` serves one reading
  for the live chart and the pre-start check.
- `src/cpu.rs`: `simd_level()` (avx512 | avx2 | none, from `cfg!(target_feature)`) and
  `cpu_guard()`, called first in the three `main`s (clear message instead of SIGILL).
  `aggregator --build-info` prints `{ simd, cpu: { avx2, avx512 } }` (checked before `cpu_guard`,
  so it answers on any CPU); `jobs.ts` `aggregatorBuild()` reads it once per binary mtime.
- `xtask/src/cpu.rs`: the `--cpu` builds (table in README "CPU builds"), `cpu.txt`, the CPU
  flags a package needs.
- `web/public/worker.js`: worker commands.
  - `ping` (depth limits), `setup { depth, voters }` (also returns `registrarKey`, `fingerprint`,
    and `paths` only for the listed voters: all paths at depth 16 would be ~37 MB), `paths`.
  - `prove { pkg, pinned: { fingerprint, electionId }, secret, path, vote }`: the voter device.
    It replies `refused: "Err(…)"` instead of proving when the package does not check out.
  - `checkPackage` (`result` with the pinned checks, `raw` without), `proveUnchecked` (attacker
    software), `roguePackage`.
  - `submit`, `checkProof`, `tally`, `checkReceipt`. `checkReceipt` replies `found`; never put a
    result in the reply's `ok` field, which is the protocol status.
- `web/app/page.tsx`: the header (sections **Run test · Security tests · Benchmarks · Reports**,
  glossary, Auto/Light/Dark theme), one collapsed console docked at the bottom, and three
  independent `Session`s:
  - run: the guided election;
  - suite: the security tests' own election (depth 2, 3 of 4 voters vote, aggregated in groups
    of 2 with one merge, so the group and merge attacks apply);
  - bench: throwaway elections.

  Only one action runs at a time across all three. Pieces:
  - `web/app/lib/stages.ts`: a `Session` is a coordinator worker holding the wasm `Election`,
    plus the accepted ballots and cached foreign elections. Actions:
    - `createElection`, `proveAll`;
    - `aggregate`/`followAggregate`/`loadJob` (background job, polling with retries);
    - `checkReceipts`;
    - attacks `ballotAttack`/`batchAttack`/`receiptAttack`, which return the graded `AttackRow`;
    - `benchmark`, `depthSweep`.

    `action()` runs one at a time and logs failures. State is `AppState` (`lib/types.ts`).
  - `web/app/lib/tests.ts`: the security test catalog (id, group, title, what we try, why it
    matters, expected), plus presets Quick, Standard and Full.
  - `web/app/lib/suite.ts`: `runSuite` sets up prerequisites (election, honest ballots, honest
    aggregate with `aggregateAttacks`), runs the selected tests and grades each one:
    PASS = rejected, FAIL = accepted (a vulnerability), ERROR = could not run, N/A (`skipped`) = not
    applicable to this election. The honest aggregate always has at least two groups
    (`suiteGroupDepth`: groups of 2 up to 8 ballots, else one size below a single group), so the
    group and merge tests apply from 3 ballots on; `g-dup-groups` copies the 3rd-lowest key over the
    lowest, which puts the copies in two groups for any count ≥ 3.
  - `web/app/lib/verdict.ts`: the summary verdict lines. `lib/estimates.ts`: measured time/RAM
    per depth, used for every estimate. `lib/glossary.ts`: plain-language terms.
  - `web/app/lib/workers.ts`: `call()` (rejects on worker crash/termination), `fetchJson`, `step()`.
  - `web/app/lib/report.ts`: report schema `voter-stark-report/v1`, HTML report (self-contained,
    embeds its JSON for re-import), history (localStorage), import, comparison rows.
  - `web/app/lib/xlsx.ts`: dependency-free `.xlsx` writer (stored zip + SpreadsheetML).
  - `web/app/components/`:
    - `RunWizard` + `run/*Step.tsx`, `SecurityTests`, `Benchmarks`, `ReportsTab`, `HistoryCard`;
    - `VerdictCard`, `Explainer` (+ `Status`), `Term` + `GlossaryPanel`, `ThemeSwitch`;
    - `ConsolePanel` (tabs Technical log · Temperature), `ThermalPanel` (live package/core chart,
      polls `/api/thermal` only while shown; geometry and the report's SVG in `lib/thermalChart.ts`),
      `ServerCard`, `ui.tsx`;
    - `ServerJobPanel.tsx` (`ServerJobBar`): while a server job runs, one status line in the
      header, shown from every section. It has the pid, the build, elapsed, expected time and progress
      (`jobProgress` from the stage lines; the time limit only as a warning in its last 20 %), a **■ Stop**
      (kill) button and a "▸ Job details" toggle. The details are folded by default (the choice
      is remembered in localStorage) and contain:
      - the time limit with +10 min / No limit;
      - "keep running if I close this page";
      - copyable `kill <pid>` / `kill -9 <pid>` / `ps -p` commands, with `pgrep` / `pkill` folded
        further;
      - live CPU controls (PATCH): thermal guard on/off, lower and upper limit, low priority (can
        only be switched on), the sensor and what the guard did so far.

      The line also shows the CPU temperature, "running N% (target 85 °C)" with the guard on,
      "CPU – (no reading)" without a reading, and "⏸ Stopped" with a **▶ Resume now** button
      (switches the guard off) while it is stopped at the upper limit.

      It replaces the header's "Running: … [Cancel]" line while the job runs. Keep it compact; it
      must not push the page content down.

    Styling is in `app/globals.css`: high-contrast light and dark tokens (`data-theme` on
    `<html>`, applied before paint by `layout.tsx`). Status is always shown as a word plus an
    icon.
- `tests/package.rs`: 2 voter-side election-package tests (honest proves; forged root, wrong
  key, wrong path, swapped secret are refused).
- `tests/negative.rs`: 15 ballot tests (default depth). `tests/depth.rs`: 5 runtime-depth tests.
  `tests/aggregation.rs`: 12 aggregation tests (they share one aggregate and serialize heavy
  work through a mutex), plus `--ignored` slow ones at depths 1 and 4.
  `tests/groups.rs`: 6 group tests (partly filled group, chain, double vote across a group
  border rejected by the circuit alone, odd turnout merged + `verify_tree` + receipts,
  checkpoint resume, and the `aggregator` binary's output checked by `verify-election`, which
  must reject a copy with an edited statement).

## Commands

Everything goes through `cargo xtask` (`xtask/`, alias in `.cargo/config.toml`):
- `cargo xtask help` lists the tasks;
- `cargo xtask plan <task> [args]` prints a task's commands without running them;
- `node devtools/panel.mjs` is the same set of tasks as a local web page.

```bash
cargo xtask test fast        # negative, depth, package, unit tests; no-default-features; wasm build + no p3-recursion in wasm (~3 min)
cargo xtask test heavy       # aggregation + groups tests (~10 min, ~2.5 GB RAM): run before pushing src/ or tests/ changes
cargo xtask test web         # npm ci/install, wasm-pack, tsc --noEmit, next build
cargo xtask test chain       # forge test + chain cargo test (Ethereum proof storage)
cargo xtask smoke            # CLI election at depth 1 + verify-election on its result
cargo xtask ci               # fast + web + chain + smoke (= GitHub CI);  cargo xtask all = ci + heavy
cargo xtask build all        # build wasm (web/public/pkg), build native (aggregator, verify-election, CLI), build web
cargo xtask build native --cpu avx512       # also native / generic: own target folder, never touches target/release
cargo xtask demo [<depth> [<turnout>]]      # CLI demo incl. groups + merge (default depth 3)
cargo xtask verify proofs/results/<folder>  # verify-election: independent check
cargo xtask dev [--cpu …]    # next dev (without the AI-agent env variables); --cpu = that build's aggregator
cargo xtask dist [--cpu …]   # release package for this OS in dist/ (+ .sha256), with the pinned Node.js
cargo xtask smoke-dist dist/<archive>       # unpack elsewhere, run CLI, verify-election, start script, HTTP checks
cargo xtask bump <version> / release-check v<version> / bump-node <node version>
cargo xtask remote ci [--windows] / remote heavy [--os linux|windows|both] / gh-status   # GitHub (gh CLI)
cargo test --release --test aggregation -- --ignored --test-threads=1   # depths 1 and 4 (slower, more RAM)
```

Always build and test with `--release`; recursion is unusably slow in debug.

## CI, releases and the developer panel

- `.github/workflows/`:
  - `ci.yml`: fast tests, smoke and the panel self-test on push to master and on PRs. It skips
    `*.md`-only pushes and cancels superseded runs. Windows runs only on master pushes,
    releases and by hand.
  - `heavy.yml`: only by hand and from releases. The user's Actions usage is limited, so never
    add heavy work to push or PR triggers.
  - `release.yml`: on tag `v*`. It runs every test on both OSes, `dist` on Ubuntu 24.04 and
    Windows plus `dist --cpu avx512` on Ubuntu 24.04, then `smoke-dist` on 24.04, 26.04 and
    Windows (the AVX-512 package runs fully only on a runner with AVX-512, otherwise a partial
    check). Last it publishes the archives, `SHA256SUMS`, a "which package" note and the build
    attestation.
- **CPU builds.** `.cargo/config.toml` builds native code for x86-64-v3 (AVX2): Plonky3's
  BabyBear field is vectorized only with `target_feature`s set. Tests, CI and the standard
  packages use it. `--cpu avx512|native|generic` sets `RUSTFLAGS` (replaces the config) and
  `--target-dir target/<cpu>`; it must never write `target/release`. `Cmd.env` carries such
  variables (shown before the command in `plan` and the panel).
- **Workflows only call `cargo xtask` tasks.** Put the logic in `xtask/src/tasks.rs` (a new
  task shows up in `help`, `plan`, `list --json` and the panel), not in YAML.
- Actions are pinned by commit SHA. Every job has `timeout-minutes`.
- `rust-toolchain.toml` pins the compiler (1.100) for local builds and CI. Update it on
  purpose, together with a full `cargo xtask all`.
- Release package: `web/next.config.ts` has `output: "standalone"`. `jobs.ts` and `/api/info`
  read these variables, all set by the package's start script:
  - `VOTER_STARK_HOME`: root for `proofs/` and the aggregator's working directory;
  - `AGGREGATOR_BIN`;
  - `VOTER_STARK_VERSION`.

  Without them the server uses the repository and `target/release/aggregator`. The packaged
  server listens on `127.0.0.1`.
- The package bundles Node.js in `node/`; the start scripts never use an installed Node.
  - Version: `.nvmrc`. CI's setup-node reads it too (`node-version-file`).
  - SHA-256 of the official linux-x64 / win-x64 archives: `xtask/node-sha256.txt`.
  - `dist` refuses a download with another hash. Change both files only with
    `cargo xtask bump-node <version>`.
  - `smoke-dist` checks `/api/info` `node` against the bundled binary and `.nvmrc`. Keep
    setup-node out of the release smoke jobs.
- The package leaves out `web/node_modules/sharp`, `@img` and `@next/safe-image-optimization*`
  (`LEFT_OUT` in `xtask/src/dist.rs`; LGPL libvips, and MPL-2.0 `avif-parse` inside the
  declared-MIT worker binary; never loaded because `images.unoptimized` is set). If you add `next/image`,
  revisit this and its licence.
- **Licences of shipped dependencies** (`xtask/src/licenses.rs`): `cargo xtask licenses` must
  stay green. It runs in `test fast`, `test web` and `dist`.
  - Before adding a dependency to `src/`, `wasm/` or `web/` (production), check its licence
    against `ALLOWED`.
  - Never extend `ALLOWED` with a copyleft licence (GPL, LGPL, AGPL, MPL) to make it pass;
    remove the dependency instead, as with sharp.
  - `dist` writes `LICENSE.txt` (the root `License` file) and `THIRD_PARTY_LICENSES.txt`.
  - A package published without licence files needs an entry in `FALLBACK`, with its files
    under `xtask/licenses/<project>/`.
- `devtools/panel.mjs`:
  - zero dependencies; it binds to 127.0.0.1;
  - it checks the Host and Origin headers;
  - it runs only listed tasks, never git;
  - `--self-test` checks these guards.
- Paths that reach JSON or the web app use `/` on every OS (`publish::slash`). `jobs.ts`
  matches `^proofs/results/`.

## Rules and invariants

- **Don't change `tests/negative.rs` semantics.** Existing tests must keep passing.
- **Native and in-circuit hashing must match.** The circuit's Poseidon2 (`perm_digest` in
  `aggregate.rs`) must equal `hash.rs`. `in_circuit_poseidon2_matches_native` guards this.
- **The depth is part of the statement.** The registrar signs `(election_id, depth, root)`;
  verify ballots with `verify_eligibility_at(…, signed.depth())`, aggregates with
  `derive_group(depth, group_depth)`. A proof for one depth must never be checked against another
  depth's AIR. Keep `MAX_DEPTH` and `MAX_TURNOUT_DEPTH` in `src/tree.rs` and in
  `web/app/api/aggregate/route.ts` in sync, and `GROUP_RAM_GB`/`MERGE_RAM_GB` in
  `src/election.rs` and `web/app/lib/estimates.ts`.
- **Double votes are excluded by the proofs, not by the aggregator.** Group keys must stay
  strictly increasing and bounded by `next_key`; a merge must keep constraining left final ==
  right initial. Never move the nullifier check out of the circuits.
- **The ballot count is public, not bound to the ballot box.** Any turnout is a valid election;
  a dropped ballot is caught by comparing `count` with the ballot box (the web app does).
- **Leaf FRI params must keep `batch_proof_of_work_bits = 0`.** The recursive verifier rejects
  batch grinding. Changing leaf FRI params changes the circuit size: re-measure time and memory.
- **No recursion crates in wasm.** Aggregation code lives only behind
  `#[cfg(feature = "aggregation")]`. Never add `p3-recursion`, `p3-circuit*` or `p3-batch-stark`
  to `wasm/`; they make the wasm build take more than 35 minutes. Check with
  `cd wasm && cargo tree --target wasm32-unknown-unknown | grep p3-recursion` (must be empty).
- **Keep versions pinned.** All `p3-*` crates are `=0.9.0-rc.2`. Plonky3-recursion is pinned to
  git rev `3a69ba61f713c8400b14eb3d8f0e52caa13512c7`. Upgrade them together.
- **`AggConfig` must stay non-hiding.** With a salted preprocessing commitment,
  `AggregateVerifier::derive` could not reproduce the verifier key.
- **Fresh randomness per config.** Every config draws fresh OS randomness (`config()` in
  `stark.rs`). Never reuse seeds for hiding.
- **Reject non-canonical input.** All `u32` inputs from JS/JSON must be checked `< F::ORDER_U32`
  before becoming field elements.
- **Don't commit or push unless the user asks.**

## Web notes

- Read `web/AGENTS.md`: this Next.js version has breaking changes, so check
  `web/node_modules/next/dist/docs/` before using Next-specific APIs.
- API contract (background job, never runs recursion in wasm):
  - `POST /api/aggregate` with
    `{ root, rootSignature, registrarKey?, electionId, depth, ballots: [{ nullifier, vote, proof (bytes or base64) }; 1..=min(2^depth, 1024)], keepAlive?, budgetGb?, merge?, maxGroupDepth?, parallel? 1..=32, resumeOf?, cpu?, guardUnavailable? }`
    returns `202 { ok, jobId, status, stage }` immediately. The server sets `checkpointDir` to
    `proofs/work/checkpoints/<resumeOf ?? jobId>` (a client-sent `checkpointDir` is refused), so
    "Restart, reusing finished groups" skips groups an earlier job finished.
  - `GET /api/aggregate/<jobId>` returns
    `{ ok, id, depth, ballots, status: queued|running|done|error|cancelled, stage, stages[{name, at}], log[{at, line}],
    pid?, limitMs, deadlineAt?, keepAlive, lastPolledAt, cancelReason?, elapsedMs, cpu, cpuTempC?, cpuTempAvgC?, cpuSensor?,
    cores?[{label, c}], critC?, thermalNote?, duty, paused?{since, tempC, stage}, stoppedMs, hardStops, runShare?,
    tempSeries[{at, pkg, max}], guardUnavailable?, build?{simd}, expectedMs, result?, error? }`
    (`expectedMs`: estimate for its ballots and build; the job line shows it, not the time limit)
    (`log` = last 200 aggregator stderr lines). Every GET counts as "a page is watching".
  - `DELETE /api/aggregate/<jobId>` stops the job (SIGTERM, then SIGKILL after 5 s). Stopping a
    finished job answers 200 with its status.
  - `PATCH /api/aggregate/<jobId>` with `{ extendMinutes?: 1..120, noLimit?: true, keepAlive?: boolean,
    thermalGuard?: boolean, lowerC?, upperC?, lowPriority?: boolean }` (limits checked like POST's `cpu`).
    Answers `{ ok, …, note? }`: `note` says why a change was not applied (priority cannot be raised).
  - `GET /api/thermal`: `{ ok: true, at, pkg, sensor, cores[{label, c}], critC }` or
    `{ ok: false, at, reason, detail, text }`.
  - **CPU** (`jobs.ts` and `platform.ts`; settings `CpuSettings` in `lib/types.ts`):
    - the optional POST `cpu: { lowPriority?, thermalGuard?, lowerC? 60..=95, upperC? lowerC+5..=100 }`
      defaults to low priority on, **thermal guard off**, 85/95 (`DEFAULT_CPU`, checked by
      `cpuError`); it stays in the server (never sent to the aggregator);
    - **low priority:** `os.setPriority(pid, 10)` right after spawn (nice 10 / `BELOW_NORMAL`);
      mid-run it can only be switched on;
    - **thermal guard (experimental, opt-in; keep it so):** reads the temperature every 1 s,
      keeps a 15 s average and runs the aggregator `duty` of each second (0.1..1, adjusted every
      5 s toward `lowerC`); 2 readings ≥ `upperC` stop it until the average is ≤ `lowerC`
      (SIGSTOP/SIGCONT; Windows: `NtSuspendProcess` through the shared PowerShell helper);
    - stopped time moves `deadlineAt`; heat never cancels a job;
    - **a failed reading never stops or slows a job:** the guard runs it at full speed and logs one
      warning per outage, then works again when readings return. Before a job starts with the
      guard on, the page reads `/api/thermal` and asks "Start anyway, I'll watch it / Cancel"
      (`checkSensorBeforeStart` in `stages.ts`; the reason goes to the job as `guardUnavailable`);
    - `AGGREGATOR_FAKE_CPU_TEMP_FILE=<file>` replaces the sensor (tests; a missing file = no
      sensor; cores are derived from it).
    - **Every stop must be undone before a kill.** A Unix SIGTERM to a stopped process waits for
      SIGCONT, so `cancelJob` (`releaseGuard`) and the exit hook call `resumeSync` first.
    - While an aggregator runs, `proofs/work/active-aggregator.json` holds
      `{ pid, startTicks, bin, server: { pid, startTicks } }`. Once per server process (the first
      job, or `/api/info`), `stopLeftover` checks for a leftover from a hard-killed server: if it
      is still alive with the same start time and binary and its server is gone, it gets SIGCONT
      (its parent watchdog then exits), then SIGKILL after 3 s. It never touches a child of this
      server or of another running server sharing the folder.
  - **A user stop is not an error.** Cancel, ■ Stop and worker termination reject with
    `CancelledError` and log "stopped by you" as a warning. Never `console.error` an expected
    failure (it opens the Next.js dev overlay); `step()` uses `console.warn`.
  - `POST /api/aggregate/<jobId>/stop` is the `sendBeacon` target on `pagehide`; it ignores
    keep-alive jobs.
  - Optional POST fields `skipPrechecks`, `aggregateAttacks`, `registrarKey`, `budgetGb`, `merge`
    and `maxGroupDepth` are passed through to the aggregator.
  - **No rogue aggregation:** `jobs.ts` kills a job in each of these cases:
    - on DELETE, or on the page's beacon;
    - after 60 s without a status poll (crashed browser, sleeping laptop), unless `keepAlive`;
    - at its time limit: max(10 min, 4 × the expected time for its ballots and build, from
      `lib/estimates.ts`; × `GENERIC_SLOWDOWN` while the build is unknown), or
      `AGGREGATOR_TIME_LIMIT_S`; a user change (+10 min, No limit) is kept;
    - on SIGINT/SIGTERM/SIGHUP/exit of the Node server.

    A hard-killed server is covered by the aggregator's parent watchdog, and a paused aggregator
    (watchdog frozen) by the leftover check above. Each of these paths was verified by hand. The page's Cancel button also stops running server jobs.
  - `GET /api/info` returns the server's CPU model, cores, RAM, OS, Node, aggregator build time, git commit,
    `aggregatorBuild` (`{ simd, cpu }` or `{ error }`), and `cpuTempC` / `thermalSensor` (null: no reading;
    `/api/thermal` says why). The page passes the build to `setAggregatorBuild` (`lib/estimates.ts`,
    `BUILD_FACTOR`), so every estimate is for that build.
  - `result` is the aggregator's output: `{ ok, depth, turnout, groupDepth, parallel, merge, budgetGb,
    aggregateMs, buildMs, deriveMs, verifyMs, peakRssKb?, ram, verify, groups[{ statement, ballots,
    proofFile, proofBytes, proveMs, resumed }], merged?{ levels[][{ statement, proofFile, proofBytes, carried, buildMs?, proveMs?, verifyMs? }], mergeMs, deriveVerifyMs, verify }, build{ simd },
    proofBytes, proofFile, proofDir, ballotDir, ballotFiles[n], statement[45], receipts[n][9·g],
    receiptGroups[n], groupRoots[groups][8], attacks? }` with `n` = ballots in request order and
    `g` = group depth. Read the statement with `statementParts` (`lib/types.ts`).
  - Jobs run one at a time (memory). State is in memory on `globalThis`; finished jobs are also
    written to `proofs/work/jobs/<jobId>.json` (newest 50 kept, older ones and their checkpoint
    folders pruned), and a successful job's record
    is copied into its result folder as `job.json`.
  - The page retries a failed poll up to 10 times (not on 404), offers "Resume job" after a
    failure, and can load any job by id. Never let one failed poll abort a multi-minute run.
- Reports: HTML, Excel and JSON downloads built client-side from the run state. Device info is
  only what the user types into "Device notes"; the privacy toggle strips notes and server info.
  History keeps the last 20 reports in localStorage (without logs). Reports include the verdict,
  setup (root, leaves), the security suite with what/why/expected per test (`suite`), the
  benchmark (rows per tree depth) and group-size sweep (`sweep`), a glossary appendix and the
  merged log. At most 1,024 leaves are kept in a report. The schema stays
  `voter-stark-report/v1` (new fields are optional, so older reports still import).
  - Timing metrics come from `web/app/lib/distribution.ts` (pure: `dist` with nearest-rank
    percentiles, `bins`, `trend`, `provingMetrics`, `aggMetrics`, `stageParts`). Reports store
    them for JSON readers (`phases[].metrics`, `aggregation.metrics`), but displays always
    recompute from the rows (`phaseMetrics`, `aggMetricsOf`), so older reports get them too.
    A sum of prove times under parallel load is CPU time, not a 1-worker time: never present it
    as a speed-up (only a 1-worker benchmark gives that, `oneDevice`). Ballot rows carry
    `doneMs` (finish order; the proving clock continues across passes), the aggregation
    `groupRows`/`mergeRows`.
  - HTML layout rules: every section is `section()` (a `<details open>`); any list that can pass
    20 rows goes through `longTable()` (telling examples + "Show all N rows"; print shows the
    examples only); per-item bar charts only up to 32 items, histograms (`histogramHtml`) above.
- Time and memory estimates come from `web/app/lib/estimates.ts`; re-measure and update them
  when the circuits or FRI parameters change.
  Results go to `proofs/results/<…>/` (layout in `src/publish.rs` and README "Where results are
  saved"): `final.bin` is the final proof, each ballot goes to `ballots/<nullifier>.bin`
  (`proof_store` format, with the root signature embedded). Scratch data is in `proofs/work/`.
- The job runner (and `/api/info`'s `git` call) strips `LD_PRELOAD` before spawning children. Editor extensions inject Node
  addons that crash it.
- `web/public/pkg/` is generated; never edit it by hand.
- Next 16.4's CLI stops `next dev` with an upgrade advisory when it detects an AI agent in the
  environment (`experimental.agentUpgrade`, default `security`). Upgrading Next is the user's
  decision; to keep a dev server running from an agent shell, start it without the agent env
  variables (e.g. `env -u AI_AGENT -u CLAUDECODE … npx next dev`).

## Known gaps and next ideas

- There is no test where a forged child proof reaches the in-circuit verifier. Today the
  invalid-child case fails earlier, in FRI path reconstruction.
- At most 1,024 ballots per aggregation (32 groups, about 25–30 min with the AVX2 build). More would need a bigger
  `COUNT_BITS` (11 now) and longer runs, not a new design.
- Proving one group is single-threaded; the aggregator runs several groups at once when the
  memory budget allows. An optional `parallel` feature (`p3-circuit-prover/parallel`) could speed
  up each group.
- Two different voters with the same 62-bit nullifier key (about 2^-42 at 1,024 ballots) make
  the aggregation fail (`KeyCollision`); they never let a double vote through.
- Windows gaps:
  - the aggregator's parent watchdog (`watch_parent`) is Unix-only, so after a hard-killed
    server it runs on until the next server start stops it (leftover check);
  - the `MemAvailable` budget cap is Linux-only;
  - `publish::stamp()` falls back to UTC;
  - the CPU protection's Windows paths (PowerShell helper, WMI sensors incl. per-core
    temperatures, suspend/resume) are type-checked but were tested only on Linux, so check them
    on a real Windows machine;
  - there is no Windows AVX-512 package (Linux only) and no start-script CPU check on Windows (the
    programs' own `cpu_guard` covers it).
- The time estimates (`lib/estimates.ts`) are measured with the AVX2 build up to 64 ballots (2
  groups of 32 at once and one merge: 99 s, 16.7 GB peak) and extrapolated beyond; re-measure a
  full 1,024-ballot run and update them. `BUILD_FACTOR` scales them per build (AVX-512 0.7,
  generic 5.5).
