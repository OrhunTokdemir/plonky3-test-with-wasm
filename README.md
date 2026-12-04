# voter_stark

[![CI](https://github.com/OrhunTokdemir/plonky3-test-with-wasm/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/OrhunTokdemir/plonky3-test-with-wasm/actions/workflows/ci.yml)

Proof of concept: **private, post-quantum voter-eligibility proofs** with zero-knowledge STARKs
([Plonky3](https://github.com/Plonky3/Plonky3)), generated and verified **in the browser via
WebAssembly**, plus **recursive aggregation** of all ballot proofs into one proof that every voter
can check their own vote against.

> **NOT AUDITED.** Research code. Do not use for real elections.

- `2^depth` registered voters in a Poseidon2 Merkle tree; a leaf is `H(secret)`. The depth
  is chosen per election: 1–10 (up to 1,024 voters) is the recommended range, 11–16 (up to
  65,536 voters) is experimental and the web GUI asks for confirmation. Any number of the
  registered voters, up to 1,024, can vote in one aggregation.
- A voter proves "I know a secret whose leaf is in the tree with this root" and publishes a
  nullifier `H(secret, election_id)` (stops double voting) plus their vote. The proof reveals
  nothing else.
- The registrar signs `(election_id, depth, root)` with **ML-DSA-65** (FIPS 204). The signed
  depth selects the `VoterAir` that every ballot is verified against.
- Everything is hash-based (Poseidon2 over BabyBear, FRI): no elliptic curves or factoring.
- A native **aggregator** sorts all ballots by nullifier and splits them into groups of at most
  32 that fit a memory budget (default 24 GB). Each **group proof** verifies its ballot STARKs
  *inside a recursive circuit* ([Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion))
  and proves the nullifiers strictly increase, also into the next group. The group proofs are then
  **merged** pairwise into one proof of
  `(eligibility_root, election_id, receipt_commitment, tally, ballot count)`. Double votes are
  ruled out by the proofs themselves, inside each group and across group borders.
- Each voter gets a receipt (their group and a Merkle path) and checks **only their own**
  `(nullifier, vote)` against their group's receipt root, which the published group roots tie to
  the proven `receipt_commitment`.
- `verify-election` checks a published result from scratch: registrar signature, every group
  proof and merge proof against keys it derives itself, the group chain and the receipt roots.

## Architecture

```
 browser (web/, Next.js)                                         native Rust
 ───────────────────────────────────────────────                 ─────────────────────────────
 prover workers (wasm)  ──ballots──▶ coordinator worker (wasm)
   prove_ballot()                     Election: registrar +
                                      ballot box (verify each,
                                      reject double votes, tally)
        │ Aggregate phase (background job)
        ├── POST /api/aggregate ─────▶ app/api/aggregate/route.ts ─▶ jobs.ts queue ──stdin JSON──▶ target/release/aggregator
        │   ◀── 202 { jobId }                                                          sort, split into groups,
        └── GET /api/aggregate/<id> ─▶ app/api/aggregate/[id]/route.ts                 prove groups, merge 2→1 …
            (poll: stage, elapsed)     ◀──── statement + receipt paths ─────────────── derive keys, verify all
                                                                                       save proofs/results/<…>/
                                                                                       (final.bin, groups, ballots)
 voter-device worker (wasm)
   verify_receipt(own nullifier, own vote, own path, group, group roots, commitment)  → ✓ / ✗
```

Recursive aggregation runs natively because it is far too heavy for wasm. Compiling the
recursion crates for wasm takes more than 35 minutes, and one group proof peaks around 2.3 GB of
memory for 8 ballots and 9 GB for 32 (roughly linear in the group size). That is why ballots are
split into groups: memory depends on the group size, not on the number of voters. Next.js only
queues the aggregation as a background job and the page polls the job's stage; job records are
kept in `proofs/work/jobs/`, and finished group proofs in `proofs/work/checkpoints/<id>/` so a
stopped job can be restarted without proving them again (see
[Where results are saved](#where-results-are-saved)). Ballot proving and verifying and the
receipt checks stay in the browser.

### Where results are saved

Everything goes under `proofs/` (git-ignored). Every folder is created again when needed, so any
of them can be deleted; `proofs/README.md` repeats this table.

```
proofs/
  results/<date>_<time>_e<election>_<n>-ballots_<commitment[..8]>/   one folder per election
    final.bin      THE final proof (merged; or the only group's proof)
    final.json     its public statement (root, election id, tally, receipt commitment, count)
    election.json  signed election + group receipt roots: where verify-election starts
    groups/        one proof + statement per group
    merges/        the merge tree; its top proof is final.bin (absent without merging)
    ballots/       this election's ballot proofs, one per nullifier
    job.json       the web app's job record (log, timings, memory)
  work/
    jobs/          web job records, newest 50 kept
    checkpoints/   finished groups of a running or failed job; removed after success
```

| If you delete… | Effect |
|---|---|
| a folder in `results/` | That result is gone; nothing else depends on it. |
| `work/jobs/` | Old job ids can no longer be loaded in the web app. |
| `work/checkpoints/` | "Restart, reusing finished groups" proves those groups again. |
Check any result: `cargo run --release --bin verify-election -- proofs/results/<folder>`. Upload
`final.bin` to Ethereum with `chain/` (`voter-chain upload --proof …/final.bin` reads the receipt
commitment from `final.json` beside it).

### How double voting is ruled out across groups

1. The aggregator sorts all ballots by their nullifier key (the first two nullifier limbs, 62
   bits) and cuts the sorted list into groups.
2. A group proof shows that its keys strictly increase and that its last key is below a public
   `next_key`, which is the first key of the next group (the last group uses the maximum).
3. Its public statement is `[initial state, final state, count]`. A state is
   `(key, eligibility root, election id, tally, receipt commitment)`; the initial key is the
   group's first key, the final key is `next_key`.
4. A merge proof verifies two neighbouring proofs and that the left one's final state equals the
   right one's initial state. So the keys strictly increase over the whole election: the same
   nullifier cannot appear twice, not even in two groups. Without a merge, the verifier compares
   the public statements of neighbouring groups in the same way.

Two different voters whose 62-bit keys collide (probability about 2^-42 at 1,024 ballots) only
make the aggregation fail; they can never let a double vote through.

| Ballots | Groups (24 GB budget) | Peak RAM (estimate) | Time (estimate, 8 cores, AVX2 build) |
|---|---|---|---|
| 8 | 1 of 8 | ≈2.3 GB | ≈30 s |
| 32 | 1 of 32 | ≈9 GB | ≈1.5 min |
| 64 | 2 of 32, at once, merged 2→1 | 16.7 GB measured | 99 s measured (AVX-512: 71 s) |
| 128 | 4 of 32, 2 at once, merged 4→2→1 | 16.2 GB measured | ≈3.5 min |
| 1,024 | 32 of 32, 2 at once, merged in 5 levels | ≈19 GB | ≈25–30 min |

Times are for the standard AVX2 build on an i7-1165G7. A 32-slot group takes 50–55 s there
(AVX-512 build: 38 s; generic build: about 5.5× the AVX2 time). The 1,024 figure is extrapolated
from 64 ballots.

The planner counts ≈9.4 GB per 32-slot group; two groups proven at once peaked at 16.2 GB
(measured, 128 ballots at depth 10), so the estimate errs on the safe side.
Independent verification of a merged result rebuilds the keys and peaked at 0.53 GB.

The budget is a ceiling, not a promise: when the job starts, the aggregator lowers it to the
memory that is actually free (`MemAvailable`), so with browsers and an editor open on a 32 GB
machine it often proves one 32-slot group at a time (≈9 GB) instead of two. Set
`AGGREGATOR_IGNORE_FREE_MEM=1` to keep the requested budget anyway.

| Path | What |
|---|---|
| `src/air.rs` | `VoterAir::new(depth)`: one Poseidon2 permutation per row (leaf, `depth` Merkle levels, nullifier), vote range check, public-value layout `pv` |
| `src/stark.rs` | ZK uni-stark config (hiding FRI, salted Merkle), `prove_eligibility` / `verify_eligibility_at(depth)` |
| `src/hash.rs`, `src/tree.rs` | Native Poseidon2 hashes (leaf, compress, nullifier, receipt leaf) and the Merkle tree (`MIN_DEPTH..=MAX_DEPTH`, `RECOMMENDED_MAX_DEPTH`, `MAX_TURNOUT_DEPTH`, `MAX_GROUP_DEPTH`) |
| `src/registry.rs`, `src/ballot.rs` | Registrar (ML-DSA-65 signed root), `BallotBox` (verify, nullifier set, tally) |
| `src/proof_store.rs` | Portable ballot files `<result folder>/ballots/<nullifier>.bin` |
| `src/publish.rs` | Where results are saved: `proofs/results/<…>/` (final proof, groups, merges, ballots) and `proofs/work/` |
| `src/receipts.rs` | Receipt trees (one per group), `receipt_commitment`, `verify_receipt_in`, path encoding for wasm/JSON |
| `src/aggregate.rs` | *(feature `aggregation`)* recursion configs, the group circuit (sorted keys, masked empty slots), `GroupProver`, `AggregateStatement`, `AggregateVerifier::derive_group(tree_depth, group_depth)` |
| `src/merge.rs` | *(feature `aggregation`)* 2→1 merge proofs via state-transition composition, `merge_all`, `verify_tree` |
| `src/election.rs` | *(feature `aggregation`)* budget planner, sort and split, parallel group proving, checkpoints, `merge_groups`, `verify_groups` |
| `src/bin/aggregator.rs` | *(feature `aggregation`)* JSON stdin→stdout aggregator used by the web app |
| `src/bin/verify_election.rs` | *(feature `aggregation`)* `verify-election <proofs/results/…>`: independent check of a published result |
| `src/main.rs` | CLI demo: register, vote, attacks, stored proof, aggregation, receipts, tally |
| `tests/negative.rs` | Soundness and negative tests for ballots (15) |
| `tests/depth.rs` | Runtime tree depth: every depth 1–16 proves/verifies, depth bound to the signature (5) |
| `tests/package.rs` | Voter-side election-package check (2) |
| `tests/aggregation.rs` | Aggregation and receipt tests (12, plus 2 slow `--ignored` ones at depths 1 and 4) |
| `tests/groups.rs` | Groups: partly filled group, chaining, double vote across a group border (circuit alone), merge + independent `verify_tree`, checkpoint resume, `aggregator` → `verify-election` end to end (6) |
| `wasm/` | wasm-bindgen wrapper (`Election`, `prove_ballot`, `verify_receipt`), built without `aggregation` |
| `web/` | Next.js test bench: guided run, security test suite, benchmarks, reports; Web Workers (`public/worker.js`); background aggregation job API |
| `chain/` | Stores aggregate proofs on Ethereum (SSTORE2 chunks + `ProofRegistry`), see `chain/README.md` |

### Public statements

| Proof | Public values |
|---|---|
| Ballot (`air::pv`) | `root[8], nullifier[8], election_id, vote` |
| Group / merge (`aggregate::agg_pv`, 45) | `initial[22], final[22], count`; a state is `key[2], eligibility_root[8], election_id, tally[3], receipt_commitment[8]` |

The receipt leaf is `Poseidon2(nullifier ‖ vote ‖ 3 ‖ 0…)[..8]`; empty group slots give a zero
leaf. Internal nodes reuse the voter tree's `compress`. The receipt commitment folds the group
receipt roots: `acc' = compress(acc, group_root)`, starting from zero. Inside a group circuit:

- every ballot STARK is verified (empty slots repeat slot 0 and are masked out);
- all roots and election ids equal the state's;
- nullifier keys strictly increase and stay below `next_key` (no double vote);
- the tally is summed from the votes onto the initial tally;
- the group receipt root is recomputed and folded into the commitment.

## Quick start

**Ready-made package.** Every release on the GitHub Releases page has a package for Linux and
for Windows (x64). Unpack it and run `./start.sh` (Windows: `start.cmd`), then open
http://127.0.0.1:3000. Nothing else needs to be installed: the package brings its own Node.js.
`README.txt` in the package lists the command-line programs.

**From source.** You need:
- [rustup](https://rustup.rs). `rust-toolchain.toml` pins the compiler (1.100, with the wasm32
  target), and rustup installs it on the first `cargo` call.
- [wasm-pack](https://github.com/wasm-bindgen/wasm-pack).
- Node.js 20.9 or newer. `.nvmrc` names the version CI and the release packages use
  (24.23.0 now).
- Optional: [Foundry](https://getfoundry.sh), only for `chain/`.

```bash
cargo xtask build all     # wasm package, native programs (release), web app
cargo xtask dev           # web test bench on http://127.0.0.1:3000
cargo xtask demo 3        # or: the whole election in the terminal (depth 3)
```

The page runs:
1. a sequential phase;
2. a parallel proving phase;
3. the Aggregate phase, which calls the native aggregator (about 2 minutes) and then
   self-checks each voter's receipt in wasm.

## Development

### `cargo xtask`: every build, test and release task

`cargo xtask help` lists the tasks. Each task prints the commands it runs, stops at the first
failure and ends with a table of how long each step took. `cargo xtask plan <task> [args]` shows
the commands without running anything.

| Task | What it runs |
|---|---|
| `build wasm` / `build native` / `build web` / `build all` | wasm-pack into `web/public/pkg`; `aggregator`, `verify-election` and the CLI in release mode; `next build` |
| `test fast` | Ballot, depth, package and unit tests; the library without `aggregation`; the wasm build, with a check that no recursion crate reached it; the licence check. About 3 min. |
| `test heavy` | `tests/aggregation.rs` and `tests/groups.rs` (recursive aggregation, about 10 min, about 2.5 GB RAM) |
| `test web` | npm packages, wasm package, `tsc --noEmit`, `next build` |
| `test chain` | Foundry contract tests (skipped when forge is missing) and the uploader's tests |
| `smoke` | A CLI election at depth 1, then `verify-election` on what it saved |
| `licenses` | Every shipped dependency (Rust crates of the programs and the wasm, production npm packages, code Next vendors into the build) must have a permissive licence; GPL, LGPL, MPL or none fails |
| `ci` / `all` | What GitHub CI runs on a push / that plus `test heavy` |
| `demo [<depth>] [<turnout>]`, `verify <result folder>`, `dev` | CLI election, independent check of a result, web dev server |
| `bump <version>`, `release-check <tag>`, `dist`, `smoke-dist <archive>`, `bump-node <version>` | Release tasks, see [Releases](#releases) |
| `remote ci [--windows]`, `remote heavy [--os linux\|windows\|both]`, `gh-status` | Start a GitHub workflow and watch it, or list recent runs (GitHub CLI `gh`) |

**Before you push** changes to `src/`, `tests/` or the circuits, run `cargo xtask test heavy`
locally. GitHub runs the heavy tests only for releases and on request.

### Developer panel

```bash
node devtools/panel.mjs        # or: cargo xtask panel  →  http://127.0.0.1:4100
```

A local page with one tab per group of tasks: Build · Test · CLI · Release · GitHub.
- Each row has **Run** and **▸ Details**. Details shows:
  - what the task does;
  - its arguments: depth, version, a result folder or an archive, picked from lists;
  - the exact commands it will run, from `cargo xtask plan`, with copy buttons.
- One console at the bottom streams the output. **■ Stop** ends the task and every process it
  started.
- Logs are kept in `devtools/logs/`.
- The Release tab also lists the git commands for a release. They are only for copying: the
  panel never runs git.
- The panel listens on 127.0.0.1 only. It rejects foreign `Host` and `Origin` headers and runs
  nothing but the tasks from `cargo xtask list --json`. See `devtools/README.md`.

### Continuous integration

The workflows in `.github/workflows/` only call `cargo xtask` tasks.

| Workflow | When | Jobs |
|---|---|---|
| `ci.yml` | Push to `master`, pull requests to `master`, by hand. Pushes that change only `*.md` files are skipped; a new push cancels the older run of the same branch. | `test fast` + `smoke` + panel self-test (Linux; Windows too on pushes to master, not on pull requests), `test web`, `test chain` (Linux, Ubuntu 26.04) |
| `heavy.yml` | Only by hand (`cargo xtask remote heavy --os both`, or Actions → Run workflow) and by releases | `test heavy` on Linux and/or Windows |
| `release.yml` | Pushing a tag `v*` | see [Releases](#releases) |

Follow the runs with `cargo xtask gh-status`, `gh run watch` or the Actions tab.

### Releases

1. `cargo xtask bump 0.2.0`. This sets the version in `Cargo.toml`, `xtask/Cargo.toml`,
   `web/package.json` and the lock files.
2. Commit, then push the commit and the tag:

   ```bash
   git tag v0.2.0
   git push origin master v0.2.0
   ```

   The panel's Release tab shows these commands.

The tag starts `release.yml`:
1. It checks that the tag equals `v` + the version.
2. It runs all tests (fast and heavy) on Linux and Windows.
3. `cargo xtask dist` builds the packages: Linux on Ubuntu 24.04, Windows on windows-latest, and
   `cargo xtask dist --cpu avx512` the Linux AVX-512 package (see "CPU builds").
4. It unpacks each package and runs it (`cargo xtask smoke-dist`). The Linux package is
   checked on Ubuntu 24.04 and 26.04, the Windows package on Windows. The AVX-512 package runs
   fully only on a runner with AVX-512; otherwise `smoke-dist` checks its files and that the
   start script refuses with a clear message ("PARTIAL").
5. It publishes a GitHub release with the archives, `SHA256SUMS`, a note on which package to
   pick, and a GitHub build attestation (`gh attestation verify <archive> --repo <owner>/<repo>`).

A tag with a `-` (for example `v0.2.0-rc.1`) becomes a prerelease.

Package layout:
- `start.sh` / `start.cmd`, `README.txt` and `cpu.txt` (the CPU instructions the programs need);
- `bin/`: `aggregator`, `verify-election`, `voter-stark`;
- `node/`: Node.js and its licence;
- `LICENSE.txt` (this project, MIT) and `THIRD_PARTY_LICENSES.txt`: every third-party
  component in the package, with its licence and licence text;
- `web/`: the Next.js standalone server with the wasm package.

Results go to `proofs/` inside the package.

**Licences.** The project is MIT. Everything a package ships is under permissive licences that
ask only for attribution:
- the Rust crates of the programs and the wasm;
- the npm packages of the web server;
- the code Next bundles into the build;
- Node.js.

`cargo xtask licenses` checks this against an allow-list (part of `test fast`, `test web` and
`dist`). `dist` writes `THIRD_PARTY_LICENSES.txt` from the same data.
- Packages published without licence files take them from their project:
  - Plonky3's `p3-*` crates from `xtask/licenses/plonky3/`;
  - git dependencies from their repository root.
- `chain/` is not in the package. Two of its dependencies are MPL-2.0.

**Node.js in the package.** The start script runs `node/node server.js`, so no installed Node
is needed or used.
- The version is pinned in `.nvmrc`, and the SHA-256 of the official Linux and Windows archives
  in `xtask/node-sha256.txt`. `dist` downloads the archive from nodejs.org once (kept in
  `dist/.cache/`) and refuses it if the hash differs.
- `smoke-dist` checks that the server really runs on the bundled Node. The release smoke jobs
  have no Node installed by setup-node.
- To move to another release: `cargo xtask bump-node <version>`, then commit `.nvmrc` and
  `xtask/node-sha256.txt`.
- Node.js adds about 45 MB to an archive: about 57 MB on Linux. Next's optional `sharp` (image
  optimization, with an LGPL libvips binary) is left out: the app has no `next/image` and sets
  `images.unoptimized`; `smoke-dist` checks it is absent.

The start script sets:
- `VOTER_STARK_HOME`, the package root;
- `AGGREGATOR_BIN`;
- `VOTER_STARK_VERSION`, shown in the server line and in reports;
- `HOSTNAME=127.0.0.1`.

Build and check a package locally with `cargo xtask dist`, then
`cargo xtask smoke-dist dist/<archive>`.

### CPU builds

Plonky3's BabyBear field arithmetic uses vector instructions only when the program is compiled
for them; a plain x86-64 build runs scalar code. So the native programs are built for a CPU level:

| `--cpu` | Compiled for | Target folder | Package | Published |
|---|---|---|---|---|
| `avx2` (default) | x86-64-v3 (`.cargo/config.toml`): every Intel Core since 2013, AMD since 2015 | `target/release` | `…-linux-x64`, `…-windows-x64` | GitHub |
| `avx512` | x86-64-v4: Intel 11th gen Core (Ice/Tiger Lake), Xeon, AMD Zen 4+ (not Intel 12th gen Core and newer) | `target/avx512` | `…-linux-x64-avx512` | GitHub (Linux) |
| `native` | the CPU of the building machine | `target/native` | `…-native` | local only |
| `generic` | any x86-64 (no vector code, for CPUs without AVX2) | `target/generic` | `…-compat` | local only |

- `cargo xtask build native --cpu avx512`, `cargo xtask dist --cpu avx512`,
  `cargo xtask dev --cpu avx512` (the dev server then runs that build's aggregator).
- Each non-default build sets `RUSTFLAGS` and has its own target folder: it never rebuilds or
  overwrites `target/release`. Tests and CI use the default AVX2 build, so the tested code is the
  shipped code.
- On a CPU without the needed instructions, the package's `start.sh` exits with a clear message
  (it reads `/proc/cpuinfo`), and the programs themselves say so too instead of crashing with
  "Illegal instruction" (`voter_stark::cpu::cpu_guard`).
- The aggregator's result says which build ran (`build.simd`: `avx512`, `avx2` or `none`); the
  result page, the reports and `verify-election` show it, so timings stay comparable.

### Cargo feature `aggregation`

On by default. It pulls in Plonky3-recursion (pinned git rev `3a69ba6`) and the
`aggregator` binary. `wasm/` depends on `voter_stark` with `default-features = false`, so no
recursion code reaches the browser build.

## Web UI and test reports

`cd web && npm run dev`. The page has four sections, a glossary (every technical word is also
explained on hover) and an Auto / Light / Dark theme switch.

- **Run test** walks through one election in four guided steps. Each step has a "what happens"
  box (what it proves, where it runs, how long it takes), one main button, and its result table:
  1. **Set up the election:** pick a size (Quick 2 voters … Maximum 1,024, each with a time and
     server-RAM estimate), or under Advanced a tree depth (Recommended 1–10, Experimental 11–16,
     which asks "Experimental depth: needs high CPU power and a lot of memory. Are you sure?"),
     how many voters vote, the server memory budget and whether to merge. A plan line shows the
     groups, merge levels, time and peak memory. Shows the root, the signature and the voter list.
  2. **Cast ballots:** every voter proves and submits a ballot. The table shows prove time,
     verify time, proof size and the ballot-box result.
  3. **Build the aggregate proof:** a background server job, with server stages and the result
     (groups, merge tree, proof size, times, peak RAM per stage, statement, tally, ballot count
     compared with the ballot box, and the `verify-election` command to check it yourself). A
     failed or stopped job can be restarted, reusing the group proofs it already finished.
  4. **Check receipts and verdict:** every voter checks their receipt. A summary verdict says
     what was proven.

  "Run all 4 steps automatically" does it in one go.
- **Security tests** is a checklist of attacks that try to sneak something false past the system.
  Each one has "what we try", "why it matters" and the expected result. The groups:
  - voter checks the registrar's root: before proving, the voter's device must refuse an
    election package with an altered root, a fake registrar (its own key, even with the voter's
    real leaf in its list), another registrar's signature, another election id or depth, a
    modified or cut-off signature, a path from another list, or someone else's secret. The
    server must also refuse a forged signature;
  - ballot box: tampered, cut-off or vote-changed proof, non-existent candidate, fake or
    out-of-range nullifier, voter not on the list, ballot from another election or tree size,
    replay, voting twice;
  - aggregator: a bad ballot hidden in the batch, the same ballot twice (also in two different
    groups), checked with the fast pre-check and optionally against the recursive circuit alone;
    a dropped ballot is caught by comparing the proven ballot count with the ballot box;
  - aggregate proof: flipped bytes, inflated or moved tally, changed roots, election id, ballot
    count or nullifier range, groups out of order or left out, and an inflated tally on the
    merged proof;
  - receipts: wrong vote, corrupted path, someone else's receipt.

  Presets: Quick (≈20 s), Standard, Full. The suite prepares its own small election (4
  registered voters, 3 vote, groups of 2, so there are two groups and one merge). On the Run-test
  election it splits the honest aggregate into at least two groups too (e.g. 2 × 16 for 32
  ballots), so the group and merge tests always apply; with fewer than 3 ballots they show
  **N/A** (not applicable), which counts neither as passed nor as an error. A test PASSES when the
  attack is rejected; a FAIL would be a security bug.
- **Benchmarks:** browser proving on 1 vs N workers at any tree depth (rows of several depths
  are kept for comparison: proving hardly depends on the depth), and a group-size sweep (time,
  proof size and server memory of one group of 2–32 ballots, with charts).
- **Reports:** downloads, run history and comparison.

**Aggregator build.** The server line at the top of every section names the aggregator's build
(AVX2, AVX-512 or generic, from `aggregator --build-info`) and hints when the CPU could run a
faster one; every estimate on the page is for that build. The job line, the step 3 result, the
benchmark sweep and the reports (HTML, Excel, JSON) name it too.

**Stopping server jobs.** While an aggregation runs, one line in the header shows its process id,
the build, the time elapsed, the expected duration and the progress (`group 5/32 done`,
merging, verifying), a **■ Stop** button and a folded **Job details** section. The section holds
the time limit (a safety stop, not the expected time; the line warns only in its last 20 %), the
"keep running" choice, and the exact `kill <pid>` / `kill -9 <pid>` /
`pkill -f '/(release|bin)/aggregator'` commands to copy into a terminal. The server also stops a
job by itself in these cases:
- when the page is closed (unless "keep running" is ticked);
- after 60 s without a status check;
- at a time limit you can extend (+10 min) or remove; set `AGGREGATOR_TIME_LIMIT_S` to change
  the default;
- when the Next.js server stops.

The aggregator itself exits if the server process dies. If the thermal guard had it stopped at
that moment (see below), the next server start stops it.

**CPU.** A long aggregation keeps CPU cores at 100% for a long time (up to half an hour or more). Setup → Advanced → **CPU** sets,
for every server job (run, security tests, benchmarks):
- **Profile:** Normal (default: low priority, thermal guard off), Cool (experimental: thermal
  guard on), High performance (normal priority), or Custom.
- **Groups at once:** Auto (as many as the memory budget allows) or fewer. Fewer groups at once
  means less heat and memory and a longer run. Fixed once the job runs.
- **Low priority:** the aggregator runs "below normal" (nice 10), so it yields to programs you
  use. While a job runs it can only be switched on: the OS does not let a normal user raise a
  process's priority again.
- **Thermal guard (experimental, off by default):** a controller holds the CPU's 15 s average
  temperature at the **lower limit** (default 85 °C) by letting the aggregator run only part of
  each second, and stops it completely while the CPU is at the **upper limit** (default 95 °C;
  two readings in a row) until the average is back at the lower limit.
  - On a hot laptop it can slow a job so much that it does not finish in a reasonable time.
    Watching the temperature yourself is the reliable protection: **Console → Temperature**
    shows the package and every core live (the last 10 minutes, with a table view).
  - The guard, both limits and low priority can be changed while the job runs, in Setup or in
    the header's **Job details** (`PATCH`). The header shows "running 70% (target 85 °C)" or
    "⏸ Stopped" with a **Resume now** button (switches the guard off).
  - Stopped time does not count against the time limit, and heat never cancels a job.
  - The result and the reports say how much of the time it ran, how long it was stopped, how
    often it hit the upper limit and the hottest temperature; the HTML report has a temperature
    chart and the Excel workbook a Temperatures sheet.
- **Cooling tips** (folded under the settings; the app never changes them for you): turbo off,
  the power-saver profile, fewer groups at once, a stand or cooling pad.

Where the temperature comes from:
- **Linux:** hwmon `coretemp` (package and every core) or `k10temp` (package), else the
  `x86_pkg_temp` / CPU thermal zone (package only).
- **Windows:** LibreHardwareMonitor or OpenHardwareMonitor, if one of them runs (package and
  cores); otherwise the ACPI thermal zone.

A missing sensor never stops a job:
- **Before a job starts** with the guard on, the page reads the temperature. If it cannot, it
  asks "CPU temperature sensors cannot be read … Start anyway, I'll watch it / Cancel". The
  answer is remembered for the page session; the log and the result say "thermal guard
  unavailable".
- **While a job runs,** a failed reading (3 s timeout) means the guard does nothing: the
  aggregator runs at full speed, the header says "CPU – (no reading)", and the console gets one
  warning line. When readings come back, the guard works again.

For tests, `AGGREGATOR_FAKE_CPU_TEMP_FILE=<file>` makes the server read the temperature in °C
from that file.

A collapsed technical console at the bottom logs everything, including the server aggregator's
own output. It opens by itself on errors.

The **Reports** tab downloads the current session (or a past server job loaded by id) as a
self-contained **HTML** page (print it to PDF), an **Excel** workbook (Summary, Verdict, Setup, Proving,
Ballots, Pipeline, Benchmark, Security tests, Group-size sweep, Aggregation stages, Temperatures, Receipts,
Comparison, Log) or **JSON**. Optional free-text "device
notes" and the server's CPU/RAM go into the report unless the privacy toggle is off. Runs are kept
in the browser's history (last 20); select several, or import older `.json`/`.html` reports, to
compare them side by side.

## Measured numbers

Measured on the development machine, single-threaded native unless noted:

| | |
|---|---|
| Ballot proof | about 117 KiB, prove 0.5–0.9 s, verify about 8 ms |
| Ballot proof in the browser, tree depth 1 / 5 / 10 / 16 | 0.82 / 0.91 / 0.89 / 0.96 s per proof on one worker (2.8–2.9× faster on 8); setting up the depth-16 election (65,536 voters) takes 7.9 s |
| Aggregate 8 → 1 | 106–150 s, about 2.3 GB peak RSS, about 330–340 KiB |
| Aggregate 2 → 1 (depth 1) | about 21–26 s, about 290 KiB |
| Aggregate 16 → 1 (depth 4) | about 197 s, about 4.7 GB peak RSS |
| Group of 32 (tree depth 10) | build 75 s at 2.2 GB, prove 290–320 s at 8.95 GB peak, about 405 KiB |
| Two groups of 32 at once | 335–343 s each, 16.2 GB peak together |
| Merge 2 → 1 | 58–62 s, 1.66 GB peak, about 343 KiB; a 4 → 2 → 1 tree: 180 s, 2.39 GB peak, 345 KiB |
| Independent `verify_tree` of a 2-group merge | about 10 s, 0.53 GB peak |
| `verify-election`, 128 ballots (4 groups, 2 merge levels) | 89 s in all (68 s of it deriving the group key), 2.19 GB peak |
| Derive the aggregate verifier key from scratch | 22–30 s (8 slots), 75 s (32 slots) |
| Verify the aggregate | about 20 ms |
| wasm bundle | 819 KiB |

## Security notes and limitations

- **Ballot proofs:** zero-knowledge via hiding FRI with salted Merkle commitments. Every
  config draws fresh OS randomness.
- **FRI parameters:** blowup 8, 38 queries and 16-bit query grinding, about 130 conjectured
  bits. These are chosen to keep the recursive verifier circuit small. Batch grinding is 0
  because the recursive verifier does not support it.
- **Challenge field:** the degree-4 extension, a ~124-bit challenge space.
- **Aggregate proof is not hiding.** It only attests to values that are already public. An
  unsalted preprocessing commitment lets anyone rebuild the verifier key
  (`AggregateVerifier::derive`) instead of trusting the aggregator.
- **Registrar signature checks are native, not in the STARK.** Voter devices check the signed
  root against the published key fingerprint before proving, and the aggregator checks it when
  given `registrarKey`. Auditors of an aggregate must still compare `statement.eligibility_root`
  with the registrar-signed root (`verify-election` does). The fingerprint must reach voters on a
  channel they trust.
- **The ballot count is not bound to the ballot box.** Any turnout gives a valid aggregate, so
  an aggregator that leaves a ballot out produces a valid proof with a smaller count. Compare the
  proven count with the ballot box's published count; the dropped voter also finds no receipt.
- **Receipt privacy:** a receipt path reveals sibling hashes. With only 3 candidates a sibling
  leaf's vote can be brute-forced from a known nullifier. Nullifiers and votes are public per
  ballot anyway.
- **Invalid-child test gap:** a ballot whose vote was changed after proving is rejected while
  the aggregator rebuilds its FRI query paths, before the circuit runs. Duplicate nullifiers and
  mixed elections are rejected inside the circuit.
- **Turnout cap:** one aggregation takes at most 1,024 ballots (`MAX_TURNOUT_DEPTH`): 32 groups
  and about half an hour on an 8-core machine (AVX2 build). Deeper trees (up to 2^16 registered voters) are
  supported for registration and ballots; their turnout per aggregation is still capped.
- **Job state is in memory:** the job queue lives in the Next.js server process; finished
  jobs persist in `proofs/work/jobs/`; a job still running when the server stops is killed, not
  resumed (its finished groups stay in `proofs/work/checkpoints/` for a restart).
- **Dev tooling:** tools that `LD_PRELOAD` a Node addon into `next dev`, such as the Console
  Ninja extension, would crash the native child process. The API route strips `LD_PRELOAD`.

## License

MIT, see [`License`](License).
