# voter_stark

[![CI](https://github.com/OrhunTokdemir/plonky3-test-with-wasm/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/OrhunTokdemir/plonky3-test-with-wasm/actions/workflows/ci.yml)

Proof of concept: **private, post-quantum voter-eligibility proofs** with zero-knowledge STARKs
([Plonky3](https://github.com/Plonky3/Plonky3)), generated and verified **in the browser via
WebAssembly**, plus **recursive aggregation** of all ballot proofs into one proof that every voter
can check their own vote against.

> **NOT AUDITED.** Research code. Do not use for real elections.

It answers three questions:
1. Can a registered voter prove "I am on the voter list and have not voted yet" **without
   revealing who they are**, with hash-based (post-quantum) cryptography only, fast enough for an
   ordinary browser?
2. Can all ballots of an election be compressed into **one proof** anyone can verify: the right
   voter list, the right election, no double votes, a correct tally?
3. Can each voter check that **their own** vote was counted, without seeing anyone else's?

In short:
- `2^depth` registered voters in a Poseidon2 Merkle tree; a leaf is `H(secret)`. The depth is
  chosen per election: 1–10 (up to 1,024 voters) is the recommended range, 11–16 (up to 65,536
  voters) is experimental and the web app asks for confirmation. Up to 1,024 of the registered
  voters can vote in one aggregation.
- The registrar signs `(election_id, depth, root)` with **ML-DSA-65** (FIPS 204). The signed depth
  selects the `VoterAir` every ballot is verified against.
- A voter proves "I know a secret whose leaf is in the tree with this root" and publishes a
  nullifier `H(secret, election_id)` (stops double voting) plus their vote. The proof reveals
  nothing else.
- A native **aggregator** sorts the ballots by nullifier, splits them into groups of at most 32
  that fit a memory budget, verifies each group's ballot STARKs *inside a recursive circuit*
  ([Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion)) and **merges** the group
  proofs pairwise into one proof of
  `(eligibility_root, election_id, receipt_commitment, tally, ballot count)`. Double votes are
  ruled out by the proofs themselves, inside each group and across group borders.
- Each voter gets a receipt and checks **only their own** `(nullifier, vote)` against it.
- `verify-election` checks a published result from scratch, with keys it derives itself.
- Everything is hash-based (Poseidon2 over BabyBear, FRI): no elliptic curves or factoring.

**Contents:** [Quick start](#quick-start) · [How it works](#how-it-works) ·
[Web test bench](#web-test-bench) · [Performance](#performance) ·
[Where results are saved](#where-results-are-saved) · [Code map](#code-map) ·
[Development](#development) · [Security notes and limitations](#security-notes-and-limitations)

## Quick start

**Ready-made package.** Every release on the GitHub Releases page has these packages. Each one
brings its own Node.js, so nothing else needs to be installed:

| Package | For |
|---|---|
| `voter-stark-<version>-linux-x64` / `-windows-x64` | Any x86-64 CPU with AVX2: Intel Core since 2013, AMD since 2015. Pick this one if unsure. |
| `voter-stark-<version>-linux-x64-avx512` | CPUs with AVX-512: Intel 11th gen Core (Ice/Tiger Lake), Xeon, AMD Zen 4 and newer. About 1.4× faster. Not for Intel 12th gen Core and newer (AVX-512 is off there). |

Unpack it and run `./start.sh` (Windows: `start.cmd`), then open http://127.0.0.1:3000. On a CPU
without the instructions a package needs, the start script says so and stops. `README.txt` in the
package lists the command-line programs.

**From source.** You need:
- [rustup](https://rustup.rs). `rust-toolchain.toml` pins the compiler (1.100, with the wasm32
  target); rustup installs it on the first `cargo` call.
- [wasm-pack](https://github.com/wasm-bindgen/wasm-pack).
- Node.js 20.9 or newer. `.nvmrc` names the version CI and the release packages use.
- Optional: [Foundry](https://getfoundry.sh), only for `chain/`.

```bash
cargo xtask build all            # wasm package, native programs (release), web app
cargo xtask dev                  # web test bench on http://127.0.0.1:3000
cargo xtask dev --cpu avx512     # the same with the AVX-512 aggregator (CPUs with AVX-512)
cargo xtask demo 3               # or: a whole election in the terminal (tree depth 3)
```

In the web test bench, **Run test → Run all 4 steps automatically** runs one election: setup,
ballots in the browser, the aggregate proof on the server, and every voter's receipt check.

## How it works

1. **Registrar.** Gives each of the `2^depth` voters a secret, builds the Merkle tree of
   `H(secret)` and signs `(election_id, depth, root)` with ML-DSA-65. It publishes its key
   fingerprint (SHA-256 of the public key) and the election id on a trusted channel.
2. **Voter device (browser, wasm).** Receives an *election package* (root, signature, registrar
   key, own secret and path) and checks it before proving: the key matches the fingerprint, the
   election id matches, the signature covers `(election_id, depth, root)`, and its own leaf and
   path give that root. Otherwise it refuses. Then it proves membership in zero knowledge and
   publishes the nullifier and the vote.
3. **Ballot box (browser worker).** Verifies each ballot STARK against the signed root and depth,
   rejects a nullifier it has already seen, and tallies.
4. **Aggregator (native server job).** Sorts the ballots by nullifier, proves the groups (several
   at once when the memory budget allows), merges them into one proof, and gives each ballot a
   receipt: its group and a Merkle path in that group's receipt tree.
5. **Anyone** runs `verify-election <proofs/results/…>`: registrar signature, every group and
   merge proof against independently derived keys, the group chain, the receipt roots.
6. **Each voter** checks their own `(nullifier, vote)` against their group's receipt root, and
   that the published group roots fold to the proven `receipt_commitment`.
7. **Optional:** `chain/` stores the aggregate proof permanently on Ethereum (SSTORE2 data
   contracts and a `ProofRegistry` keyed by receipt commitment), see `chain/README.md`.

### Architecture

```
 browser (web/, Next.js)                                         native Rust
 ───────────────────────────────────────────────                 ─────────────────────────────
 prover workers (wasm)  ──ballots──▶ coordinator worker (wasm)
   prove_ballot_signed()              Election: registrar +
                                      ballot box (verify each,
                                      reject double votes, tally)
        │ Aggregate phase (background job)
        ├── POST /api/aggregate ─────▶ app/api/aggregate/route.ts ─▶ jobs.ts queue ──stdin JSON──▶ aggregator
        │   ◀── 202 { jobId }                                                          sort, split into groups,
        └── GET /api/aggregate/<id> ─▶ app/api/aggregate/[id]/route.ts                 prove groups, merge 2→1 …
            (poll: stage, progress)    ◀──── statement + receipt paths ─────────────── derive keys, verify all
                                                                                       save proofs/results/<…>/
 voter-device worker (wasm)
   verify_receipt(own nullifier, own vote, own path, group, group roots, commitment)  → ✓ / ✗
```

Recursive aggregation runs natively because it is far too heavy for wasm: compiling the recursion
crates for wasm takes more than 35 minutes, and one group proof needs about 2.4 GB of memory for 8
ballots and 9.4 GB for 32. That is why ballots are split into groups: memory depends on the group
size, not on the number of voters. Next.js only queues the aggregation as a background job, and
the page polls it. Ballot proving and verifying and the receipt checks stay in the browser.

### How double voting is ruled out across groups

1. The aggregator sorts all ballots by their nullifier key (the first two nullifier limbs, 62
   bits) and cuts the sorted list into groups.
2. A group proof shows that its keys strictly increase and that its last key is below a public
   `next_key`, the first key of the next group (the last group uses the maximum).
3. Its public statement is `[initial state, final state, count]`. A state is
   `(key, eligibility root, election id, tally, receipt commitment)`; the initial key is the
   group's first key, the final key is `next_key`.
4. A merge proof verifies two neighbouring proofs and that the left one's final state equals the
   right one's initial state. So the keys strictly increase over the whole election: the same
   nullifier cannot appear twice, not even in two groups. Without a merge, the verifier compares
   the statements of neighbouring groups in the same way.

Two different voters whose 62-bit keys collide (probability about 2^-42 at 1,024 ballots) only
make the aggregation fail; they can never let a double vote through.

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

## Web test bench

`web/` is a **test bench**, not a voting product. The header has four sections, a glossary
(every technical word is also explained on hover) and an Auto / Light / Dark theme switch. The
**server line** under it shows the aggregation server's CPU, memory, commit and the
**aggregator build** (AVX2, AVX-512 or generic), with a hint when the CPU could run a faster
build. Every time estimate on the page is for that build.

### Run test

One election in four guided steps. Each step has a "what happens" box (what it proves, where it
runs, how long it takes), one main button and its result:
1. **Set up the election:** a size preset (Quick: 2 voters … Maximum: 1,024), or under Advanced
   a tree depth (Recommended 1–10; Experimental 11–16, which asks for confirmation), how many
   voters vote, the server memory budget, merging and the CPU settings. A plan line shows the
   groups, merge levels, time (for the server's build) and peak memory.
2. **Cast ballots:** every voter's device checks the election package, proves and submits a
   ballot. The table shows prove and verify time, proof size and the ballot-box result.
3. **Build the aggregate proof:** a background server job with its stages and result: groups,
   merge tree, proof size, times, peak RAM per stage, aggregator build, statement, tally and
   ballot count compared with the ballot box, and the `verify-election` command. A failed or
   stopped job can be restarted, reusing the group proofs it already finished.
4. **Check receipts and verdict:** every voter checks their receipt; a verdict says what was
   proven.

"Run all 4 steps automatically" does it in one go.

### Security tests

A checklist of attacks that try to sneak something false past the system. Each one has "what we
try", "why it matters" and the expected result:
- **voter checks the registrar's root:** before proving, the voter's device must refuse an
  election package with an altered root, a fake registrar (its own key, even with the voter's
  real leaf in its list), another registrar's signature, another election id or depth, a
  modified or cut-off signature, a path from another list, or someone else's secret. The server
  must also refuse a forged signature;
- **ballot box:** tampered, cut-off or vote-changed proof, non-existent candidate, fake or
  out-of-range nullifier, voter not on the list, ballot from another election or tree size,
  replay, voting twice;
- **aggregator:** a bad ballot hidden in the batch, the same ballot twice (also in two different
  groups), each checked with the fast pre-check and optionally against the recursive circuit
  alone; a dropped ballot is caught by comparing the proven ballot count with the ballot box;
- **aggregate proof:** flipped bytes, inflated or moved tally, changed roots, election id, ballot
  count or nullifier range, groups out of order or left out, an inflated tally on the merged
  proof;
- **receipts:** wrong vote, corrupted path, someone else's receipt.

Presets: Quick (≈20 s), Standard, Full. By default the suite uses its own small election (4
registered voters, 3 vote). It can also use the Run-test election. Either way the honest
aggregate is split into at least two groups (groups of 2 up to 8 ballots; 2 × 16 for 32 ballots),
so the group and merge tests always have something to attack. With fewer than 3 ballots they show
**N/A** (not applicable), which counts neither as passed nor as an error. A test PASSES when the
attack is rejected; a FAIL would be a security bug.

### Benchmarks and reports

- **Benchmarks:** browser proving on 1 vs N workers at any tree depth, and a group-size sweep
  (time, proof size and server memory of one group of 2–32 ballots, with the aggregator build per
  row, and charts).
- **Reports:** the current session (or a past server job loaded by id) as a self-contained
  **HTML** page (print it to PDF), an **Excel** workbook (Summary, Verdict, Setup, Proving,
  Ballots, Pipeline, Benchmark, Security tests, Group-size sweep, Distributions, Groups and
  merges, Aggregation stages, Temperatures, Receipts, Comparison, Log) or **JSON**. Every report
  names the aggregator build. Optional free-text "device notes" and the server's CPU/RAM go in
  unless the privacy toggle is off. The browser keeps the last 20 runs; select several, or import
  older `.json`/`.html` reports, to compare them side by side.
  - **Timing metrics:** for ballot proving, group proofs and merges: avg, median, p90, p99, max,
    min and spread, a histogram, the sum of prove times and how busy the workers (or the groups
    proven at once) were, what one worker alone would need (from a 1-worker benchmark in the same
    report), the warm-up of each worker, the change from
    the first to the last 10 % of the run, per-level merge times with the merge-circuit builds,
    and where the job's time went (one bar: build, prove groups, merge, derive key, verify,
    save).
  - **Long reports stay readable:** every section folds (contents line, Fold all / Open all);
    a list over 20 rows shows telling examples (failures, slowest, fastest) and folds the rest
    behind "Show all N rows"; printed, the examples stay and the full list is left to the HTML
    and Excel files.

A collapsed console at the bottom has two tabs: **Technical log** (everything, including the
aggregator's own output; it opens by itself on errors) and **Temperature** (below).

### Server jobs

While an aggregation runs, one line in the header shows its process id, the aggregator build, the
time elapsed, the **expected** duration and the progress (`5/32 groups done`, merging,
verifying), a **■ Stop** button and a folded **Job details** section. The details hold:
- the **time limit**: a safety stop, not the expected time; the line warns only in its last 20 %
  ("⚠ time limit: stops in 2:20"). It can be extended (+10 min) or removed;
- "keep running if I close this page";
- the exact `kill <pid>` / `kill -9 <pid>` / `pkill -f '/(release|bin)/aggregator'` commands to
  copy into a terminal;
- the live CPU controls (below).

A user stop is not an error: it is logged as "stopped by you". The server also stops a job by
itself:
- when the page is closed (unless "keep running" is ticked);
- after 60 s without a status check (crashed browser, sleeping laptop);
- at the time limit: max(10 min, 4 × the expected time for its build), or
  `AGGREGATOR_TIME_LIMIT_S` seconds;
- when the Next.js server stops. The aggregator itself exits if the server process dies; one
  stopped by the thermal guard at that moment is stopped by the next server start.

### CPU and temperature

A long aggregation keeps CPU cores at 100 % for a long time. The fastest build for the CPU (see
[CPU builds](#cpu-builds)) is the best protection: the same work finishes several times sooner.
Setup → Advanced → **CPU** sets, for every server job (run, security tests, benchmarks):
- **Profile:** Normal (default: low priority, thermal guard off), Cool (experimental: thermal
  guard on), High performance (normal priority), or Custom.
- **Groups at once:** Auto (as many as the memory budget allows) or fewer: less heat and memory,
  a longer run. Fixed once the job runs.
- **Low priority:** the aggregator runs "below normal" (nice 10), so it yields to programs you
  use. While a job runs it can only be switched on: the OS does not let a normal user raise a
  process's priority again.
- **Thermal guard (experimental, off by default):** a controller holds the CPU's 15 s average
  temperature at the **lower limit** (default 85 °C) by letting the aggregator run only part of
  each second, and stops it completely while the CPU is at the **upper limit** (default 95 °C;
  two readings in a row) until the average is back at the lower limit.
  - On a hot laptop it can slow a job so much that it does not finish in a reasonable time.
    Watching the temperature yourself is the reliable protection.
  - The guard, both limits and low priority can be changed while the job runs (Setup or Job
    details). The header shows "running 70 % (target 85 °C)", or "⏸ Stopped" with a
    **▶ Resume now** button (switches the guard off).
  - Stopped time does not count against the time limit, and heat never cancels a job.
  - The result and the reports say how much of the time it ran, how long it was stopped, how
    often it hit the upper limit and the hottest temperature, with a chart (HTML) and a
    Temperatures sheet (Excel).
- **Cooling tips** (folded; the app never changes them for you): turbo off, the power-saver
  profile, fewer groups at once, a stand or cooling pad.

**Console → Temperature** shows the package and every core live (the last 10 minutes, with a
table view). It reads only while the tab is open and never changes the job.

Where the temperature comes from:
- **Linux:** hwmon `coretemp` (package and every core) or `k10temp` (package), else the
  `x86_pkg_temp` / CPU thermal zone (package only).
- **Windows:** LibreHardwareMonitor or OpenHardwareMonitor if one of them runs (package and
  cores), otherwise the ACPI thermal zone.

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

## Performance

Measured on an 8-core laptop (Intel i7-1165G7, 32 GB) with the standard **AVX2 build** unless
noted. Memory does not depend on the build; time does.

**Whole aggregations** (24 GB budget; the planner proves as many groups at once as fit):

| Ballots | Groups | Peak RAM | Time |
|---|---|---|---|
| 8 | 1 of 8 | ≈2.4 GB | ≈30 s |
| 32 | 1 of 32 | ≈9.4 GB | ≈1.5 min |
| 64 | 2 of 32 at once, merged 2→1 | 16.7 GB measured | 99 s measured (AVX-512: 71 s) |
| 128 | 4 of 32, 2 at once, merged 4→2→1 | 16.2 GB measured | ≈3.5 min |
| 1,024 | 32 of 32, 2 at once, merged in 5 levels | ≈19 GB | ≈25–30 min (extrapolated) |

The budget is a ceiling, not a promise: when the job starts, the aggregator lowers it to the
memory that is actually free (`MemAvailable`, Linux), so with browsers and an editor open on a
32 GB machine it often proves one 32-slot group at a time instead of two. Set
`AGGREGATOR_IGNORE_FREE_MEM=1` to keep the requested budget anyway.

**Builds compared:**

| | generic (x86-64) | AVX2 (default) | AVX-512 |
|---|---|---|---|
| CLI election, 8 ballots, end to end | 108 s | 19.6 s | 13.9 s |
| One group of 32 slots | ≈290–340 s | 50–55 s | 38 s |
| `verify-election`, 8 ballots | 17 s | 3.2 s | 2.3 s |

Every build verifies every other build's results.

**Details** (AVX2):

| | |
|---|---|
| Ballot proof, native | about 117 KiB, prove 56–79 ms, verify about 3 ms |
| Ballot proof in the browser (wasm), tree depth 1 / 5 / 10 / 16 | 0.82 / 0.91 / 0.89 / 0.96 s per proof on one worker (2.8–2.9× faster on 8); setting up the depth-16 election (65,536 voters) takes 7.9 s. The wasm build does not depend on the native CPU build. |
| One group of 2 / 4 / 8 / 16 / 32 slots | prove 3 / 6 / 13 / 24 / 50 s; peak 0.6 / 1.2 / 2.4 / 4.7 / 9.4 GB; proof 323 / 344 / 363 / 382 / 411 KiB |
| Group circuit build (= deriving its verifier key) | 0.8 / 1.5 / 3 / 6.3 / 13 s |
| Merge 2 → 1 of two 32-slot groups | about 12 s, merged proof 340 KiB, independently verified in 1.8 s |
| Merge tree 4 → 2 → 1 | 2.39 GB peak; independent verification of a merge tree 0.53 GB peak |
| wasm bundle | about 846 KiB |

The time estimates on the page and the server's default time limit come from
`web/app/lib/estimates.ts`, scaled per build (AVX-512 0.7×, generic 5.5×).

## Where results are saved

Everything goes under `proofs/` (git-ignored). Every folder is created again when needed, so any
of them can be deleted; `proofs/README.md` repeats this.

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

Check any result with `cargo xtask verify proofs/results/<folder>` (or
`cargo run --release --bin verify-election -- proofs/results/<folder>`). Upload `final.bin` to
Ethereum with `chain/` (`voter-chain upload --proof …/final.bin` reads the receipt commitment from
`final.json` beside it).

## Code map

| Path | What |
|---|---|
| `src/air.rs` | `VoterAir::new(depth)`: one Poseidon2 permutation per row (leaf, `depth` Merkle levels, nullifier), vote range check, public-value layout `pv` |
| `src/stark.rs` | ZK uni-stark config (hiding FRI, salted Merkle), `prove_eligibility` / `verify_eligibility_at(depth)` |
| `src/hash.rs`, `src/tree.rs` | Native Poseidon2 hashes (leaf, compress, nullifier, receipt leaf) and the Merkle tree (`MIN_DEPTH..=MAX_DEPTH`, `RECOMMENDED_MAX_DEPTH`, `MAX_TURNOUT_DEPTH`, `MAX_GROUP_DEPTH`) |
| `src/registry.rs`, `src/ballot.rs` | Registrar (ML-DSA-65 signed root), `BallotBox` (verify, nullifier set, tally) |
| `src/package.rs` | The voter-side election-package check (`check_election_package`, `prove_with_package`) |
| `src/proof_store.rs` | Portable ballot files `<result folder>/ballots/<nullifier>.bin` |
| `src/publish.rs` | Where results are saved: `proofs/results/<…>/` and `proofs/work/` |
| `src/receipts.rs` | Receipt trees (one per group), `receipt_commitment`, `verify_receipt_in`, path encoding for wasm/JSON |
| `src/cpu.rs` | Which vector code a build uses (`simd_level`), the start-up CPU check (`cpu_guard`), `--build-info` |
| `src/aggregate.rs` | *(feature `aggregation`)* recursion configs, the group circuit (sorted keys, masked empty slots), `GroupProver`, `AggregateStatement`, `AggregateVerifier::derive_group(tree_depth, group_depth)` |
| `src/merge.rs` | *(feature `aggregation`)* 2→1 merge proofs via state-transition composition, `merge_all`, `verify_tree` |
| `src/election.rs` | *(feature `aggregation`)* budget planner, sort and split, parallel group proving, checkpoints, `merge_groups`, `verify_groups` |
| `src/bin/aggregator.rs` | *(feature `aggregation`)* JSON stdin→stdout aggregator used by the web app; `--build-info` |
| `src/bin/verify_election.rs` | *(feature `aggregation`)* `verify-election <proofs/results/…>`: independent check of a published result |
| `src/main.rs` | CLI demo: register, vote, attacks, stored proof, aggregation, receipts, tally |
| `tests/negative.rs` | Soundness and negative tests for ballots (15) |
| `tests/depth.rs` | Runtime tree depth: every depth 1–16 proves/verifies, depth bound to the signature (5) |
| `tests/package.rs` | Voter-side election-package check (2) |
| `tests/aggregation.rs` | Aggregation and receipt tests (12, plus 2 slow `--ignored` ones at depths 1 and 4) |
| `tests/groups.rs` | Groups: partly filled group, chaining, double vote across a group border (circuit alone), merge + independent `verify_tree`, checkpoint resume, `aggregator` → `verify-election` end to end (6) |
| `wasm/` | wasm-bindgen wrapper (`Election`, `prove_ballot_signed`, `verify_receipt`), built without `aggregation` |
| `web/` | Next.js test bench; Web Workers (`public/worker.js`); the background aggregation job API (`app/api/aggregate/`) |
| `chain/` | Stores aggregate proofs on Ethereum (SSTORE2 chunks + `ProofRegistry`), see `chain/README.md` |
| `xtask/` | `cargo xtask`: every build, test, demo, release and GitHub task |
| `devtools/` | The local developer panel for the xtask tasks |

## Development

### `cargo xtask`: every build, test and release task

`cargo xtask help` lists the tasks. Each task prints the commands it runs, stops at the first
failure and ends with a table of how long each step took. `cargo xtask plan <task> [args]` shows
the commands without running anything. Always build and test in release mode: recursion is
unusably slow in debug.

| Task | What it runs |
|---|---|
| `build wasm` / `build native [--cpu …]` / `build web` / `build all` | wasm-pack into `web/public/pkg`; `aggregator`, `verify-election` and the CLI in release mode; `next build` |
| `test fast` | Ballot, depth, package and unit tests; the library without `aggregation`; the wasm build, with a check that no recursion crate reached it; the licence check. 1–3 min. |
| `test heavy` | `tests/aggregation.rs` and `tests/groups.rs` (recursive aggregation; about 2 min, about 2.5 GB RAM) |
| `test web` | npm packages, wasm package, `tsc --noEmit`, `next build` |
| `test chain` | Foundry contract tests (skipped when forge is missing) and the uploader's tests |
| `smoke` | A CLI election at depth 1, then `verify-election` on what it saved |
| `licenses` | Every shipped dependency must have a permissive licence; GPL, LGPL, MPL or none fails |
| `ci` / `all` | What GitHub CI runs on a push / that plus `test heavy` |
| `demo [<depth>] [<turnout>]`, `verify <result folder>`, `dev [--cpu …]` | CLI election, independent check of a result, web dev server |
| `bump <version>`, `release-check <tag>`, `dist [--cpu …]`, `smoke-dist <archive>`, `bump-node <version>` | Release tasks, see [Releases](#releases) |
| `remote ci [--windows]`, `remote heavy [--os linux\|windows\|both]`, `gh-status` | Start a GitHub workflow and watch it, or list recent runs (GitHub CLI `gh`) |

**Before you push** changes to `src/`, `tests/` or the circuits, run `cargo xtask test heavy`
locally. GitHub runs the heavy tests only for releases and on request.

### Developer panel

```bash
node devtools/panel.mjs        # or: cargo xtask panel  →  http://127.0.0.1:4100
```

A local page with one tab per group of tasks: Build · Test · CLI · Release · GitHub.
- Each row has **Run** and **▸ Details**: what the task does, its arguments (depth, version, a
  result folder or an archive, picked from lists) and the exact commands from
  `cargo xtask plan`, with copy buttons.
- One console at the bottom streams the output. **■ Stop** ends the task and every process it
  started. Logs are kept in `devtools/logs/`.
- The Release tab also lists the git commands for a release, only for copying: the panel never
  runs git.
- The panel listens on 127.0.0.1 only, rejects foreign `Host` and `Origin` headers and runs
  nothing but the tasks from `cargo xtask list --json`. See `devtools/README.md`.

### Continuous integration

The workflows in `.github/workflows/` only call `cargo xtask` tasks.

| Workflow | When | Jobs |
|---|---|---|
| `ci.yml` | Push to `master`, pull requests to `master`, by hand. Pushes that change only `*.md` files are skipped; a new push cancels the older run of the same branch. | `test fast` + `smoke` + panel self-test (Linux; Windows too on pushes to master, not on pull requests), `test web`, `test chain` (Linux, Ubuntu 26.04) |
| `heavy.yml` | Only by hand (`cargo xtask remote heavy --os both`, or Actions → Run workflow) and by releases | `test heavy` on Linux and/or Windows |
| `release.yml` | Pushing a tag `v*` | see [Releases](#releases) |

Follow the runs with `cargo xtask gh-status`, `gh run watch` or the Actions tab.

### CPU builds

Plonky3's BabyBear field arithmetic uses vector instructions only when the program is compiled
for them; a plain x86-64 build runs scalar code (see [Performance](#performance)). So the native
programs are built for a CPU level:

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
- On a CPU without the needed instructions, a package's `start.sh` exits with a clear message
  (it reads `/proc/cpuinfo`), and the programs themselves say so instead of crashing with
  "Illegal instruction" (`voter_stark::cpu::cpu_guard`).
- `aggregator --build-info` prints the build and what the CPU supports; the web app shows it.
  The aggregator's result (`build.simd`), the reports and `verify-election` name the build too,
  so timings stay comparable.

### Cargo feature `aggregation`

On by default. It pulls in Plonky3-recursion (pinned git rev `3a69ba6`) and the `aggregator`
binary. `wasm/` depends on `voter_stark` with `default-features = false`, so no recursion code
reaches the browser build.

### Releases

1. `cargo xtask bump 0.2.0`. This sets the version in `Cargo.toml`, `xtask/Cargo.toml`,
   `wasm/Cargo.toml`, `web/package.json` and their lock files.
2. Commit, then push the commit and the tag:

   ```bash
   git tag v0.2.0
   git push origin master v0.2.0
   ```

   The panel's Release tab shows these commands. A tag with a `-` (for example `v0.2.0-rc.1`)
   becomes a prerelease.

The tag starts `release.yml`:
1. It checks that the tag equals `v` + the version.
2. It runs all tests (fast and heavy) on Linux and Windows.
3. `cargo xtask dist` builds the packages: Linux on Ubuntu 24.04, Windows on windows-latest, and
   `cargo xtask dist --cpu avx512` the Linux AVX-512 package.
4. It unpacks each package and runs it (`cargo xtask smoke-dist`). The Linux package is checked
   on Ubuntu 24.04 and 26.04, the Windows package on Windows. The AVX-512 package runs fully only
   on a runner with AVX-512; otherwise `smoke-dist` checks its files and that the start script
   refuses with a clear message ("PARTIAL").
5. It publishes a GitHub release with the archives, `SHA256SUMS`, a note on which package to
   pick, and a GitHub build attestation (`gh attestation verify <archive> --repo <owner>/<repo>`).

Build and check a package locally with `cargo xtask dist [--cpu …]`, then
`cargo xtask smoke-dist dist/<archive>`.

**Package layout:**
- `start.sh` / `start.cmd`, `README.txt` and `cpu.txt` (the CPU instructions the programs need);
- `bin/`: `aggregator`, `verify-election`, `voter-stark`;
- `node/`: Node.js and its licence;
- `LICENSE.txt` (this project, MIT) and `THIRD_PARTY_LICENSES.txt`: every third-party component
  in the package, with its licence and licence text;
- `web/`: the Next.js standalone server with the wasm package.

Results go to `proofs/` inside the package. The start script sets `VOTER_STARK_HOME` (the
package root), `AGGREGATOR_BIN`, `VOTER_STARK_VERSION` (shown in the server line and in reports)
and `HOSTNAME=127.0.0.1`.

**Node.js in the package.** The start script runs `node/node server.js`, so no installed Node is
needed or used.
- The version is pinned in `.nvmrc`, and the SHA-256 of the official Linux and Windows archives
  in `xtask/node-sha256.txt`. `dist` downloads the archive from nodejs.org once (kept in
  `dist/.cache/`) and refuses it if the hash differs.
- `smoke-dist` checks that the server really runs on the bundled Node; the release smoke jobs
  have no Node installed by setup-node.
- To move to another release: `cargo xtask bump-node <version>`, then commit `.nvmrc` and
  `xtask/node-sha256.txt`.
- Node.js adds about 45 MB to an archive (about 57 MB in all on Linux). Next's optional `sharp`
  (image optimization, with an LGPL libvips binary) is left out: the app has no `next/image` and
  sets `images.unoptimized`; `smoke-dist` checks it is absent.

**Licences.** The project is MIT. Everything a package ships (the Rust crates of the programs and
the wasm, the npm packages of the web server, the code Next bundles into the build, Node.js) is
under permissive licences that ask only for attribution.
- `cargo xtask licenses` checks this against an allow-list (part of `test fast`, `test web` and
  `dist`). `dist` writes `THIRD_PARTY_LICENSES.txt` from the same data.
- Packages published without licence files take them from their project: Plonky3's `p3-*`
  crates from `xtask/licenses/plonky3/`, git dependencies from their repository root.
- `chain/` is not in the package. Two of its dependencies are MPL-2.0.

## Security notes and limitations

- **Ballot proofs:** zero-knowledge via hiding FRI with salted Merkle commitments. Every config
  draws fresh OS randomness.
- **FRI parameters:** blowup 8, 38 queries and 16-bit query grinding, about 130 conjectured bits,
  chosen to keep the recursive verifier circuit small. Batch grinding is 0 because the recursive
  verifier does not support it.
- **Challenge field:** the degree-4 extension, a ~124-bit challenge space.
- **The aggregate proof is not hiding.** It only attests to values that are already public. An
  unsalted preprocessing commitment lets anyone rebuild the verifier key
  (`AggregateVerifier::derive`) instead of trusting the aggregator.
- **Registrar signature checks are native, not in the STARK.** Voter devices check the signed
  root against the published key fingerprint before proving, and the aggregator checks it when
  given `registrarKey`. Auditors of an aggregate must still compare `statement.eligibility_root`
  with the registrar-signed root (`verify-election` does). The fingerprint must reach voters on a
  channel they trust.
- **The ballot count is not bound to the ballot box.** Any turnout gives a valid aggregate, so an
  aggregator that leaves a ballot out produces a valid proof with a smaller count. Compare the
  proven count with the ballot box's published count; the dropped voter also finds no receipt.
- **Receipt privacy:** a receipt path reveals sibling hashes. With only 3 candidates a sibling
  leaf's vote can be brute-forced from a known nullifier. Nullifiers and votes are public per
  ballot anyway.
- **Invalid-child test gap:** a ballot whose vote was changed after proving is rejected while the
  aggregator rebuilds its FRI query paths, before the circuit runs. Duplicate nullifiers and
  mixed elections are rejected inside the circuit.
- **Turnout cap:** one aggregation takes at most 1,024 ballots (`MAX_TURNOUT_DEPTH`): 32 groups,
  about half an hour with the AVX2 build. Deeper trees (up to 2^16 registered voters) are
  supported for registration and ballots; their turnout per aggregation is still capped.
- **Job state is in memory:** the job queue lives in the Next.js server process; finished jobs
  persist in `proofs/work/jobs/`. A job still running when the server stops is killed, not
  resumed (its finished groups stay in `proofs/work/checkpoints/` for a restart).
- **Not a voting product:** no anonymous network layer; the demo generates every voter secret in
  one browser; 3 candidates.
- **Dev tooling:** tools that `LD_PRELOAD` a Node addon into `next dev`, such as the Console Ninja
  extension, would crash the native child process. The job runner strips `LD_PRELOAD`.

## License

MIT, see [`License`](License).
