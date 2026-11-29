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
   whose leaves are `H(secret)`; the depth `d` is 1–5, default 3. It signs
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
4. **Aggregator (native server job).** Verifies all `2^d` ballot STARKs *inside* a recursive
   circuit. It outputs one aggregate proof of
   `(eligibility_root, election_id, receipt_root, tally)`, plus a Merkle receipt path per ballot.
5. **Anyone.** Verifies the aggregate with a verifier key derived independently from the circuit.
6. **Each voter.** Checks their own `(nullifier, vote)` against `receipt_root` with their
   receipt path.
7. **Optional: Ethereum.** `chain/` stores the aggregate proof permanently on Ethereum: SSTORE2
   data contracts, plus a `ProofRegistry` keyed by receipt root.

## Components

| Part | What it does | Runs where |
|---|---|---|
| `src/` (crate `voter_stark`) | Merkle tree, ballot AIR and STARK, registrar, ballot box, receipts, proof storage. Aggregation is behind feature `aggregation`. | library |
| `src/bin/aggregator.rs` | JSON stdin→stdout aggregation service used by the web app | server, native |
| `src/main.rs` | CLI demo of the whole flow, including attacks | native |
| `wasm/` | wasm-bindgen wrapper (`Election`, `prove_ballot`, `verify_receipt`), built **without** `aggregation` | browser |
| `web/` | Next.js test bench (below), Web Workers, the background aggregation job API | browser + Node server |
| `chain/` | Stores aggregate proofs on Ethereum (Foundry contracts + `voter-chain` CLI); see `chain/README.md` | Ethereum / anvil |

### What the web app is for

`web/` is a **test bench**, not a voting product. It has four sections:
- **Run test:** walks through one election in 4 guided steps (setup → ballots → aggregate →
  receipts and verdict). Each step explains what happens and what it proves.
- **Security tests:** a checklist suite of 39 attacks (44 checks with the circuit-only variants)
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
  - the batch size equals the voter count `2^d`;
  - not audited.

## Map

- `src/tree.rs`: Merkle tree with runtime depth, `DEFAULT_DEPTH`/`MIN_DEPTH`/`MAX_DEPTH`
  (`DEPTH`/`NUM_LEAVES` are the default-depth aliases).
- `src/air.rs`: `VoterAir::new(depth)` (`Default` = depth 3), trace generation, ballot
  public-value layout `pv`. Selector columns (`depth + 2`) are the last columns of each row.
- `src/stark.rs`: the leaf (ballot) STARK `Config` and `fri_params`. It holds the
  recursion-only `LeafRecursionParams` behind `#[cfg(feature = "aggregation")]`.
- `src/aggregate.rs` *(feature `aggregation`)*:
  - `FriRecursionConfig for Config`, a BabyBear port of upstream `koala_bear_d4_poseidon2_salted`;
  - the non-hiding output config `AggConfig`;
  - the 2^depth→1 circuit `build_circuit`, with statement layout `agg_pv` (same for all depths);
  - `aggregate`, `aggregate_for_root`, `aggregate_unchecked` (test-only), `AggregateVerifier`
    (`derive_for(depth)`; `derive()` is the default depth).
- `src/receipts.rs`: receipt tree, `verify_receipt`, `encode_path`/`decode_path`
  (`path_u32s(depth) = 9·depth` u32s; the depth follows from the length).
- `src/package.rs`: the voter-side election-package check.
  - `check_election_package`: ML-DSA-65 signature, plus leaf + path → signed root.
  - `prove_with_package`: refuses on any error, otherwise proves against the signed root.
  - `encode_key`/`decode_key`: the 1952-byte registrar key.
  - Comparing the published fingerprint and election id is the caller's job (`worker.js`).
  - `Registrar::sign_root` (`registry.rs`) only stages rogue-registrar attacks.
- `src/hash.rs`: native Poseidon2. Every hash is one width-16 permutation truncated to 8.
- `src/bin/aggregator.rs`: JSON stdin→stdout service run by the web job queue
  (`web/app/api/aggregate/jobs.ts`). Prints `stage: …` progress lines on stderr. Optional request
  flags for the attack UI: `skipPrechecks` (no native child verification: `aggregate_unchecked`
  under `catch_unwind`, so the recursive circuit alone must reject a bad batch) and
  `aggregateAttacks` (after the honest verify, verify flipped-byte proofs and edited statements;
  the response gets `attacks[{ name, rejected, detail }]`).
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
  `rogue_package` (security tests: a voter list signed by a new rogue registrar), `verify_receipt`,
  `min_depth`/`max_depth`/`default_depth`).
- `web/public/worker.js`: worker commands.
  - `ping`, `setup` (also returns `registrarKey`, `fingerprint`, `paths`).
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
  - suite: the security tests' own depth-1 election;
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
    PASS = rejected, FAIL = accepted (a vulnerability), ERROR = could not run.
  - `web/app/lib/verdict.ts`: the summary verdict lines. `lib/estimates.ts`: measured time/RAM
    per depth, used for every estimate. `lib/glossary.ts`: plain-language terms.
  - `web/app/lib/workers.ts`: `call()` (rejects on worker crash/termination), `fetchJson`, `step()`.
  - `web/app/lib/report.ts`: report schema `voter-stark-report/v1`, HTML report (self-contained,
    embeds its JSON for re-import), history (localStorage), import, comparison rows.
  - `web/app/lib/xlsx.ts`: dependency-free `.xlsx` writer (stored zip + SpreadsheetML).
  - `web/app/components/`:
    - `RunWizard` + `run/*Step.tsx`, `SecurityTests`, `Benchmarks`, `ReportsTab`, `HistoryCard`;
    - `VerdictCard`, `Explainer` (+ `Status`), `Term` + `GlossaryPanel`, `ThemeSwitch`;
    - `ConsolePanel`, `ServerCard`, `ui.tsx`;
    - `ServerJobPanel.tsx` (`ServerJobBar`): while a server job runs, one status line in the
      header, shown from every section. It has the pid, elapsed and time left, a **■ Stop**
      (kill) button and a "▸ Job details" toggle. The details are folded by default (the choice
      is remembered in localStorage) and contain:
      - the time limit with +10 min / No limit;
      - "keep running if I close this page";
      - copyable `kill <pid>` / `kill -9 <pid>` / `ps -p` commands, with `pgrep` / `pkill` folded
        further.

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

## Commands

```bash
cargo test --release --test negative       # fast (~3 s)
cargo test --release --test depth          # fast
cargo test --release --test package        # fast (voter-side root check)
cargo test --release --test aggregation    # slow (~3 min, ~2.3 GB RAM)
cargo test --release --test aggregation -- --ignored --test-threads=1   # depths 1 and 4 (slower, more RAM)
cargo test --release                       # everything
cargo test --release --no-default-features # library without recursion (what wasm uses)
cargo run --release [-- <depth>]           # CLI demo incl. aggregation (default depth 3)
cd web && npm run wasm                     # wasm-pack build into web/public/pkg
cd web && npm run aggregator               # cargo build --release --bin aggregator
cd web && npm run dev
cd chain && forge test && cargo test --release   # Ethereum proof storage (needs Foundry)
```

Always build and test with `--release`; recursion is unusably slow in debug.

## Rules and invariants

- **Don't change `tests/negative.rs` semantics.** Existing tests must keep passing.
- **Native and in-circuit hashing must match.** The circuit's Poseidon2 (`perm_digest` in
  `aggregate.rs`) must equal `hash.rs`. `in_circuit_poseidon2_matches_native` guards this.
- **The depth is part of the statement.** The registrar signs `(election_id, depth, root)`;
  verify ballots with `verify_eligibility_at(…, signed.depth())`, aggregates with
  `derive_for(depth)`. A proof for one depth must never be checked against another depth's AIR.
  Keep `MAX_DEPTH` in `src/tree.rs` and in `web/app/api/aggregate/route.ts` in sync.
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
    `{ root, rootSignature, registrarKey?, electionId, depth, ballots: [{ nullifier, vote, proof }; 2^depth], keepAlive? }`
    returns `202 { ok, jobId, status, stage }` immediately.
  - `GET /api/aggregate/<jobId>` returns
    `{ ok, id, depth, ballots, status: queued|running|done|error|cancelled, stage, stages[{name, at}], log[{at, line}],
    pid?, limitMs, deadlineAt?, keepAlive, lastPolledAt, cancelReason?, elapsedMs, result?, error? }`
    (`log` = last 200 aggregator stderr lines). Every GET counts as "a page is watching".
  - `DELETE /api/aggregate/<jobId>` stops the job (SIGTERM, then SIGKILL after 5 s).
  - `PATCH /api/aggregate/<jobId>` with `{ extendMinutes?: 1..120, noLimit?: true, keepAlive?: boolean }`.
  - `POST /api/aggregate/<jobId>/stop` is the `sendBeacon` target on `pagehide`; it ignores
    keep-alive jobs.
  - Optional POST fields `skipPrechecks`, `aggregateAttacks` and `registrarKey` are passed through to
    the aggregator.
  - **No rogue aggregation:** `jobs.ts` kills a job in each of these cases:
    - on DELETE, or on the page's beacon;
    - after 60 s without a status poll (crashed browser, sleeping laptop), unless `keepAlive`;
    - at its time limit: max(10 min, 4 × the expected time), or `AGGREGATOR_TIME_LIMIT_S`;
    - on SIGINT/SIGTERM/SIGHUP/exit of the Node server.

    A hard-killed server is covered by the aggregator's parent watchdog. Each of these paths
    was verified by hand. The page's Cancel button also stops running server jobs.
  - `GET /api/info` returns the server's CPU model, cores, RAM, OS, Node, aggregator build time and git commit.
  - `result` is the aggregator's output: `{ ok, depth, aggregateMs, deriveMs, verifyMs, peakRssKb?, verify,
    proofBytes, proofFile, ballotDir, ballotFiles[n], statement[20], receipts[n][9·depth], attacks? }`
    with `n = 2^depth`.
  - Jobs run one at a time (memory). State is in memory on `globalThis`; finished jobs are also
    written to `proofs/jobs/<jobId>.json`.
  - The page retries a failed poll up to 10 times (not on 404), offers "Resume job" after a
    failure, and can load any job by id. Never let one failed poll abort a multi-minute run.
- Reports: HTML, Excel and JSON downloads built client-side from the run state. Device info is
  only what the user types into "Device notes"; the privacy toggle strips notes and server info.
  History keeps the last 20 reports in localStorage (without logs). Reports include the verdict,
  setup (root, leaves), the security suite with what/why/expected per test (`suite`), the
  benchmark and depth sweep (`sweep`), a glossary appendix and the merged log. The schema stays
  `voter-stark-report/v1` (new fields are optional, so older reports still import).
- Time and memory estimates come from `web/app/lib/estimates.ts`; re-measure and update them
  when the circuits or FRI parameters change.
  The aggregate goes to `proofs/aggregate-<receipt-root>.bin`, each ballot to
  `proofs/ballots/<nullifier>.bin` (`proof_store` format, with the root signature embedded).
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
- The batch size equals the voter count `2^depth`, so aggregation memory caps the depth at 5.
- Native aggregation is single-threaded. An optional `parallel` feature, which needs
  `p3-circuit-prover/parallel`, could speed it up.
- 2→1 tree aggregation needs a small fork of Plonky3-recursion, because the custom-statement APIs
  are `pub(crate)`.
