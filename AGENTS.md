# AGENTS.md

Context for AI coding agents working in this repo. Read `README.md` for the full picture.

## What this is

A proof of concept for zero-knowledge, post-quantum voter-eligibility proofs. It uses Plonky3
uni-stark with hiding FRI and Poseidon2 over BabyBear, plus an ML-DSA-65 signed root.

- Ballots are proven and verified **in the browser** (wasm, Web Workers).
- The voter tree has a runtime depth `d` (1–5, default 3), chosen in the GUI and signed by the
  registrar with the root. All `2^d` ballot proofs are **recursively aggregated natively** into
  one proof, as a background job started from Next.js.
- Each voter checks their own `(nullifier, vote)` against the aggregate's `receipt_root` using a
  Merkle receipt path.

**Current focus:** recursive aggregation and per-voter receipt verification, and their
browser integration.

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
- `src/hash.rs`: native Poseidon2. Every hash is one width-16 permutation truncated to 8.
- `src/bin/aggregator.rs`: JSON stdin→stdout service run by the web job queue
  (`web/app/api/aggregate/jobs.ts`). Prints `stage: …` progress lines on stderr.
- `wasm/src/lib.rs`: wasm-bindgen API (`Election::new(depth)`, `prove_ballot(…, depth, …)`,
  `verify_receipt`, `min_depth`/`max_depth`/`default_depth`).
- `web/public/worker.js`: worker commands `ping`, `setup`, `prove`, `submit`, `tally`,
  `checkReceipt`.
- `web/app/page.tsx`: benchmark UI (tree depth, Sequential, Parallel, background Aggregate job).
- `tests/negative.rs`: 15 ballot tests (default depth). `tests/depth.rs`: 5 runtime-depth tests.
  `tests/aggregation.rs`: 12 aggregation tests (they share one aggregate and serialize heavy
  work through a mutex), plus `--ignored` slow ones at depths 1 and 4.

## Commands

```bash
cargo test --release --test negative       # fast (~3 s)
cargo test --release --test depth          # fast
cargo test --release --test aggregation    # slow (~3 min, ~2.3 GB RAM)
cargo test --release --test aggregation -- --ignored --test-threads=1   # depths 1 and 4 (slower, more RAM)
cargo test --release                       # everything
cargo test --release --no-default-features # library without recursion (what wasm uses)
cargo run --release [-- <depth>]           # CLI demo incl. aggregation (default depth 3)
cd web && npm run wasm                     # wasm-pack build into web/public/pkg
cd web && npm run aggregator               # cargo build --release --bin aggregator
cd web && npm run dev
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
    `{ root, rootSignature, electionId, depth, ballots: [{ nullifier, vote, proof }; 2^depth] }`
    returns `202 { ok, jobId, status, stage }` immediately.
  - `GET /api/aggregate/<jobId>` returns
    `{ ok, id, depth, ballots, status: queued|running|done|error, stage, elapsedMs, result?, error? }`.
  - `result` is the aggregator's output: `{ ok, depth, aggregateMs, deriveMs, verifyMs, verify,
    proofBytes, proofFile, ballotDir, ballotFiles[n], statement[20], receipts[n][9·depth] }`
    with `n = 2^depth`.
  - Jobs run one at a time (memory). State is in memory on `globalThis`; finished jobs are also
    written to `proofs/jobs/<jobId>.json`.
  The aggregate goes to `proofs/aggregate-<receipt-root>.bin`, each ballot to
  `proofs/ballots/<nullifier>.bin` (`proof_store` format, with the root signature embedded).
- The job runner strips `LD_PRELOAD` before spawning the native binary. Editor extensions inject Node
  addons that crash it.
- `web/public/pkg/` is generated; never edit it by hand.

## Known gaps and next ideas

- There is no test where a forged child proof reaches the in-circuit verifier. Today the
  invalid-child case fails earlier, in FRI path reconstruction.
- The batch size equals the voter count `2^depth`, so aggregation memory caps the depth at 5.
- Native aggregation is single-threaded. An optional `parallel` feature, which needs
  `p3-circuit-prover/parallel`, could speed it up.
- 2→1 tree aggregation needs a small fork of Plonky3-recursion, because the custom-statement APIs
  are `pub(crate)`.
