# voter_stark

Proof of concept: **private, post-quantum voter-eligibility proofs** with zero-knowledge STARKs
([Plonky3](https://github.com/Plonky3/Plonky3)), generated and verified **in the browser via
WebAssembly**, plus **recursive aggregation** of all ballot proofs into one proof that every voter
can check their own vote against.

> **NOT AUDITED.** Research code. Do not use for real elections.

- `2^depth` registered voters in a Poseidon2 Merkle tree; a leaf is `H(secret)`. The depth
  (1–5, default 3 = 8 voters) is chosen per election, e.g. in the web GUI.
- A voter proves "I know a secret whose leaf is in the tree with this root" and publishes a
  nullifier `H(secret, election_id)` (stops double voting) plus their vote. The proof reveals
  nothing else.
- The registrar signs `(election_id, depth, root)` with **ML-DSA-65** (FIPS 204). The signed
  depth selects the `VoterAir` that every ballot is verified against.
- Everything is hash-based (Poseidon2 over BabyBear, FRI): no elliptic curves or factoring.
- A native **aggregator** verifies all `2^depth` ballot STARKs *inside a recursive circuit*
  ([Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion)) and outputs one proof of
  `(eligibility_root, election_id, receipt_root, tally)`. Each voter gets a Merkle receipt path
  and checks **only their own** `(nullifier, vote)` against `receipt_root`.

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
        │   ◀── 202 { jobId }                                                          aggregate 2^d → 1 (recursive)
        └── GET /api/aggregate/<id> ─▶ app/api/aggregate/[id]/route.ts                 derive verifier key, verify
            (poll: stage, elapsed)     ◀──── statement + 2^d receipt paths ─────────── save proofs/aggregate-*.bin
                                                                                       + proofs/ballots/<nullifier>.bin
 voter-device worker (wasm)
   verify_receipt(own nullifier, own vote, own path, receipt_root)  → ✓ / ✗
```

Recursive aggregation runs natively because it is far too heavy for wasm. Compiling the
recursion crates for wasm takes more than 35 minutes, and aggregation peaks around 2.3 GB of
memory for 8 ballots (growing roughly linearly with the ballot count). Next.js only queues it as
a background job and the page polls the job's stage; results are also kept in
`proofs/jobs/<id>.json`. Ballot proving and verifying and the receipt checks stay in the browser.

| Path | What |
|---|---|
| `src/air.rs` | `VoterAir::new(depth)`: one Poseidon2 permutation per row (leaf, `depth` Merkle levels, nullifier), vote range check, public-value layout `pv` |
| `src/stark.rs` | ZK uni-stark config (hiding FRI, salted Merkle), `prove_eligibility` / `verify_eligibility_at(depth)` |
| `src/hash.rs`, `src/tree.rs` | Native Poseidon2 hashes (leaf, compress, nullifier, receipt leaf) and the Merkle tree (`MIN_DEPTH..=MAX_DEPTH`) |
| `src/registry.rs`, `src/ballot.rs` | Registrar (ML-DSA-65 signed root), `BallotBox` (verify, nullifier set, tally) |
| `src/proof_store.rs` | Portable ballot files `proofs/ballots/<nullifier>.bin` |
| `src/receipts.rs` | Receipt tree, `verify_receipt`, path encoding for wasm/JSON |
| `src/aggregate.rs` | *(feature `aggregation`)* recursion configs, the 2^depth→1 circuit, `aggregate`, `AggregateVerifier::derive_for(depth)` |
| `src/bin/aggregator.rs` | *(feature `aggregation`)* JSON stdin→stdout aggregator used by the web app |
| `src/main.rs` | CLI demo: register, vote, attacks, stored proof, aggregation, receipts, tally |
| `tests/negative.rs` | Soundness and negative tests for ballots (15) |
| `tests/depth.rs` | Runtime tree depth: every depth proves/verifies, depth bound to the signature (5) |
| `tests/aggregation.rs` | Aggregation and receipt tests (12, plus 2 slow `--ignored` ones at depths 1 and 4) |
| `wasm/` | wasm-bindgen wrapper (`Election`, `prove_ballot`, `verify_receipt`), built without `aggregation` |
| `web/` | Next.js test bench: guided run, security test suite, benchmarks, reports; Web Workers (`public/worker.js`); background aggregation job API |
| `chain/` | Stores aggregate proofs on Ethereum (SSTORE2 chunks + `ProofRegistry`), see `chain/README.md` |

### Public statements

| Proof | Public values |
|---|---|
| Ballot (`air::pv`) | `root[8], nullifier[8], election_id, vote` |
| Aggregate (`aggregate::agg_pv`) | `eligibility_root[8], election_id, receipt_root[8], tally[3]` |

The receipt leaf is `Poseidon2(nullifier ‖ vote ‖ 3 ‖ 0…)[..8]`. Internal nodes reuse the voter
tree's `compress`. Inside the aggregation circuit:

- every ballot STARK is verified;
- all roots and election ids must be equal;
- nullifiers must be pairwise distinct;
- the tally is summed from the votes;
- `receipt_root` is recomputed from the ballots.

## Quick start

Prerequisites: stable Rust, `rustup target add wasm32-unknown-unknown`,
[wasm-pack](https://github.com/wasm-bindgen/wasm-pack), Node.js.

```bash
# Rust: CLI demo and tests (always --release; recursion is unusable in debug)
cargo run --release
cargo test --release                      # aggregation tests take about 3 minutes
cargo test --release --test negative      # fast ballot tests only

# Browser
cd web
npm install
npm run wasm          # build wasm into public/pkg (about 40 s)
npm run aggregator    # build the native aggregator binary (target/release/aggregator)
npm run dev           # open http://localhost:3000 and click Run
```

The page runs:
1. a sequential phase;
2. a parallel proving phase;
3. the Aggregate phase, which calls the native aggregator (about 2 minutes) and then
   self-checks each voter's receipt in wasm.

### Cargo feature `aggregation`

On by default. It pulls in Plonky3-recursion (pinned git rev `3a69ba6`) and the
`aggregator` binary. `wasm/` depends on `voter_stark` with `default-features = false`, so no
recursion code reaches the browser build.

## Web UI and test reports

`cd web && npm run dev`. The page has four sections, a glossary (every technical word is also
explained on hover) and an Auto / Light / Dark theme switch.

- **Run test** walks through one election in four guided steps. Each step has a "what happens"
  box (what it proves, where it runs, how long it takes), one main button, and its result table:
  1. **Set up the election:** pick a size (Quick 2 voters … Maximum 32, each with a time and
     server-RAM estimate). Shows the root, the signature and the voter list.
  2. **Cast ballots:** every voter proves and submits a ballot. The table shows prove time,
     verify time, proof size and the ballot-box result.
  3. **Build the aggregate proof:** a background server job, with server stages and the result
     (proof size, times, peak RAM, statement, tally).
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
  - aggregator: a bad ballot hidden in the batch, checked with the fast pre-check and optionally
    against the recursive circuit alone;
  - aggregate proof: flipped bytes, inflated or moved tally, changed roots or election id;
  - receipts: wrong vote, corrupted path, someone else's receipt.

  Presets: Quick (≈20 s), Standard, Full (≈1 min). The suite prepares its own small election. A
  test PASSES when the attack is rejected; a FAIL would be a security bug.
- **Benchmarks:** browser proving on 1 vs N workers, and a depth sweep (aggregation time, proof
  size and server memory per depth, with charts).
- **Reports:** downloads, run history and comparison.

**Stopping server jobs.** While an aggregation runs, one line in the header shows its process id
and time left, a **■ Stop** button and a folded **Job details** section. The section holds the
time limit, the "keep running" choice, and the exact `kill <pid>` / `kill -9 <pid>` /
`pkill -f target/release/aggregator` commands to copy into a terminal. The server also stops a
job by itself in these cases:
- when the page is closed (unless "keep running" is ticked);
- after 60 s without a status check;
- at a time limit you can extend (+10 min) or remove; set `AGGREGATOR_TIME_LIMIT_S` to change
  the default;
- when the Next.js server stops.

The aggregator itself exits if the server process dies.

A collapsed technical console at the bottom logs everything, including the server aggregator's
own output. It opens by itself on errors.

The **Reports** tab downloads the current session (or a past server job loaded by id) as a
self-contained **HTML** page (print it to PDF), an **Excel** workbook (Summary, Verdict, Setup, Proving,
Ballots, Pipeline, Benchmark, Security tests, Depth sweep, Aggregation stages, Receipts,
Comparison, Log) or **JSON**. Optional free-text "device
notes" and the server's CPU/RAM go into the report unless the privacy toggle is off. Runs are kept
in the browser's history (last 20); select several, or import older `.json`/`.html` reports, to
compare them side by side.

## Measured numbers

Measured on the development machine, single-threaded native unless noted:

| | |
|---|---|
| Ballot proof | about 117 KiB, prove 0.5–0.9 s, verify about 8 ms |
| Aggregate 8 → 1 | 106–150 s, about 2.3 GB peak RSS, about 330–340 KiB |
| Aggregate 2 → 1 (depth 1) | about 21–26 s, about 290 KiB |
| Aggregate 16 → 1 (depth 4) | about 197 s, about 4.7 GB peak RSS |
| Derive the aggregate verifier key from scratch | 22–30 s |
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
  with the registrar-signed root. The fingerprint must reach voters on a channel they trust.
- **Receipt privacy:** a receipt path reveals sibling hashes. With only 3 candidates a sibling
  leaf's vote can be brute-forced from a known nullifier. Nullifiers and votes are public per
  ballot anyway.
- **Invalid-child test gap:** a ballot whose vote was changed after proving is rejected while
  the aggregator rebuilds its FRI query paths, before the circuit runs. Duplicate nullifiers and
  mixed elections are rejected inside the circuit.
- **Batch size = voter count:** one aggregate covers all `2^depth` ballots, so aggregation
  memory caps the depth at 5 (32 ballots). Larger electorates would need 2→1 tree aggregation.
- **Job state is in memory:** the job queue lives in the Next.js server process; finished
  results persist in `proofs/jobs/`; a job still running when the server stops is killed, not resumed.
- **Dev tooling:** tools that `LD_PRELOAD` a Node addon into `next dev`, such as the Console
  Ninja extension, would crash the native child process. The API route strips `LD_PRELOAD`.

## License

MIT, see [`License`](License).
