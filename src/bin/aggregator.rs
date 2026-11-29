//! Native aggregator service: one JSON request on stdin, one JSON response on stdout.
//!
//! Recursive aggregation is too heavy for wasm, so the web app's API route
//! (`web/app/api/aggregate/route.ts`) runs this binary as a background job. It aggregates the
//! browser's `2^depth` ballots,
//! verifies the aggregate with an independently derived key, saves the aggregate proof under
//! `proofs/` and each ballot as a portable file under `proofs/ballots/`, and returns the public statement plus every ballot's receipt path. The browser then lets each
//! voter check their own receipt in wasm.
//!
//! Request:  `{ root: [u32; 8], rootSignature: [u8], electionId, depth,
//!              ballots: [{ nullifier: [u32; 8], vote, proof: [u8] }; 2^depth] }`
//! Response: `{ ok, error?, depth, aggregateMs, deriveMs, verifyMs, peakRssKb?, verify, proofBytes, proofFile,
//!              ballotDir, ballotFiles: [string; n], statement: [u32; 20], receipts: [[u32; 9·depth]; n] }`
//!           with `n = 2^depth` (`receipts[i]` is ballot `i`'s path)
//!
//! Optional request fields (attack experiments from the web UI):
//! - `skipPrechecks`: skip the native child verification and duplicate check, so a bad batch
//!   reaches the recursive circuit (`aggregate_unchecked`), which must reject it on its own.
//! - `aggregateAttacks`: after the honest verify, also try to verify forged aggregates (flipped
//!   proof bytes, edited statements). Results go to `attacks: [{ name, rejected, detail }]`.
//!
//! - `registrarKey`: the registrar's encoded ML-DSA-65 public key (1952 bytes). When present, the
//!   signed root is verified against it before any proving (also with `skipPrechecks`), and the job
//!   fails if the signature does not match `(electionId, depth, root)`. The web app always sends it.
//!
//! `rootSignature` is the registrar's ML-DSA-65 signature over `(electionId, depth, root)`. It is also
//! stored in each ballot file; whoever loads a file checks it against their pinned key with
//! `proof_store::verify_file`.
//!
//! Parent watchdog (Unix): the binary exits by itself within about a second if its parent process
//! (the Next.js server) disappears, so a crashed or `kill -9`ed server cannot leave a heavy
//! aggregation running. Set `AGGREGATOR_NO_PARENT_WATCH=1` to disable it for manual runs.
//!
//! Progress goes to stderr; lines starting with `stage: ` name the current step, and the web
//! app's job runner shows them in the GUI.

use std::io::Read;
use std::time::Instant;

use ml_dsa::{MlDsa65, Signature};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use voter_stark::aggregate::{
    AggProof, AggregateBundle, AggregateStatement, AggregateVerifier, aggregate_for_root, aggregate_unchecked,
    deserialize_agg, serialize_agg,
};
use voter_stark::air::public_values;
use voter_stark::stark::deserialize;
use voter_stark::ballot::Ballot;
use voter_stark::hash::{Digest, F};
use voter_stark::proof_store;
use voter_stark::receipts::encode_path;
use voter_stark::registry::SignedRoot;
use voter_stark::tree::{MAX_DEPTH, MIN_DEPTH, depth_supported};

const PROOF_DIR: &str = "proofs";
const BALLOT_DIR: &str = "proofs/ballots";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    root: [u32; 8],
    root_signature: Vec<u8>,
    election_id: u32,
    depth: u32,
    ballots: Vec<BallotIn>,
    #[serde(default)]
    skip_prechecks: bool,
    #[serde(default)]
    aggregate_attacks: bool,
    #[serde(default)]
    registrar_key: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct AttackResult {
    name: String,
    rejected: bool,
    detail: String,
}

#[derive(Deserialize)]
struct BallotIn {
    nullifier: [u32; 8],
    vote: u32,
    proof: Vec<u8>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    depth: u32,
    aggregate_ms: f64,
    derive_ms: f64,
    verify_ms: f64,
    /// Peak resident memory of this process in KiB (Linux `VmHWM`); absent elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_rss_kb: Option<u64>,
    verify: String,
    proof_bytes: usize,
    proof_file: String,
    ballot_dir: String,
    ballot_files: Vec<String>,
    statement: Vec<u32>,
    receipts: Vec<Vec<u32>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attacks: Vec<AttackResult>,
}

/// Exit when the parent process goes away (we get re-parented, so `parent_id` changes).
#[cfg(unix)]
fn watch_parent() {
    if std::env::var_os("AGGREGATOR_NO_PARENT_WATCH").is_some() {
        return;
    }
    let parent = std::os::unix::process::parent_id();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if std::os::unix::process::parent_id() != parent {
                // Not `eprintln!`: with the parent gone, stderr is usually a broken pipe and
                // `eprintln!` would panic (killing only this thread) instead of exiting.
                use std::io::Write;
                let _ = writeln!(std::io::stderr(), "stage: parent process {parent} is gone; stopping the aggregation");
                std::process::exit(143);
            }
        }
    });
}

#[cfg(not(unix))]
fn watch_parent() {}

fn main() {
    watch_parent();
    let response = run().unwrap_or_else(|error| Response {
        error: Some(error),
        ..Default::default()
    });
    println!("{}", serde_json::to_string(&response).expect("response serialization"));
}

fn run() -> Result<Response, String> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let req: Request = serde_json::from_str(&input).map_err(|e| format!("bad request: {e}"))?;
    let root = digest(&req.root).ok_or("non-canonical root")?;
    let depth = req.depth as usize;
    if !depth_supported(depth) {
        return Err(format!("depth {depth} outside {MIN_DEPTH}..={MAX_DEPTH}"));
    }
    if req.ballots.len() != 1 << depth {
        return Err(format!(
            "depth {depth} needs {} ballots, got {}",
            1 << depth,
            req.ballots.len()
        ));
    }
    let signed = SignedRoot {
        election_id: req.election_id,
        depth: req.depth,
        root,
        signature: Signature::<MlDsa65>::try_from(req.root_signature.as_slice())
            .map_err(|_| "malformed root signature")?,
    };
    if let Some(key) = &req.registrar_key {
        eprintln!("stage: checking registrar signature");
        let vk = voter_stark::package::decode_key(key).ok_or("malformed registrar key")?;
        if !signed.verify(&vk) {
            return Err("registrar signature does not match (election id, depth, root)".into());
        }
    }
    let ballots = req
        .ballots
        .into_iter()
        .map(|b| {
            Ok(Ballot {
                nullifier: digest(&b.nullifier).ok_or("non-canonical nullifier")?,
                vote: b.vote,
                proof: b.proof,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    eprintln!("stage: aggregating {} ballots (depth {depth})", ballots.len());
    let t = Instant::now();
    let bundle = if req.skip_prechecks {
        eprintln!("native pre-checks skipped: the recursive circuit must reject a bad batch");
        aggregate_in_circuit_only(&ballots, &root, req.election_id)?
    } else {
        aggregate_for_root(&ballots, &root, req.election_id).map_err(|e| format!("{e:?}"))?
    };
    let aggregate_ms = ms(t);

    eprintln!("stage: deriving verifier key");
    let t = Instant::now();
    let verifier = AggregateVerifier::derive_for(depth).map_err(|e| format!("{e:?}"))?;
    let derive_ms = ms(t);
    eprintln!("stage: verifying aggregate");
    let t = Instant::now();
    let verify = format!("{:?}", verifier.verify(&bundle.proof, &bundle.statement));
    let verify_ms = ms(t);
    let attacks = if req.aggregate_attacks {
        eprintln!("stage: trying forged aggregates");
        forged_aggregates(&verifier, &bundle)
    } else {
        Vec::new()
    };

    eprintln!("stage: saving proofs");
    let bytes = serialize_agg(&bundle.proof);
    let hex: String = bundle
        .statement
        .receipt_root
        .iter()
        .map(|x| format!("{:08x}", x.as_canonical_u32()))
        .collect();
    let proof_file = format!("{PROOF_DIR}/aggregate-{hex}.bin");
    std::fs::create_dir_all(PROOF_DIR).map_err(|e| e.to_string())?;
    std::fs::write(&proof_file, &bytes).map_err(|e| e.to_string())?;
    let ballot_files = ballots
        .iter()
        .map(|b| {
            proof_store::save(BALLOT_DIR, &signed, b)
                .map(|p| p.display().to_string())
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    eprintln!(
        "done: {verify}, saved {proof_file} and {} ballots in {BALLOT_DIR}/",
        ballot_files.len()
    );

    Ok(Response {
        ok: true,
        error: None,
        depth: req.depth,
        aggregate_ms,
        derive_ms,
        verify_ms,
        peak_rss_kb: peak_rss_kb(),
        verify,
        proof_bytes: bytes.len(),
        proof_file,
        ballot_dir: BALLOT_DIR.to_string(),
        ballot_files,
        statement: bundle.statement.to_u32s(),
        receipts: (0..ballots.len())
            .map(|i| encode_path(&bundle.receipts.path(i)))
            .collect(),
        attacks,
    })
}

/// `skipPrechecks`: no native verification or duplicate check, only the recursive circuit.
/// Some invalid witnesses panic inside the prover instead of returning an error, so panics are
/// caught and reported as a rejection.
fn aggregate_in_circuit_only(ballots: &[Ballot], root: &Digest, election_id: u32) -> Result<AggregateBundle, String> {
    let children = ballots
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let proof = deserialize(&b.proof).ok_or(format!("ballot {i}: malformed proof bytes"))?;
            Ok((proof, public_values(root, &b.nullifier, election_id, b.vote)))
        })
        .collect::<Result<Vec<_>, String>>()?;
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| aggregate_unchecked(&children))) {
        Ok(r) => r.map_err(|e| format!("rejected by the recursive circuit: {e:?}")),
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "panic".into());
            Err(format!("rejected by the recursive circuit (prover panicked): {msg}"))
        }
    }
}

/// Forged aggregates the verifier must reject: flipped bytes in the STARK part of the proof
/// (as in `tests/aggregation.rs::tampered_aggregate_proof_rejected`) and edited statements
/// (as in `wrong_statement_rejected`).
fn forged_aggregates(verifier: &AggregateVerifier, bundle: &AggregateBundle) -> Vec<AttackResult> {
    let mut out = Vec::new();
    let bytes = serialize_agg(&bundle.proof);
    let stark_len = postcard::to_allocvec(&bundle.proof.proof).map(|v| v.len()).unwrap_or(bytes.len());
    for (label, pos) in [("20%", stark_len / 5), ("50%", stark_len / 2), ("80%", 4 * stark_len / 5), ("end", stark_len.saturating_sub(20))] {
        let mut bad = bytes.clone();
        bad[pos] ^= 1;
        let (rejected, detail) = match deserialize_agg(&bad) {
            None => (true, "rejected: proof no longer deserializes".to_string()),
            Some(p) => verdict(verifier, &p, &bundle.statement),
        };
        out.push(AttackResult { name: format!("aggregate proof with one bit flipped at byte {pos} ({label})"), rejected, detail });
    }
    let ok = &bundle.statement;
    let mut cases: Vec<(&str, AggregateStatement)> = Vec::new();
    let mut s = ok.clone();
    s.tally[0] += 1;
    cases.push(("statement: tally inflated (candidate 0 + 1)", s));
    let mut s = ok.clone();
    s.tally = [ok.tally[2], ok.tally[0], ok.tally[1]];
    cases.push(("statement: tally rotated (same total)", s));
    let mut s = ok.clone();
    s.receipt_root[0] += F::ONE;
    cases.push(("statement: receipt root changed", s));
    let mut s = ok.clone();
    s.eligibility_root[7] += F::ONE;
    cases.push(("statement: eligibility root changed", s));
    let mut s = ok.clone();
    s.election_id += 1;
    cases.push(("statement: election id changed", s));
    for (name, s) in cases {
        if &s == ok {
            out.push(AttackResult { name: name.into(), rejected: true, detail: "skipped: edit leaves the statement unchanged".into() });
            continue;
        }
        let (rejected, detail) = verdict(verifier, &bundle.proof, &s);
        out.push(AttackResult { name: name.into(), rejected, detail });
    }
    out
}

fn verdict(verifier: &AggregateVerifier, proof: &AggProof, st: &AggregateStatement) -> (bool, String) {
    match verifier.verify(proof, st) {
        Ok(()) => (false, "ACCEPTED by the verifier".into()),
        Err(e) => (true, format!("rejected: {:.200}", format!("{e:?}"))),
    }
}

/// Peak resident set size in KiB, from `/proc/self/status` (Linux only).
fn peak_rss_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

/// Rejects non-canonical values so every digest has exactly one encoding.
fn digest(v: &[u32; 8]) -> Option<Digest> {
    if v.iter().any(|&x| x >= F::ORDER_U32) {
        return None;
    }
    Some(v.map(F::from_u32))
}
