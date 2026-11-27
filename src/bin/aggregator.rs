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
//! Response: `{ ok, error?, depth, aggregateMs, deriveMs, verifyMs, verify, proofBytes, proofFile,
//!              ballotDir, ballotFiles: [string; n], statement: [u32; 20], receipts: [[u32; 9·depth]; n] }`
//!           with `n = 2^depth` (`receipts[i]` is ballot `i`'s path)
//!
//! `rootSignature` is the registrar's ML-DSA-65 signature over `(electionId, depth, root)`. It is stored
//! in each ballot file, not checked here (this service has no registrar key); whoever loads a file
//! checks it against their pinned key with `proof_store::verify_file`.
//!
//! Progress goes to stderr; lines starting with `stage: ` name the current step, and the web
//! app's job runner shows them in the GUI.

use std::io::Read;
use std::time::Instant;

use ml_dsa::{MlDsa65, Signature};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use voter_stark::aggregate::{AggregateVerifier, aggregate_for_root, serialize_agg};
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
    verify: String,
    proof_bytes: usize,
    proof_file: String,
    ballot_dir: String,
    ballot_files: Vec<String>,
    statement: Vec<u32>,
    receipts: Vec<Vec<u32>>,
}

fn main() {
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
    let bundle = aggregate_for_root(&ballots, &root, req.election_id).map_err(|e| format!("{e:?}"))?;
    let aggregate_ms = ms(t);

    eprintln!("stage: deriving verifier key");
    let t = Instant::now();
    let verifier = AggregateVerifier::derive_for(depth).map_err(|e| format!("{e:?}"))?;
    let derive_ms = ms(t);
    eprintln!("stage: verifying aggregate");
    let t = Instant::now();
    let verify = format!("{:?}", verifier.verify(&bundle.proof, &bundle.statement));
    let verify_ms = ms(t);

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
        verify,
        proof_bytes: bytes.len(),
        proof_file,
        ballot_dir: BALLOT_DIR.to_string(),
        ballot_files,
        statement: bundle.statement.to_u32s(),
        receipts: (0..ballots.len())
            .map(|i| encode_path(&bundle.receipts.path(i)))
            .collect(),
    })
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
