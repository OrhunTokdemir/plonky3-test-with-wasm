//! Native aggregator service: one JSON request on stdin, one JSON response on stdout.
//!
//! Recursive aggregation is too heavy for wasm, so the web app's API route
//! (`web/app/api/aggregate/route.ts`) runs this binary as a background job. It sorts the
//! browser's ballots by nullifier, splits them into groups that fit the memory budget, proves
//! the groups (several at once if they fit), merges the group proofs into one proof if a merge
//! fits, then verifies everything with independently derived keys. It saves the proofs under
//! `proofs/` and each ballot as a portable file under `proofs/ballots/`, and returns the public
//! statement plus every ballot's receipt. The browser then lets each voter check their own
//! receipt in wasm.
//!
//! Request:  `{ root: [u32; 8], rootSignature: [u8], electionId, depth,
//!              ballots: [{ nullifier: [u32; 8], vote, proof: [u8] | base64 }; k] }`
//!           with `1 <= k <= min(2^depth, 2^MAX_TURNOUT_DEPTH)`.
//! Response: `{ ok, error?, depth, turnout, groupDepth, parallel, merge, groups: [...], merged?,
//!              statement: [u32; 45], verify, proofBytes, proofFile, proofDir, ballotDir,
//!              ballotFiles, receipts: [[u32; 9·groupDepth]; k], receiptGroups: [k],
//!              groupRoots: [[u32; 8]; g], timings, ram, attacks? }`.
//!           `receipts[i]`/`receiptGroups[i]` belong to request ballot `i`.
//!
//! Optional request fields:
//! - `budgetGb` (default 24): memory budget; picks the group size, how many groups run at once
//!   and whether merging fits (`election::options_for_budget`). Lowered to the memory that is
//!   free when the job starts (`MemAvailable`), unless `AGGREGATOR_IGNORE_FREE_MEM=1`.
//! - `maxGroupDepth`, `parallel`, `merge`: override those choices.
//! - `checkpointDir`: directory (under `proofs/`) for per-group checkpoints. A rerun with the
//!   same ballots reuses every group already proven there.
//! - `skipPrechecks`: skip the native ballot checks, so a bad batch reaches the recursive
//!   circuits, which must reject it on their own.
//! - `aggregateAttacks`: after the honest verify, also try to verify forged aggregates (flipped
//!   proof bytes, edited statements, broken group chains). Results go to
//!   `attacks: [{ name, rejected, detail }]`.
//! - `registrarKey`: the registrar's encoded ML-DSA-65 public key (1952 bytes). When present, the
//!   signed root is verified against it before any proving (also with `skipPrechecks`), and the
//!   job fails if the signature does not match `(electionId, depth, root)`.
//!
//! `rootSignature` is the registrar's ML-DSA-65 signature over `(electionId, depth, root)`. It is
//! also stored in each ballot file and in `election.json`; `verify-election` checks it.
//!
//! Parent watchdog (Unix): the binary exits by itself within about a second if its parent process
//! (the Next.js server) disappears, so a crashed or `kill -9`ed server cannot leave a heavy
//! aggregation running. Set `AGGREGATOR_NO_PARENT_WATCH=1` to disable it for manual runs.
//!
//! Progress goes to stderr; lines starting with `stage: ` name the current step, and the web
//! app's job runner shows them in the GUI.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use ml_dsa::{MlDsa65, Signature};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Deserializer, Serialize};
use voter_stark::aggregate::{
    AggProof, AggregateStatement, AggregateVerifier, deserialize_agg, serialize_agg,
};
use voter_stark::ballot::Ballot;
use voter_stark::election::{self, ElectionAggregate, Event, Options, options_for_budget};
use voter_stark::hash::{Digest, F};
use voter_stark::merge;
use voter_stark::proof_store;
use voter_stark::receipts::encode_path;
use voter_stark::registry::SignedRoot;
use voter_stark::tree::{MAX_DEPTH, MAX_GROUP_DEPTH, MIN_DEPTH, depth_supported};

const PROOF_DIR: &str = "proofs";
const BALLOT_DIR: &str = "proofs/ballots";
const DEFAULT_BUDGET_GB: f64 = 24.0;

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
    #[serde(default)]
    budget_gb: Option<f64>,
    #[serde(default)]
    max_group_depth: Option<usize>,
    #[serde(default)]
    parallel: Option<usize>,
    #[serde(default)]
    merge: Option<bool>,
    #[serde(default)]
    checkpoint_dir: Option<String>,
}

#[derive(Deserialize)]
struct BallotIn {
    nullifier: [u32; 8],
    vote: u32,
    #[serde(deserialize_with = "bytes_or_base64")]
    proof: Vec<u8>,
}

/// Proof bytes as a JSON byte array or a base64 string (4x smaller requests).
fn bytes_or_base64<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum In {
        Bytes(Vec<u8>),
        Text(String),
    }
    match In::deserialize(d)? {
        In::Bytes(b) => Ok(b),
        In::Text(s) => base64_decode(&s).ok_or_else(|| serde::de::Error::custom("bad base64 proof")),
    }
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        match chunk.len() {
            4 => out.extend_from_slice(&bytes[1..4]),
            3 => out.extend_from_slice(&bytes[1..3]),
            2 => out.push(bytes[1]),
            _ => return None,
        }
    }
    Some(out)
}

#[derive(Serialize)]
struct AttackResult {
    name: String,
    rejected: bool,
    detail: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupOut {
    statement: Vec<u32>,
    ballots: u32,
    proof_file: String,
    proof_bytes: usize,
    prove_ms: f64,
    resumed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MergeNodeOut {
    statement: Vec<u32>,
    proof_file: String,
    proof_bytes: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MergedOut {
    /// `levels[0]` are the merges of groups; the last level holds the root.
    levels: Vec<Vec<MergeNodeOut>>,
    merge_ms: f64,
    /// Rebuilding every merge key from the group key, plus verifying all merge proofs.
    derive_verify_ms: f64,
    verify: String,
}

/// Peak RAM per stage (KiB, Linux `VmHWM` reset before each stage).
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Ram {
    prove_kb: Option<u64>,
    merge_kb: Option<u64>,
    derive_kb: Option<u64>,
    verify_kb: Option<u64>,
    /// Rebuilding the merge keys and verifying the merge tree.
    merge_verify_kb: Option<u64>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    depth: u32,
    turnout: usize,
    group_depth: usize,
    parallel: usize,
    merge: bool,
    budget_gb: f64,
    /// The budget the request asked for, and the free memory when the job started (Linux).
    budget_requested_gb: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    free_mem_gb: Option<f64>,
    /// Wall time of building the group circuit and proving every group.
    aggregate_ms: f64,
    build_ms: f64,
    derive_ms: f64,
    verify_ms: f64,
    /// Peak resident memory of this process in KiB (Linux `VmHWM`, over the whole run); absent elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_rss_kb: Option<u64>,
    ram: Ram,
    /// Result of the independent verification of the whole election.
    verify: String,
    groups: Vec<GroupOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    merged: Option<MergedOut>,
    /// Size of the final proof (the merged root, or the only group).
    proof_bytes: usize,
    /// The final proof, `proofs/aggregate-<receipt commitment>.bin`; absent with several unmerged groups.
    proof_file: String,
    /// Every published file of this election: `election.json`, groups, merges.
    proof_dir: String,
    ballot_dir: String,
    ballot_files: Vec<String>,
    statement: Vec<u32>,
    receipts: Vec<Vec<u32>>,
    receipt_groups: Vec<usize>,
    group_roots: Vec<[u32; 8]>,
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

/// `stage: …` progress line (never panics on a closed stderr).
fn stage(msg: &str) {
    let _ = writeln!(std::io::stderr(), "stage: {msg}");
}

fn run() -> Result<Response, String> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let req: Request = serde_json::from_str(&input).map_err(|e| format!("bad request: {e}"))?;
    drop(input);
    let root = digest(&req.root).ok_or("non-canonical root")?;
    let depth = req.depth as usize;
    if !depth_supported(depth) {
        return Err(format!("depth {depth} outside {MIN_DEPTH}..={MAX_DEPTH}"));
    }
    let signed = SignedRoot {
        election_id: req.election_id,
        depth: req.depth,
        root,
        signature: Signature::<MlDsa65>::try_from(req.root_signature.as_slice())
            .map_err(|_| "malformed root signature")?,
    };
    if let Some(key) = &req.registrar_key {
        stage("checking registrar signature");
        let vk = voter_stark::package::decode_key(key).ok_or("malformed registrar key")?;
        if !signed.verify(&vk) {
            return Err("registrar signature does not match (election id, depth, root)".into());
        }
    }
    let ballots = req
        .ballots
        .into_iter()
        .map(|b| {
            if b.vote >= F::ORDER_U32 {
                return Err("non-canonical vote".to_string());
            }
            Ok(Ballot {
                nullifier: digest(&b.nullifier).ok_or("non-canonical nullifier")?,
                vote: b.vote,
                proof: b.proof,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    // Never plan for more memory than is free right now (other programs may hold much of it);
    // `AGGREGATOR_IGNORE_FREE_MEM=1` keeps the requested budget anyway.
    let requested_gb = req.budget_gb.filter(|b| b.is_finite() && *b > 0.0).unwrap_or(DEFAULT_BUDGET_GB);
    let free_gb = mem_available_gb();
    let budget_gb = match free_gb {
        Some(free) if free < requested_gb && std::env::var_os("AGGREGATOR_IGNORE_FREE_MEM").is_none() => {
            let b = (free * 10.0).floor() / 10.0;
            stage(&format!(
                "only {free:.1} GB of memory is free: budget lowered from {requested_gb} GB to {b} GB"
            ));
            b.max(1.0)
        }
        _ => requested_gb,
    };
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let (auto_depth, auto_parallel, auto_merge) = options_for_budget(budget_gb, ballots.len(), cores);
    let checkpoint = req
        .checkpoint_dir
        .as_deref()
        .map(checkpoint_path)
        .transpose()?;
    let merge_wanted = req.merge.unwrap_or(true) && auto_merge;
    let opts = Options {
        max_group_depth: req.max_group_depth.unwrap_or(auto_depth).clamp(1, MAX_GROUP_DEPTH),
        parallel: req.parallel.unwrap_or(auto_parallel).max(1),
        // Merged below, separately, to measure its memory on its own.
        merge: false,
        checkpoint: checkpoint.as_deref(),
        skip_prechecks: req.skip_prechecks,
    };
    let plan = election::Plan::new(ballots.len(), opts.max_group_depth).map_err(|e| format!("{e:?}"))?;
    stage(&format!(
        "aggregating {} ballots (tree depth {depth}): {} group(s) of {} slots, {} at once, merge {}, budget {budget_gb} GB",
        ballots.len(),
        plan.groups,
        plan.slots(),
        opts.parallel.min(plan.groups),
        if merge_wanted && plan.groups > 1 { "on" } else { "off" },
    ));

    // Group proving (and merging) with per-stage peak RAM.
    let mut ram = Ram::default();
    reset_peak();
    let t = Instant::now();
    let on = |e: Event<'_>| match e {
        Event::Stage(s) => stage(s),
        Event::GroupDone { index, of, ms, resumed } => stage(&if resumed {
            format!("group {}/{of} taken from checkpoint", index + 1)
        } else {
            format!("group {}/{of} proven in {:.0} s", index + 1, ms / 1000.0)
        }),
        Event::Merge { level, index, of } => stage(&format!("merge level {level}: {}/{of}", index + 1)),
    };
    let result = if req.skip_prechecks {
        // Some invalid witnesses panic inside the prover instead of returning an error.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            election::aggregate_election(&ballots, &root, req.election_id, depth, &opts, &on)
        })) {
            Ok(r) => r.map_err(|e| format!("rejected by the recursive circuit: {e:?}")),
            Err(p) => Err(format!("rejected by the recursive circuit (prover panicked): {}", panic_msg(&p))),
        }
    } else {
        election::aggregate_election(&ballots, &root, req.election_id, depth, &opts, &on)
            .map_err(|e| format!("{e:?}"))
    };
    let mut agg = result?;
    let aggregate_ms = ms(t);
    ram.prove_kb = peak_rss_kb();
    if merge_wanted && agg.groups.len() > 1 {
        reset_peak();
        election::merge_groups(&mut agg, &on).map_err(|e| format!("merge: {e:?}"))?;
        ram.merge_kb = peak_rss_kb();
    }

    // Independent verification: derive the group key from scratch, verify every group and the
    // chain, compare with the signed election, then rebuild the merge keys and verify the merge.
    stage("deriving verifier key");
    reset_peak();
    let t = Instant::now();
    let key = AggregateVerifier::derive_group(depth, agg.plan.group_depth).map_err(|e| format!("{e:?}"))?;
    let derive_ms = ms(t);
    ram.derive_kb = peak_rss_kb();
    stage("verifying group proofs");
    reset_peak();
    let t = Instant::now();
    let pairs: Vec<(AggProof, AggregateStatement)> = agg
        .groups
        .iter()
        .map(|g| (copy_proof(&g.proof), g.statement))
        .collect();
    let verify = election::verify_groups(&key, &pairs)
        .map_err(|e| format!("{e:?}"))
        .and_then(|st| st.check_election(&root, req.election_id).map(|()| st))
        .map(|st| if st == agg.statement { "Ok(())".to_string() } else { "Err(statement differs)".to_string() })
        .unwrap_or_else(|e| format!("Err({e})"));
    let verify_ms = ms(t);
    ram.verify_kb = peak_rss_kb();
    let merged = match &agg.merged {
        Some(tree) => {
            stage("verifying merged proof (rebuilding merge keys)");
            reset_peak();
            let t = Instant::now();
            let levels: Vec<Vec<(Arc<AggProof>, AggregateStatement)>> = tree
                .levels
                .iter()
                .map(|l| l.iter().map(|n| (n.proof.clone(), n.statement)).collect())
                .collect();
            let v = merge::verify_tree(&key, &levels)
                .map_err(|e| format!("{e:?}"))
                .and_then(|st| st.check_election(&root, req.election_id).map(|()| st))
                .map(|st| if st == agg.statement { "Ok(())".to_string() } else { "Err(statement differs)".to_string() })
                .unwrap_or_else(|e| format!("Err({e})"));
            let derive_verify_ms = ms(t);
            ram.merge_verify_kb = peak_rss_kb();
            Some((v, derive_verify_ms))
        }
        None => None,
    };

    let attacks = if req.aggregate_attacks {
        stage("trying forged aggregates");
        forged_aggregates(&key, &agg)
    } else {
        Vec::new()
    };

    stage("saving proofs");
    let saved = save_all(&agg, &signed, req.registrar_key.as_deref())?;
    let ballot_files = ballots
        .iter()
        .map(|b| {
            proof_store::save(BALLOT_DIR, &signed, b)
                .map(|p| p.display().to_string())
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    let overall = match &merged {
        Some((v, _)) if verify == "Ok(())" => v.clone(),
        _ => verify.clone(),
    };
    let _ = writeln!(
        std::io::stderr(),
        "done: {overall}, saved {} and {} ballots in {BALLOT_DIR}/",
        saved.dir,
        ballot_files.len()
    );

    let mut receipts = Vec::with_capacity(ballots.len());
    let mut receipt_groups = Vec::with_capacity(ballots.len());
    for b in &ballots {
        let (g, path) = agg.receipt(&b.nullifier).ok_or("ballot missing from the receipts")?;
        receipts.push(encode_path(&path));
        receipt_groups.push(g);
    }
    Ok(Response {
        ok: true,
        error: None,
        depth: req.depth,
        turnout: ballots.len(),
        group_depth: agg.plan.group_depth,
        parallel: opts.parallel.min(agg.plan.groups),
        merge: agg.merged.is_some(),
        budget_gb,
        budget_requested_gb: requested_gb,
        free_mem_gb: free_gb,
        aggregate_ms,
        build_ms: agg.build_ms,
        derive_ms,
        verify_ms,
        peak_rss_kb: [ram.prove_kb, ram.merge_kb, ram.derive_kb, ram.verify_kb, ram.merge_verify_kb]
            .into_iter()
            .flatten()
            .max(),
        ram,
        verify: overall,
        groups: agg
            .groups
            .iter()
            .zip(&saved.groups)
            .map(|(g, (file, bytes))| GroupOut {
                statement: g.statement.to_u32s(),
                ballots: g.statement.count,
                proof_file: file.clone(),
                proof_bytes: *bytes,
                prove_ms: g.prove_ms,
                resumed: g.resumed,
            })
            .collect(),
        merged: merged.map(|(v, derive_verify_ms)| MergedOut {
            levels: saved.merges,
            merge_ms: agg.merge_ms,
            derive_verify_ms,
            verify: v,
        }),
        proof_bytes: saved.final_bytes,
        proof_file: saved.final_file,
        proof_dir: saved.dir,
        ballot_dir: BALLOT_DIR.to_string(),
        ballot_files,
        statement: agg.statement.to_u32s(),
        receipts,
        receipt_groups,
        group_roots: agg
            .group_roots()
            .iter()
            .map(|r| r.map(|x| x.as_canonical_u32()))
            .collect(),
        attacks,
    })
}

struct Saved {
    dir: String,
    groups: Vec<(String, usize)>,
    merges: Vec<Vec<MergeNodeOut>>,
    final_file: String,
    final_bytes: usize,
}

/// Publish everything under `proofs/aggregate-<commitment>/` (plus the final proof as
/// `proofs/aggregate-<commitment>.bin`): `election.json` (the signed election and the chained
/// statement), `group-<i>.bin|json`, `merge-<level>-<i>.bin|json`. `verify-election` reads it.
fn save_all(agg: &ElectionAggregate, signed: &SignedRoot, registrar_key: Option<&[u8]>) -> Result<Saved, String> {
    let hex: String = agg
        .statement
        .receipt_commitment()
        .iter()
        .map(|x| format!("{:08x}", x.as_canonical_u32()))
        .collect();
    let dir = format!("{PROOF_DIR}/aggregate-{hex}");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let write = |name: &str, proof: &AggProof, st: &AggregateStatement| -> Result<(String, usize), String> {
        let bytes = serialize_agg(proof);
        let file = format!("{dir}/{name}.bin");
        std::fs::write(&file, &bytes).map_err(|e| e.to_string())?;
        std::fs::write(format!("{dir}/{name}.json"), serde_json::to_vec(&st.to_u32s()).unwrap())
            .map_err(|e| e.to_string())?;
        Ok((file, bytes.len()))
    };
    let groups = agg
        .groups
        .iter()
        .enumerate()
        .map(|(i, g)| write(&format!("group-{i}"), &g.proof, &g.statement))
        .collect::<Result<Vec<_>, _>>()?;
    let mut merges = Vec::new();
    if let Some(tree) = &agg.merged {
        for (lvl, level) in tree.levels.iter().enumerate().skip(1) {
            let mut out = Vec::new();
            for (i, n) in level.iter().enumerate() {
                let (file, bytes) = write(&format!("merge-{lvl}-{i}"), &n.proof, &n.statement)?;
                out.push(MergeNodeOut { statement: n.statement.to_u32s(), proof_file: file, proof_bytes: bytes });
            }
            merges.push(out);
        }
    }
    let final_proof: Option<&AggProof> = match &agg.merged {
        Some(tree) => Some(&tree.root().proof),
        None if agg.groups.len() == 1 => Some(&agg.groups[0].proof),
        None => None,
    };
    let (final_file, final_bytes) = match final_proof {
        Some(p) => {
            let bytes = serialize_agg(p);
            let file = format!("{PROOF_DIR}/aggregate-{hex}.bin");
            std::fs::write(&file, &bytes).map_err(|e| e.to_string())?;
            (file, bytes.len())
        }
        None => (String::new(), groups.iter().map(|(_, b)| b).sum()),
    };
    let election = serde_json::json!({
        "format": "voter-stark-election/v1",
        "electionId": signed.election_id,
        "depth": signed.depth,
        "root": signed.root.map(|x| x.as_canonical_u32()),
        "rootSignature": signed.signature.encode().to_vec(),
        "registrarKey": registrar_key,
        "turnout": agg.plan.turnout,
        "groupDepth": agg.plan.group_depth,
        "groups": agg.plan.groups,
        "merged": agg.merged.as_ref().map(|t| t.levels.len() - 1),
        "statement": agg.statement.to_u32s(),
        "groupRoots": agg.group_roots().iter().map(|r| r.map(|x| x.as_canonical_u32())).collect::<Vec<_>>(),
    });
    std::fs::write(format!("{dir}/election.json"), serde_json::to_vec_pretty(&election).unwrap())
        .map_err(|e| e.to_string())?;
    Ok(Saved { dir, groups, merges, final_file, final_bytes })
}

/// A checkpoint directory must stay inside `proofs/`.
fn checkpoint_path(p: &str) -> Result<PathBuf, String> {
    let path = Path::new(p);
    if path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) || !path.starts_with(PROOF_DIR) {
        return Err(format!("checkpointDir must be a relative path under {PROOF_DIR}/"));
    }
    Ok(path.to_path_buf())
}

fn copy_proof(p: &AggProof) -> AggProof {
    deserialize_agg(&serialize_agg(p)).expect("proof round trip")
}

fn panic_msg(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "panic".into())
}

/// Forged aggregates the verifier must reject: flipped bytes in a group proof, edited
/// statements, and (with several groups) broken chains.
fn forged_aggregates(key: &AggregateVerifier, agg: &ElectionAggregate) -> Vec<AttackResult> {
    let mut out = Vec::new();
    let g0 = &agg.groups[0];
    let bytes = serialize_agg(&g0.proof);
    let stark_len = postcard::to_allocvec(&g0.proof.proof).map(|v| v.len()).unwrap_or(bytes.len());
    for (label, pos) in [("20%", stark_len / 5), ("50%", stark_len / 2), ("80%", 4 * stark_len / 5), ("end", stark_len.saturating_sub(20))] {
        let mut bad = bytes.clone();
        bad[pos] ^= 1;
        let (rejected, detail) = match deserialize_agg(&bad) {
            None => (true, "rejected: proof no longer deserializes".to_string()),
            Some(p) => verdict(key, &p, &g0.statement),
        };
        out.push(AttackResult { name: format!("group proof with one bit flipped at byte {pos} ({label})"), rejected, detail });
    }
    let ok = g0.statement;
    let mut cases: Vec<(&str, AggregateStatement)> = Vec::new();
    let mut s = ok;
    s.fin.tally[0] += 1;
    cases.push(("statement: tally inflated (candidate 0 + 1)", s));
    let mut s = ok;
    s.fin.tally = [ok.fin.tally[2], ok.fin.tally[0], ok.fin.tally[1]];
    cases.push(("statement: tally rotated (same total)", s));
    let mut s = ok;
    s.fin.acc[0] += F::ONE;
    cases.push(("statement: receipt commitment changed", s));
    let mut s = ok;
    s.fin.root[7] += F::ONE;
    s.initial.root[7] += F::ONE;
    cases.push(("statement: eligibility root changed", s));
    let mut s = ok;
    s.fin.election_id += 1;
    s.initial.election_id += 1;
    cases.push(("statement: election id changed", s));
    let mut s = ok;
    s.count += 1;
    cases.push(("statement: ballot count inflated", s));
    let mut s = ok;
    s.initial.key = s.fin.key;
    cases.push(("statement: nullifier range moved (first key)", s));
    let mut s = ok;
    s.fin.key = s.initial.key;
    cases.push(("statement: nullifier range shrunk to overlap the next group", s));
    for (name, s) in cases {
        if s == ok {
            out.push(AttackResult { name: name.into(), rejected: true, detail: "skipped: edit leaves the statement unchanged".into() });
            continue;
        }
        let (rejected, detail) = verdict(key, &g0.proof, &s);
        out.push(AttackResult { name: name.into(), rejected, detail });
    }
    if agg.groups.len() >= 2 {
        let swapped = [agg.groups[1].statement, agg.groups[0].statement];
        let r = AggregateStatement::chain(&swapped);
        out.push(AttackResult {
            name: "groups published out of order (chain check)".into(),
            rejected: r.is_err(),
            detail: match r { Ok(_) => "ACCEPTED: chain composed".into(), Err(e) => format!("rejected: {e:?}") },
        });
        let mut dropped: Vec<AggregateStatement> = agg.groups.iter().map(|g| g.statement).collect();
        dropped.remove(0);
        let r = AggregateStatement::chain(&dropped).map_err(|e| format!("{e:?}")).and_then(|st| st.check_election(&ok.fin.root, ok.fin.election_id).map_err(|e| e.to_string()));
        out.push(AttackResult {
            name: "first group dropped (ballots left out)".into(),
            rejected: r.is_err(),
            detail: match r { Ok(()) => "ACCEPTED: election statement still valid".into(), Err(e) => format!("rejected: {e}") },
        });
    }
    if let Some(tree) = &agg.merged {
        let root = tree.root();
        let mut s = root.statement;
        s.fin.tally[1] += 1;
        let r = tree.root_key().verify(&root.proof, &s);
        out.push(AttackResult {
            name: "merged proof: tally inflated".into(),
            rejected: r.is_err(),
            detail: match r { Ok(()) => "ACCEPTED by the merge verifier".into(), Err(e) => format!("rejected: {:.200}", format!("{e:?}")) },
        });
    }
    out
}

fn verdict(key: &AggregateVerifier, proof: &AggProof, st: &AggregateStatement) -> (bool, String) {
    match key.verify(proof, st) {
        Ok(()) => (false, "ACCEPTED by the verifier".into()),
        Err(e) => (true, format!("rejected: {:.200}", format!("{e:?}"))),
    }
}

/// `MemAvailable` from `/proc/meminfo`, GB (Linux only).
fn mem_available_gb() -> Option<f64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = info.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0 / 1024.0)
}

/// Reset the peak-RSS counter (Linux; `/proc/self/clear_refs` value 5).
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// Peak resident set size in KiB since the last [`reset_peak`], from `/proc/self/status`.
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
