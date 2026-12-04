//! `verify-election`: check a published election result without trusting the aggregator.
//!
//! ```text
//! cargo run --release --bin verify-election -- proofs/results/<folder> [--registrar-key <key.bin>]
//! ```
//!
//! Reads the result folder the aggregator wrote (`election.json`, `final.bin|json`,
//! `groups/group-<i>.bin|json`, `merges/merge-<level>-<i>.bin|json`) and checks, from scratch:
//! 1. the registrar's ML-DSA-65 signature over `(election id, depth, root)`; with
//!    `--registrar-key`, that the key is exactly the official one (otherwise compare
//!    `sha256sum <dir>/registrar-key.bin` with the published fingerprint yourself);
//! 2. every group proof, against a group verifier key derived here from the circuit alone;
//! 3. the chain of group statements: the same root and election everywhere, strictly increasing
//!    nullifiers across group borders (no double vote), the running tally and receipt commitment;
//! 4. the merge tree, if any: every merge key rebuilt here, every merged proof verified, and the
//!    single final statement equal to the chain of the groups;
//! 5. that the published group receipt roots fold to the proven receipt commitment (what voters
//!    check their receipts against);
//! 6. that `final.bin` (if present) is exactly the root of the merge tree, or the only group's
//!    proof, and `final.json` its statement.
//!
//! Prints time and peak memory per step; exit code 0 = valid, 1 = invalid, 2 = usage/IO error.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use ml_dsa::{MlDsa65, Signature};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::Deserialize;
use voter_stark::aggregate::{AggProof, AggregateStatement, AggregateVerifier, deserialize_agg, serialize_agg};
use voter_stark::election::verify_groups;
use voter_stark::hash::{DIGEST, Digest, F};
use voter_stark::merge;
use voter_stark::package::decode_key;
use voter_stark::publish::{self, FINAL, GROUPS_SUBDIR, MERGES_SUBDIR};
use voter_stark::receipts::receipt_commitment;
use voter_stark::registry::SignedRoot;
use voter_stark::tree::{MAX_GROUP_DEPTH, depth_supported};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ElectionFile {
    format: String,
    election_id: u32,
    depth: u32,
    root: [u32; DIGEST],
    root_signature: Vec<u8>,
    registrar_key: Option<Vec<u8>>,
    group_depth: usize,
    groups: usize,
    merged: Option<usize>,
    statement: Vec<u32>,
    group_roots: Vec<[u32; DIGEST]>,
}

fn main() -> ExitCode {
    voter_stark::cpu::cpu_guard();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = None;
    let mut official_key = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--registrar-key" => official_key = it.next().cloned(),
            "-h" | "--help" => {
                eprintln!("usage: verify-election <proofs/results/<folder>> [--registrar-key <official key file>]");
                return ExitCode::from(2);
            }
            _ => dir = Some(PathBuf::from(a)),
        }
    }
    let Some(dir) = dir else {
        eprintln!("usage: verify-election <proofs/results/<folder>> [--registrar-key <official key file>]");
        return ExitCode::from(2);
    };
    match run(&dir, official_key.as_deref()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

/// Ok(true) = valid, Ok(false) = a check failed (already printed).
fn run(dir: &Path, official_key: Option<&str>) -> Result<bool, String> {
    let total = Instant::now();
    let read = |name: &str| std::fs::read(dir.join(name)).map_err(|e| format!("{}: {e}", dir.join(name).display()));
    let e: ElectionFile = serde_json::from_slice(&read("election.json")?).map_err(|e| format!("election.json: {e}"))?;
    if e.format != "voter-stark-election/v1" {
        return Err(format!("unknown format {}", e.format));
    }
    let depth = e.depth as usize;
    if !depth_supported(depth) || !(1..=MAX_GROUP_DEPTH).contains(&e.group_depth) || e.groups == 0 {
        return Err("unsupported tree depth, group depth or group count".into());
    }
    let root = digest(&e.root).ok_or("non-canonical root")?;
    println!("election {} · tree depth {} · {} group(s) of {} slots{} · this verifier's build: {}", e.election_id, depth, e.groups, 1 << e.group_depth,
        e.merged.map_or(String::new(), |l| format!(" · merged in {l} level(s)")), voter_stark::cpu::simd_level());

    // 1. Registrar signature (and, if given, the official key).
    let key_bytes = e.registrar_key.as_deref().ok_or("election.json has no registrar key")?;
    let mut ok = true;
    if let Some(path) = official_key {
        let official = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        ok &= check("registrar key is the official one", official == key_bytes, "");
    } else {
        std::fs::write(dir.join("registrar-key.bin"), key_bytes).map_err(|e| e.to_string())?;
        println!("note  registrar key not pinned: compare `sha256sum {}` with the published fingerprint", dir.join("registrar-key.bin").display());
    }
    let vk = decode_key(key_bytes).ok_or("malformed registrar key")?;
    let signed = SignedRoot {
        election_id: e.election_id,
        depth: e.depth,
        root,
        signature: Signature::<MlDsa65>::try_from(e.root_signature.as_slice()).map_err(|_| "malformed signature")?,
    };
    ok &= check("registrar signature over (election id, depth, root)", signed.verify(&vk), "");

    // 2. Group key, derived from the circuit alone.
    let groups = (0..e.groups)
        .map(|i| load(&publish::proof_path(dir, GROUPS_SUBDIR, &format!("group-{i}"))))
        .collect::<Result<Vec<_>, _>>()?;
    reset_peak();
    let t = Instant::now();
    let key = AggregateVerifier::derive_group(depth, e.group_depth).map_err(|e| format!("derive group key: {e:?}"))?;
    step("derive group verifier key", t);

    // 3. Groups and their chain.
    reset_peak();
    let t = Instant::now();
    let owned: Vec<(AggProof, AggregateStatement)> = groups
        .iter()
        .map(|(p, s)| deserialize_agg(&serialize_agg(p)).map(|p| (p, *s)))
        .collect::<Option<_>>()
        .ok_or("could not copy a group proof")?;
    let chained = verify_groups(&key, &owned).map_err(|e| format!("{e:?}"));
    step("verify group proofs and their chain", t);
    drop(owned);
    let claimed = AggregateStatement::from_u32s(&e.statement).ok_or("election.json: bad statement")?;
    let statement = match chained {
        Ok(st) => st,
        Err(err) => {
            check("group proofs and chain", false, &err);
            return Ok(false);
        }
    };
    ok &= check("group proofs and chain (no nullifier twice, tally carried)", true, "");
    ok &= check("chain matches the signed election", statement.check_election(&root, e.election_id).is_ok(), "");
    ok &= check("chain equals the published statement", statement == claimed, "");

    // 4. Merge tree.
    if let Some(levels) = e.merged {
        let mut tree = vec![groups.iter().map(|(p, s)| (p.clone(), *s)).collect::<Vec<_>>()];
        let mut width = e.groups;
        for lvl in 1..=levels {
            let (pairs, carry) = merge::pairs(width);
            width = pairs.len() + carry as usize;
            tree.push(
                (0..width)
                    .map(|i| load(&publish::proof_path(dir, MERGES_SUBDIR, &format!("merge-{lvl}-{i}"))))
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
        reset_peak();
        let t = Instant::now();
        let merged = merge::verify_tree(&key, &tree).map_err(|e| format!("{e:?}"));
        step("rebuild merge keys and verify the merge tree", t);
        ok &= check(
            "merged proof states the same election",
            merged.as_ref().is_ok_and(|st| *st == statement),
            &merged.err().unwrap_or_default(),
        );
    }

    // 6. `final.bin`: the very proof at the top (merge root, or the only group).
    let final_path = dir.join(format!("{FINAL}.bin"));
    if final_path.exists() {
        let top = if e.merged.is_some() {
            let mut width = e.groups;
            let mut lvl = 0;
            while width > 1 {
                let (pairs, carry) = merge::pairs(width);
                width = pairs.len() + carry as usize;
                lvl += 1;
            }
            publish::proof_path(dir, MERGES_SUBDIR, &format!("merge-{lvl}-0"))
        } else {
            publish::proof_path(dir, GROUPS_SUBDIR, "group-0")
        };
        let same_proof = std::fs::read(&final_path).ok() == std::fs::read(top.with_extension("bin")).ok();
        let final_statement = std::fs::read(dir.join(format!("{FINAL}.json")))
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<u32>>(&b).ok())
            .and_then(|v| AggregateStatement::from_u32s(&v));
        ok &= check(
            "final.bin is the top proof and final.json its statement",
            same_proof && (e.merged.is_some() || e.groups == 1) && final_statement == Some(statement),
            "",
        );
    } else if e.merged.is_some() || e.groups == 1 {
        ok &= check("final.bin is present (there is a single final proof)", false, "missing");
    }

    // 5. Group receipt roots → receipt commitment.
    let group_roots: Option<Vec<Digest>> = e.group_roots.iter().map(digest).collect();
    ok &= check(
        "published group receipt roots fold to the proven receipt commitment",
        group_roots.is_some_and(|r| r.len() == e.groups && receipt_commitment(&r) == statement.receipt_commitment()),
        "",
    );

    println!(
        "result: {} ballots · tally {:?} · {}  ({:.1} s total)",
        statement.count,
        statement.tally(),
        if ok { "VALID" } else { "INVALID" },
        total.elapsed().as_secs_f64()
    );
    Ok(ok)
}

/// A published proof and its statement (`<path>.bin`, `<path>.json`).
fn load(path: &Path) -> Result<(Arc<AggProof>, AggregateStatement), String> {
    let (bin, json) = (path.with_extension("bin"), path.with_extension("json"));
    let bytes = std::fs::read(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    let proof = deserialize_agg(&bytes).ok_or_else(|| format!("{}: not a proof", bin.display()))?;
    let json: Vec<u32> = serde_json::from_slice(&std::fs::read(&json).map_err(|e| format!("{}: {e}", json.display()))?)
        .map_err(|e| format!("{}: {e}", json.display()))?;
    let st = AggregateStatement::from_u32s(&json).ok_or_else(|| format!("{}: bad statement", path.display()))?;
    Ok((Arc::new(proof), st))
}

fn digest(v: &[u32; DIGEST]) -> Option<Digest> {
    v.iter().all(|&x| x < F::ORDER_U32).then(|| v.map(F::from_u32))
}

fn check(what: &str, ok: bool, detail: &str) -> bool {
    println!("{}  {what}{}", if ok { "ok  " } else { "FAIL" }, if detail.is_empty() { String::new() } else { format!(": {detail}") });
    ok
}

fn step(what: &str, t: Instant) {
    let peak = peak_rss_kb().map_or("–".into(), |kb| format!("{:.2} GB", kb as f64 / 1024.0 / 1024.0));
    println!("time  {what}: {:.1} s, peak RAM {peak}", t.elapsed().as_secs_f64());
}

/// Reset the peak-RSS counter (Linux; `/proc/self/clear_refs` value 5).
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// Peak resident set size in KiB since the last [`reset_peak`] (Linux `VmHWM`).
fn peak_rss_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}
