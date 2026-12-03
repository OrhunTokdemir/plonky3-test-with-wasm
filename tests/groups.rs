//! Group proofs: sorted nullifiers, partly filled groups, chaining, merging, double votes
//! across group borders, independent verification and checkpoints.
//!
//! Small elections (tree depth 2–3, groups of 2–4 slots) keep these affordable. Heavy work is
//! serialized through `HEAVY` to bound memory.

use std::sync::Mutex;
use std::time::Instant;

use voter_stark::aggregate::{
    AggregateError, AggregateStatement, AggregateVerifier, GroupProver, KEY_END, aggregate,
    deserialize_agg, nullifier_key, serialize_agg, verified_sorted_children,
};
use voter_stark::election::{Event, Options, aggregate_election, verify_groups};
use voter_stark::merge::verify_tree;
use voter_stark::receipts::verify_receipt_in;
use voter_stark::ballot::{Ballot, cast_ballot};
use voter_stark::hash::{DIGEST, F};
use voter_stark::registry::{Registrar, SignedRoot, Voter};
use voter_stark::tree::MerkleTree;

use p3_field::{PrimeCharacteristicRing, PrimeField32};

const EID: u32 = 11;

static HEAVY: Mutex<()> = Mutex::new(());

struct Election {
    voters: Vec<Voter>,
    tree: MerkleTree,
    signed: SignedRoot,
}

fn election(depth: usize) -> Election {
    let reg = Registrar::new();
    let (voters, tree, signed) = reg.register_with_depth(EID, depth);
    Election {
        voters,
        tree,
        signed,
    }
}

fn ballots(e: &Election, n: usize) -> Vec<Ballot> {
    e.voters[..n]
        .iter()
        .map(|v| cast_ballot(v, &e.tree, &e.signed, v.index as u32 % 3).unwrap())
        .collect()
}

#[test]
fn partly_filled_single_group_verifies() {
    let _g = HEAVY.lock().unwrap_or_else(|e| e.into_inner());
    let e = election(2);
    let b = ballots(&e, 3);
    let t = Instant::now();
    let bundle = aggregate(&b, &e.signed).expect("honest aggregate");
    eprintln!("group of 4 slots (3 active): {:?}", t.elapsed());
    let st = bundle.statement;
    assert_eq!(st.count, 3);
    assert_eq!(st.tally(), [1, 1, 1]);
    st.check_election(&e.signed.root, EID).unwrap();
    let verifier = AggregateVerifier::derive_group(2, 2).expect("verifier key");
    verifier.verify(&bundle.proof, &st).expect("verifies");
    let mut forged = st;
    forged.fin.tally = [3, 0, 0];
    assert!(verifier.verify(&bundle.proof, &forged).is_err());
}

#[test]
fn two_groups_chain() {
    let _g = HEAVY.lock().unwrap_or_else(|e| e.into_inner());
    let e = election(2);
    let b = ballots(&e, 4);
    let children = verified_sorted_children(&b, &e.signed.root, EID, 2).unwrap();
    let group = GroupProver::new(&children[0].0, 2, 1).unwrap();
    let key1 = voter_stark::aggregate::nullifier_key(
        &children[2].1[voter_stark::air::pv::NULLIFIER..][..DIGEST]
            .try_into()
            .unwrap(),
    );
    let t = Instant::now();
    let (p0, s0) = group
        .prove(&children[..2], [0; 3], [F::ZERO; DIGEST], key1)
        .unwrap();
    let (p1, s1) = group
        .prove(&children[2..], s0.fin.tally, s0.fin.acc, KEY_END)
        .unwrap();
    eprintln!("two groups of 2: {:?}", t.elapsed());
    let v = group.verifier();
    v.verify(&p0, &s0).unwrap();
    v.verify(&p1, &s1).unwrap();
    let all = AggregateStatement::chain(&[s0, s1]).unwrap();
    all.check_election(&e.signed.root, EID).unwrap();
    assert_eq!(all.count, 4);
    // Out of order: the chain breaks.
    assert!(AggregateStatement::chain(&[s1, s0]).is_err());
}

/// The `n` ballots of the first voters, with the one whose nullifier key is largest copied over
/// another one: sorted, the two copies come last, so with groups of 2 slots and an odd count
/// they land in two different groups.
fn with_duplicate_at_group_border(e: &Election, n: usize) -> Vec<Ballot> {
    let mut b = ballots(e, n);
    let key = |x: &Ballot| nullifier_key(&x.nullifier).map(|f| f.as_canonical_u32());
    let top = (0..n).max_by_key(|&i| key(&b[i])).unwrap();
    let victim = if top == 0 { 1 } else { 0 };
    b[victim] = b[top].clone();
    b
}

fn quiet(_: Event<'_>) {}

#[test]
fn duplicate_across_groups_rejected() {
    let _g = HEAVY.lock().unwrap_or_else(|e| e.into_inner());
    let e = election(2);
    let b = with_duplicate_at_group_border(&e, 3);
    let opts = Options {
        max_group_depth: 1,
        ..Options::default()
    };
    // Native pre-check.
    let err = aggregate_election(&b, &e.signed.root, EID, 2, &opts, &quiet).err();
    assert!(matches!(err, Some(AggregateError::DuplicateNullifier(..))), "{err:?}");
    // Circuit alone: [x, top | top]: group 0 must end below the next group's first key.
    let t = Instant::now();
    let alone = Options {
        skip_prechecks: true,
        ..opts
    };
    let res = aggregate_election(&b, &e.signed.root, EID, 2, &alone, &quiet);
    let err = res.err();
    eprintln!("cross-group duplicate, circuit alone: {:?}: {err:.300?}", t.elapsed());
    // Rejected by the group circuit's own constraints (`last key < next_key`), not by a native check.
    assert!(matches!(err, Some(AggregateError::Circuit(_))), "the group circuit accepted a double vote across groups: {err:?}");
}

#[test]
fn odd_turnout_merges_and_verifies_independently() {
    let _g = HEAVY.lock().unwrap_or_else(|e| e.into_inner());
    let e = election(2);
    let b = ballots(&e, 3);
    let opts = Options {
        max_group_depth: 1,
        merge: true,
        ..Options::default()
    };
    let t = Instant::now();
    let agg = aggregate_election(&b, &e.signed.root, EID, 2, &opts, &quiet).expect("honest election");
    eprintln!("3 ballots, groups of 2, merged: {:?}", t.elapsed());
    assert_eq!(agg.groups.len(), 2);
    assert_eq!(agg.statement.count, 3);
    assert_eq!(agg.statement.tally(), [1, 1, 1]);
    agg.statement.check_election(&e.signed.root, EID).unwrap();

    // Independent verifier: its own group key, the chain, then the merge tree.
    let key = AggregateVerifier::derive_group(2, 1).unwrap();
    let groups: Vec<_> = agg
        .groups
        .iter()
        .map(|g| (deserialize_agg(&serialize_agg(&g.proof)).unwrap(), g.statement))
        .collect();
    assert_eq!(verify_groups(&key, &groups).unwrap(), agg.statement);
    let tree = agg.merged.as_ref().expect("merged");
    let levels: Vec<Vec<_>> = tree
        .levels
        .iter()
        .map(|l| l.iter().map(|n| (n.proof.clone(), n.statement)).collect())
        .collect();
    let t = Instant::now();
    assert_eq!(verify_tree(&key, &levels).unwrap(), agg.statement);
    eprintln!("independent verify_tree: {:?}", t.elapsed());

    // A forged final statement on the merged proof is rejected.
    let mut forged = tree.root().statement;
    forged.fin.tally[0] += 1;
    assert!(tree.root_key().verify(&tree.root().proof, &forged).is_err());
    // Dropping a group breaks the tree.
    let short = vec![levels[0][1..].to_vec()];
    assert!(!matches!(verify_tree(&key, &short), Ok(st) if st == agg.statement));

    // Every voter finds their receipt: group path + group roots → proven commitment.
    let roots = agg.group_roots();
    for x in &b {
        let (g, path) = agg.receipt(&x.nullifier).expect("receipt");
        assert!(verify_receipt_in(&x.nullifier, x.vote, &path, g, &roots, &agg.statement.receipt_commitment()));
        assert!(!verify_receipt_in(&x.nullifier, (x.vote + 1) % 3, &path, g, &roots, &agg.statement.receipt_commitment()));
    }
}

#[test]
fn checkpoint_resume_reuses_finished_groups() {
    let _g = HEAVY.lock().unwrap_or_else(|e| e.into_inner());
    let e = election(2);
    let b = ballots(&e, 4);
    let dir = std::env::temp_dir().join(format!("voter-stark-ckpt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let opts = Options {
        max_group_depth: 1,
        checkpoint: Some(&dir),
        ..Options::default()
    };
    let first = aggregate_election(&b, &e.signed.root, EID, 2, &opts, &quiet).unwrap();
    assert!(first.groups.iter().all(|g| !g.resumed));
    let t = Instant::now();
    let again = aggregate_election(&b, &e.signed.root, EID, 2, &opts, &quiet).unwrap();
    eprintln!("resumed run: {:?}", t.elapsed());
    assert!(again.groups.iter().all(|g| g.resumed), "finished groups were proven again");
    assert_eq!(again.statement, first.statement);

    // Fewer ballots: a checkpoint is only reused where its statement still matches.
    let mut other = ballots(&e, 4);
    other.truncate(3);
    let changed = aggregate_election(&other, &e.signed.root, EID, 2, &opts, &quiet).unwrap();
    assert_eq!(changed.statement.count, 3);
    let key = AggregateVerifier::derive_group(2, 1).unwrap();
    let groups: Vec<_> = changed
        .groups
        .iter()
        .map(|g| (deserialize_agg(&serialize_agg(&g.proof)).unwrap(), g.statement))
        .collect();
    assert_eq!(verify_groups(&key, &groups).unwrap(), changed.statement);
    let _ = std::fs::remove_dir_all(&dir);
}

/// End to end through the binaries: the `aggregator` (JSON in, result folder out) on 3 ballots in
/// groups of 2 with a merge, then `verify-election` on the folder it wrote; a copy with an edited
/// published statement must be rejected. Also the result layout (`final.bin`, `groups/`,
/// `merges/`, `ballots/`), the removal of the checkpoints after success, and that a checkpoint
/// folder outside `proofs/work/checkpoints/` is refused.
#[test]
fn aggregator_output_passes_verify_election() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let _g = HEAVY.lock().unwrap_or_else(|e| e.into_inner());
    let reg = Registrar::new();
    let (voters, tree, signed) = reg.register_with_depth(EID, 2);
    let u32s = |d: &[F]| d.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>();
    let ballots: Vec<_> = voters[..3]
        .iter()
        .map(|v| {
            let b = cast_ballot(v, &tree, &signed, v.index as u32 % 3).unwrap();
            serde_json::json!({ "nullifier": u32s(&b.nullifier), "vote": b.vote, "proof": b.proof })
        })
        .collect();
    let req = serde_json::json!({
        "root": u32s(&signed.root),
        "rootSignature": signed.signature.encode().to_vec(),
        "registrarKey": voter_stark::package::encode_key(&reg.verifying_key()),
        "electionId": EID,
        "depth": 2,
        "ballots": ballots,
        "maxGroupDepth": 1,
        "merge": true,
    });
    let run = |req: &serde_json::Value| -> serde_json::Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aggregator"))
            .env("AGGREGATOR_NO_PARENT_WATCH", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(req.to_string().as_bytes()).unwrap();
        serde_json::from_slice(&child.wait_with_output().unwrap().stdout).expect("aggregator JSON")
    };
    // Checkpoints may only live in proofs/work/checkpoints/ (they are deleted after success).
    let mut outside = req.clone();
    outside["checkpointDir"] = serde_json::json!("proofs/results");
    let refused = run(&outside);
    assert_eq!(refused["ok"], false);
    assert!(refused["error"].as_str().unwrap().contains("checkpointDir"), "{refused}");

    let checkpoints = format!("proofs/work/checkpoints/test-{}", std::process::id());
    let mut req = req;
    req["checkpointDir"] = serde_json::json!(checkpoints);
    let t = Instant::now();
    let res = run(&req);
    eprintln!("aggregator: {:?}", t.elapsed());
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["verify"], "Ok(())");
    assert_eq!(res["groups"].as_array().unwrap().len(), 2);
    assert_eq!(res["merged"]["verify"], "Ok(())");
    let dir = res["proofDir"].as_str().unwrap().to_string();
    let p = std::path::Path::new(&dir);
    assert!(dir.starts_with("proofs/results/"), "{dir}");
    assert_eq!(res["proofFile"].as_str().unwrap(), format!("{dir}/final.bin"));
    for f in ["final.bin", "final.json", "election.json", "groups/group-0.bin", "groups/group-1.json", "merges/merge-1-0.bin"] {
        assert!(p.join(f).exists(), "{dir}/{f} missing");
    }
    assert_eq!(std::fs::read_dir(p.join("ballots")).unwrap().count(), 3);
    assert!(!std::path::Path::new(&checkpoints).exists(), "checkpoints not removed after success");

    let verify = |d: &str| {
        Command::new(env!("CARGO_BIN_EXE_verify-election"))
            .arg(d)
            .output()
            .unwrap()
    };
    let t = Instant::now();
    let ok = verify(&dir);
    let text = String::from_utf8_lossy(&ok.stdout);
    eprintln!("verify-election: {:?}\n{text}", t.elapsed());
    assert!(ok.status.success(), "{text}");
    assert!(text.contains("VALID") && !text.contains("FAIL"));

    // The same folder with an inflated published tally: rejected.
    let bad = std::env::temp_dir().join(format!("voter-stark-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&bad);
    std::fs::create_dir_all(&bad).unwrap();
    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for f in std::fs::read_dir(from).unwrap() {
            let f = f.unwrap().path();
            let dest = to.join(f.file_name().unwrap());
            if f.is_dir() { copy_dir(&f, &dest) } else { std::fs::copy(&f, &dest).map(|_| ()).unwrap() }
        }
    }
    copy_dir(p, &bad);
    let mut e: serde_json::Value = serde_json::from_slice(&std::fs::read(bad.join("election.json")).unwrap()).unwrap();
    let tally0 = 22 + 11;
    e["statement"][tally0] = serde_json::json!(e["statement"][tally0].as_u64().unwrap() + 1);
    std::fs::write(bad.join("election.json"), e.to_string()).unwrap();
    let rejected = verify(bad.to_str().unwrap());
    assert_eq!(rejected.status.code(), Some(1), "{}", String::from_utf8_lossy(&rejected.stdout));
    let _ = std::fs::remove_dir_all(&bad);
}
