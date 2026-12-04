use std::time::Instant;

use voter_stark::air::{NUM_CANDIDATES, TRACE_ROWS, num_cols};
use voter_stark::ballot::{BallotBox, cast_ballot};
use voter_stark::{proof_store, publish};
use voter_stark::registry::{Registrar, digest_hex};
use voter_stark::tree::{DEFAULT_DEPTH, MAX_DEPTH, MAX_TURNOUT_DEPTH, MIN_DEPTH, depth_supported};

const ELECTION_ID: u32 = 2026;

/// Usage: `cargo run --release [-- <tree depth> [<turnout>]]` (default depth 3, i.e. 8 voters;
/// default turnout: every voter, at most `2^MAX_TURNOUT_DEPTH`).
fn main() {
    voter_stark::cpu::cpu_guard();
    let depth: usize = match std::env::args().nth(1) {
        Some(a) => a.parse().ok().filter(|&d| depth_supported(d)).unwrap_or_else(|| {
            eprintln!("tree depth must be an integer in {MIN_DEPTH}..={MAX_DEPTH}");
            std::process::exit(2)
        }),
        None => DEFAULT_DEPTH,
    };
    let registered = 1usize << depth;
    let max_turnout = registered.min(1 << MAX_TURNOUT_DEPTH);
    let num_voters: usize = match std::env::args().nth(2) {
        Some(a) => a.parse().ok().filter(|&k| (1..=max_turnout).contains(&k)).unwrap_or_else(|| {
            eprintln!("turnout must be an integer in 1..={max_turnout}");
            std::process::exit(2)
        }),
        None => max_turnout,
    };
    let num_cols = num_cols(depth);

    println!("== Registration (tree depth {depth}) ==");
    let registrar = Registrar::new();
    let (voters, tree, signed) = registrar.register_with_depth(ELECTION_ID, depth);
    for v in voters.iter().take(8) {
        println!("  leaf[{}] = {}", v.index, digest_hex(&tree.leaf(v.index)));
    }
    if registered > 8 {
        println!("  … {} more leaves", registered - 8);
    }
    println!("  root     = {}", digest_hex(&signed.root));
    println!(
        "  root signed with ML-DSA-65 ({} byte signature)",
        signed.signature.encode().len()
    );

    let mut ballot_box =
        BallotBox::new(signed.clone(), &registrar.verifying_key()).expect("root signature valid");

    // Voters spread over the whole tree, not just its left edge.
    let step = registered / num_voters;
    let voters: Vec<_> = voters.into_iter().step_by(step).take(num_voters).collect();
    println!("\n== Voting ({num_voters} of {registered} voters, trace {TRACE_ROWS}x{num_cols}) ==");
    // Everything of this run goes to one folder `proofs/results/<…>` (see `voter_stark::publish`).
    let result_dir = publish::result_dir(ELECTION_ID, num_voters, None);
    let ballot_dir = publish::ballots_dir(&result_dir);
    publish::write_readme();
    let mut ballots = Vec::new();
    let mut saved = Vec::new();
    for v in &voters {
        let vote = (v.index as u32) % NUM_CANDIDATES;
        let t = Instant::now();
        let ballot = cast_ballot(v, &tree, &signed, vote).expect("proving failed");
        let prove_ms = t.elapsed().as_millis();

        let t = Instant::now();
        let result = ballot_box.submit(&ballot);
        let verify_ms = t.elapsed().as_millis();
        println!(
            "  voter {} -> vote {} | nullifier {} | proof {} KiB | prove {} ms | verify {} ms | {:?}",
            v.index,
            vote,
            digest_hex(&ballot.nullifier),
            ballot.proof.len() / 1024,
            prove_ms,
            verify_ms,
            result
        );
        assert!(result.is_ok());
        let path = proof_store::save(&ballot_dir, &signed, &ballot).expect("saving proof");
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        println!("    saved {} ({} KiB on disk)", path.display(), size / 1024);
        ballots.push(ballot);
        saved.push(path);
    }

    println!("\n== Attacks ==");
    println!("  replaying voter 0's ballot: {:?}", ballot_box.submit(&ballots[0]));
    let again = voters.last().expect("at least one voter");
    let fresh = cast_ballot(again, &tree, &signed, 2).expect("proving failed");
    println!("  voter {} votes again (new proof): {:?}", again.index, ballot_box.submit(&fresh));

    println!("\n== Re-verify stored proof ==");
    let path = &saved[0];
    let file = proof_store::load(path).expect("loading proof");
    let t = Instant::now();
    let result = proof_store::verify_file(&file, &registrar.verifying_key());
    println!(
        "  {} -> {:?} ({} ms)",
        path.display(),
        result,
        t.elapsed().as_millis()
    );

    #[cfg(feature = "aggregation")]
    aggregate_demo(&ballot_box, &signed, &voters, &result_dir, &voter_stark::package::encode_key(&registrar.verifying_key()));

    println!("\n== Tally ==");
    for (c, n) in ballot_box.tally.iter().enumerate() {
        println!("  candidate {c}: {n}");
    }
}

/// Sort, group and recursively aggregate all ballots, merge the groups, verify with
/// independently derived keys, then each voter's receipt self-check.
#[cfg(feature = "aggregation")]
fn aggregate_demo(
    ballot_box: &voter_stark::ballot::BallotBox,
    signed: &voter_stark::registry::SignedRoot,
    voters: &[voter_stark::registry::Voter],
    result_dir: &std::path::Path,
    registrar_key: &[u8],
) {
    use voter_stark::aggregate::{AggregateVerifier, serialize_agg};
    use voter_stark::election::{self, Options, options_for_budget};
    use voter_stark::hash::nullifier;
    use voter_stark::receipts::verify_receipt_in;

    let depth = signed.depth();
    let n = ballot_box.accepted().len();
    let cores = std::thread::available_parallelism().map_or(1, |c| c.get());
    let (group_depth, parallel, merge) = options_for_budget(24.0, n, cores);
    let opts = Options { max_group_depth: group_depth, parallel, merge, ..Default::default() };
    let plan = election::Plan::new(n, group_depth).expect("turnout");
    println!(
        "\n== Recursive aggregation ({n} proofs -> {} group(s) of {} slots{}) ==",
        plan.groups,
        plan.slots(),
        if merge && plan.groups > 1 { " -> merged into 1" } else { "" }
    );
    let t = Instant::now();
    let on = |e: election::Event<'_>| match e {
        election::Event::Stage(s) => println!("  {s}"),
        election::Event::GroupDone { index, of, ms, .. } => println!("  group {}/{of}: {:.0} s", index + 1, ms / 1000.0),
        election::Event::Merge { level, index, of } => println!("  merge level {level}: {}/{of}", index + 1),
    };
    let agg = election::aggregate_election(ballot_box.accepted(), &signed.root, signed.election_id, depth, &opts, &on)
        .expect("aggregation failed");
    let st = agg.statement;
    let final_proof = match &agg.merged {
        Some(tree) => serialize_agg(&tree.root().proof),
        None => serialize_agg(&agg.groups[0].proof),
    };
    println!("  done in {} ms; final proof {} KiB", t.elapsed().as_millis(), final_proof.len() / 1024);
    let saved = publish::save_result(result_dir, &agg, signed, Some(registrar_key)).expect("saving the result");
    println!(
        "  saved {} (final proof: {}; check it with `cargo run --release --bin verify-election -- {}`)",
        saved.dir,
        saved.final_file.as_deref().unwrap_or("none, groups unmerged"),
        saved.dir
    );
    println!("  receipt commitment = {} | tally {:?}", digest_hex(&st.receipt_commitment()), st.tally());
    let t = Instant::now();
    let key = AggregateVerifier::derive_group(depth, agg.plan.group_depth).expect("verifier key");
    println!("  auditor derives group key: {} ms", t.elapsed().as_millis());
    let t = Instant::now();
    let groups: Vec<_> = agg.groups.iter().map(|g| (voter_stark::aggregate::deserialize_agg(&serialize_agg(&g.proof)).unwrap(), g.statement)).collect();
    let result = election::verify_groups(&key, &groups).and_then(|s| {
        s.check_election(&signed.root, signed.election_id).map_err(voter_stark::aggregate::AggregateError::Chain)
    });
    println!("  auditor verifies {} group proof(s) and their chain: {:?} ({} ms)", groups.len(), result.is_ok(), t.elapsed().as_millis());
    assert!(result.is_ok());
    if let Some(tree) = &agg.merged {
        let t = Instant::now();
        let levels: Vec<Vec<_>> = tree.levels.iter().map(|l| l.iter().map(|n| (n.proof.clone(), n.statement)).collect()).collect();
        let r = voter_stark::merge::verify_tree(&key, &levels);
        println!("  auditor rebuilds merge keys and verifies the merged proof: {:?} ({} ms)", r.is_ok(), t.elapsed().as_millis());
        assert_eq!(r.expect("merged proof verifies"), st);
    }
    assert_eq!(st.tally(), ballot_box.tally);
    let roots = agg.group_roots();
    for v in voters.iter().take(8) {
        let nf = nullifier(&v.secret, ELECTION_ID);
        let (g, path) = agg.receipt(&nf).expect("ballot included");
        let vote = (v.index as u32) % NUM_CANDIDATES;
        println!(
            "  voter {} checks own receipt (vote {}, group {g}): {} | claiming vote {} instead: {}",
            v.index,
            vote,
            verify_receipt_in(&nf, vote, &path, g, &roots, &st.receipt_commitment()),
            (vote + 1) % NUM_CANDIDATES,
            verify_receipt_in(&nf, (vote + 1) % NUM_CANDIDATES, &path, g, &roots, &st.receipt_commitment()),
        );
    }
}
