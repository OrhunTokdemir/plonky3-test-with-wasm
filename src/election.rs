//! Whole-election aggregation: sort all accepted ballots, split them into groups, prove the
//! groups (optionally several at once, with checkpoints), then merge them into one proof.
//!
//! 1. [`Plan`]: the group size `2^group_depth` is the largest the memory budget allows (at most
//!    `2^MAX_GROUP_DEPTH`); groups fill in order and only the last one may be partial.
//! 2. Ballots are checked natively and sorted by nullifier key
//!    ([`crate::aggregate::verified_sorted_children`]).
//! 3. Every group's statement is computed natively first (it only needs the public
//!    `(nullifier, vote)` pairs), so groups are independent and can be proven in parallel.
//! 4. Group proofs chain (`final_i == initial_{i+1}`); [`crate::merge`] folds them into one proof.
//!
//! The result can always be verified without the merge: every group proof against the group key
//! plus the chain condition on their public statements ([`verify_groups`]).

use std::path::{Path, PathBuf};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crate::aggregate::{
    AggProof, AggregateError, AggregateStatement, AggregateVerifier, GroupProver, KEY_END,
    deserialize_agg, entries_of, group_depth_for, nullifier_key, serialize_agg, sort_ballots,
    verified_sorted_children,
};
use crate::air::{NUM_CANDIDATES, public_values};
use crate::ballot::Ballot;
use crate::hash::{DIGEST, Digest, F};
use crate::merge::{MergeTree, merge_all};
use crate::receipts::{Receipts, receipt_commitment};
use crate::stark::{Proof, deserialize};
use crate::tree::{MAX_GROUP_DEPTH, MAX_TURNOUT_DEPTH, MerklePath};

const CANDIDATES: usize = NUM_CANDIDATES as usize;

/// Measured peak RAM (GB) of proving one group of `2^d` slots, index `d` (re-measure when the
/// circuits or FRI parameters change; mirrored in `web/app/lib/estimates.ts`). Depth 5 measured
/// at tree depth 10: 8.95 GB while proving, 2.2 GB of it the built circuit.
pub const GROUP_RAM_GB: [f64; MAX_GROUP_DEPTH + 1] = [0.0, 0.6, 1.2, 2.3, 4.7, 9.4];
/// Measured peak RAM (GB) of merging (build, prove and verify): 1.66 GB for one 2→1 merge of two
/// 32-slot groups, 2.39 GB for a whole 4→2→1 tree (128 ballots, a second merge shape).
/// Independent verification of a merge tree peaked at 0.53 GB.
pub const MERGE_RAM_GB: f64 = 2.4;
/// Headroom kept free under the budget for the OS and the rest of the process (GB).
const RAM_HEADROOM_GB: f64 = 0.5;

/// Options that fit a memory budget: the largest group size that fits, as many groups at once
/// as fit (at most `cores` and the number of groups), and merging if one merge fits.
pub fn options_for_budget(budget_gb: f64, turnout: usize, cores: usize) -> (usize, usize, bool) {
    let room = budget_gb - RAM_HEADROOM_GB;
    let group_depth = (1..=MAX_GROUP_DEPTH)
        .rev()
        .find(|&d| GROUP_RAM_GB[d] <= room)
        .unwrap_or(1);
    let parallel = Plan::new(turnout.max(1), group_depth).map_or(1, |p| parallel_for_budget(budget_gb, &p, cores));
    (group_depth, parallel, MERGE_RAM_GB <= room)
}

/// Groups of this plan that fit the budget at once (at least 1, at most `cores` and the number of
/// groups), from the RAM of the plan's actual group size: smaller groups (a forced
/// `max_group_depth`, or few ballots) let more run at once.
pub fn parallel_for_budget(budget_gb: f64, plan: &Plan, cores: usize) -> usize {
    let room = budget_gb - RAM_HEADROOM_GB;
    ((room / GROUP_RAM_GB[plan.group_depth]).floor() as usize)
        .clamp(1, cores.max(1))
        .min(plan.groups.max(1))
}

/// How ballots are split into groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub turnout: usize,
    pub group_depth: usize,
    pub groups: usize,
}

impl Plan {
    /// Split `turnout` ballots into groups of at most `2^max_group_depth` slots.
    pub fn new(turnout: usize, max_group_depth: usize) -> Result<Self, AggregateError> {
        if turnout == 0 || turnout > 1 << MAX_TURNOUT_DEPTH {
            return Err(AggregateError::WrongCount(turnout));
        }
        let group_depth = group_depth_for(turnout).min(max_group_depth.clamp(1, MAX_GROUP_DEPTH));
        Ok(Self {
            turnout,
            group_depth,
            groups: turnout.div_ceil(1 << group_depth),
        })
    }

    pub fn slots(&self) -> usize {
        1 << self.group_depth
    }

    /// Ballot index range (in sorted order) of group `i`.
    pub fn range(&self, i: usize) -> core::ops::Range<usize> {
        let start = i * self.slots();
        start..(start + self.slots()).min(self.turnout)
    }
}

/// One proven group.
pub struct GroupResult {
    pub proof: AggProof,
    pub statement: AggregateStatement,
    pub receipts: Receipts,
    pub prove_ms: f64,
    /// Taken from a checkpoint instead of proven again.
    pub resumed: bool,
}

/// Everything the aggregator publishes or hands out.
pub struct ElectionAggregate {
    pub plan: Plan,
    pub groups: Vec<GroupResult>,
    /// The chained statement of all groups (equal to the merged proof's statement).
    pub statement: AggregateStatement,
    /// The aggregator's group key (verifiers derive their own).
    pub group_key: AggregateVerifier,
    pub merged: Option<MergeTree>,
    pub build_ms: f64,
    pub merge_ms: f64,
}

impl ElectionAggregate {
    /// Receipt roots of the groups, in order; they fold to the statement's receipt commitment.
    pub fn group_roots(&self) -> Vec<Digest> {
        self.groups.iter().map(|g| g.receipts.root()).collect()
    }

    /// `(group, path in the group's receipt tree)` for a ballot.
    pub fn receipt(&self, nullifier: &Digest) -> Option<(usize, MerklePath)> {
        self.groups.iter().enumerate().find_map(|(g, r)| {
            r.receipts
                .index_of(nullifier)
                .map(|i| (g, r.receipts.path(i)))
        })
    }
}

/// Progress reported while aggregating.
pub enum Event<'a> {
    Stage(&'a str),
    GroupDone { index: usize, of: usize, ms: f64, resumed: bool },
    Merge { level: usize, index: usize, of: usize },
}

pub struct Options<'a> {
    pub max_group_depth: usize,
    /// Groups proven at the same time (each needs its own proving memory).
    pub parallel: usize,
    pub merge: bool,
    /// Directory for per-group checkpoints (`group-<i>.bin` / `.json`); reused when present.
    pub checkpoint: Option<&'a Path>,
    /// Skip the native ballot checks (attack experiments): the circuits alone must reject.
    pub skip_prechecks: bool,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            max_group_depth: MAX_GROUP_DEPTH,
            parallel: 1,
            merge: false,
            checkpoint: None,
            skip_prechecks: false,
        }
    }
}

/// Native statement of every group, in order: running tally and receipt commitment, and each
/// group's final key = the next group's first key.
pub fn plan_statements(
    plan: &Plan,
    entries: &[(Digest, u32)],
    root: &Digest,
    election_id: u32,
) -> Vec<AggregateStatement> {
    let mut tally = [0u32; CANDIDATES];
    let mut acc = [F::ZERO; DIGEST];
    (0..plan.groups)
        .map(|g| {
            let next_key = if g + 1 < plan.groups {
                nullifier_key(&entries[plan.range(g + 1).start].0)
            } else {
                KEY_END
            };
            let st = AggregateStatement::for_group(
                root,
                election_id,
                &entries[plan.range(g)],
                plan.slots(),
                tally,
                acc,
                next_key,
            );
            tally = st.fin.tally;
            acc = st.fin.acc;
            st
        })
        .collect()
}

/// `(proof, public values)` of every ballot in nullifier-key order, without verifying anything
/// (only deserializing). Duplicates stay adjacent, so the group circuit must reject them.
fn unchecked_sorted_children(
    ballots: &[Ballot],
    root: &Digest,
    election_id: u32,
) -> Result<Vec<(Proof, Vec<F>)>, AggregateError> {
    let order = sort_ballots(ballots).or_else(|_| {
        let mut o: Vec<usize> = (0..ballots.len()).collect();
        o.sort_by_key(|&i| {
            let k = nullifier_key(&ballots[i].nullifier);
            (k[0].as_canonical_u32(), k[1].as_canonical_u32())
        });
        Ok::<_, AggregateError>(o)
    })?;
    order
        .into_iter()
        .map(|i| {
            let b = &ballots[i];
            let proof = deserialize(&b.proof).ok_or(AggregateError::MalformedProof(i))?;
            Ok((proof, public_values(root, &b.nullifier, election_id, b.vote)))
        })
        .collect()
}

fn checkpoint_paths(dir: &Path, g: usize) -> (PathBuf, PathBuf) {
    (dir.join(format!("group-{g}.bin")), dir.join(format!("group-{g}.json")))
}

/// A checkpointed group proof, if it exists, has exactly the planned statement and verifies.
fn load_checkpoint(
    dir: &Path,
    g: usize,
    expect: &AggregateStatement,
    key: &AggregateVerifier,
) -> Option<AggProof> {
    let (bin, json) = checkpoint_paths(dir, g);
    let saved: Vec<u32> = serde_json::from_slice(&std::fs::read(json).ok()?).ok()?;
    if AggregateStatement::from_u32s(&saved)? != *expect {
        return None;
    }
    let proof = deserialize_agg(&std::fs::read(bin).ok()?)?;
    key.verify(&proof, expect).ok()?;
    Some(proof)
}

fn save_checkpoint(dir: &Path, g: usize, proof: &AggProof, st: &AggregateStatement) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let (bin, json) = checkpoint_paths(dir, g);
    std::fs::write(bin, serialize_agg(proof))?;
    std::fs::write(json, serde_json::to_vec(&st.to_u32s()).expect("statement json"))
}

/// Aggregate a whole election (see the module docs). `tree_depth` is the signed depth.
pub fn aggregate_election(
    ballots: &[Ballot],
    root: &Digest,
    election_id: u32,
    tree_depth: usize,
    opts: &Options<'_>,
    on: &(dyn Fn(Event<'_>) + Sync),
) -> Result<ElectionAggregate, AggregateError> {
    if ballots.len() > 1usize << tree_depth.min(31) {
        return Err(AggregateError::WrongCount(ballots.len()));
    }
    let plan = Plan::new(ballots.len(), opts.max_group_depth)?;
    on(Event::Stage(if opts.skip_prechecks {
        "sorting ballots (native checks skipped)"
    } else {
        "checking and sorting ballots"
    }));
    let children = if opts.skip_prechecks {
        unchecked_sorted_children(ballots, root, election_id)?
    } else {
        verified_sorted_children(ballots, root, election_id, tree_depth)?
    };
    let entries = entries_of(&children);
    let statements = plan_statements(&plan, &entries, root, election_id);

    on(Event::Stage("building the group circuit"));
    let t = Instant::now();
    let prover = GroupProver::new(&children[0].0, tree_depth, plan.group_depth)?;
    let key = prover.verifier();
    let build_ms = ms(t);

    let results: Vec<Mutex<Option<(AggProof, f64, bool)>>> =
        (0..plan.groups).map(|_| Mutex::new(None)).collect();
    let mut todo = Vec::new();
    for g in 0..plan.groups {
        match opts.checkpoint.and_then(|d| load_checkpoint(d, g, &statements[g], &key)) {
            Some(p) => {
                on(Event::GroupDone { index: g, of: plan.groups, ms: 0.0, resumed: true });
                *results[g].lock().unwrap() = Some((p, 0.0, true));
            }
            None => todo.push(g),
        }
    }
    on(Event::Stage("proving groups"));
    let next = AtomicUsize::new(0);
    let failure: Mutex<Option<AggregateError>> = Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..opts.parallel.clamp(1, todo.len().max(1)) {
            s.spawn(|| {
                loop {
                    if failure.lock().unwrap().is_some() {
                        return;
                    }
                    let Some(&g) = todo.get(next.fetch_add(1, Ordering::SeqCst)) else {
                        return;
                    };
                    let t = Instant::now();
                    let before = if g == 0 { &[0u32; CANDIDATES] } else { &statements[g - 1].fin.tally };
                    let acc = if g == 0 { [F::ZERO; DIGEST] } else { statements[g - 1].fin.acc };
                    let r = prover
                        .prove(&children[plan.range(g)], *before, acc, statements[g].fin.key)
                        .and_then(|(proof, st)| {
                            if st != statements[g] {
                                return Err(AggregateError::Chain(format!("group {g}: statement differs from plan")));
                            }
                            if let Some(d) = opts.checkpoint {
                                save_checkpoint(d, g, &proof, &st)
                                    .map_err(|e| AggregateError::Prove(format!("checkpoint: {e}")))?;
                            }
                            Ok(proof)
                        });
                    match r {
                        Ok(proof) => {
                            let took = ms(t);
                            on(Event::GroupDone { index: g, of: plan.groups, ms: took, resumed: false });
                            *results[g].lock().unwrap() = Some((proof, took, false));
                        }
                        Err(e) => {
                            failure.lock().unwrap().get_or_insert(e);
                            return;
                        }
                    }
                }
            });
        }
    });
    if let Some(e) = failure.into_inner().unwrap() {
        return Err(e);
    }
    drop(prover);

    let groups: Vec<GroupResult> = results
        .into_iter()
        .enumerate()
        .map(|(g, slot)| {
            let (proof, prove_ms, resumed) = slot.into_inner().unwrap().expect("every group proven");
            GroupResult {
                proof,
                statement: statements[g],
                receipts: Receipts::padded(&entries[plan.range(g)], plan.slots()),
                prove_ms,
                resumed,
            }
        })
        .collect();
    let statement = AggregateStatement::chain(&statements)?;
    debug_assert_eq!(
        statement.receipt_commitment(),
        receipt_commitment(&groups.iter().map(|g| g.receipts.root()).collect::<Vec<_>>())
    );

    Ok(ElectionAggregate {
        plan,
        groups,
        statement,
        group_key: key,
        merged: None,
        build_ms,
        merge_ms: 0.0,
    })
    .and_then(|mut agg| {
        if opts.merge {
            merge_groups(&mut agg, on)?;
        }
        Ok(agg)
    })
}

/// Fold the group proofs of `agg` into one merged proof (no-op for a single group).
pub fn merge_groups(
    agg: &mut ElectionAggregate,
    on: &(dyn Fn(Event<'_>) + Sync),
) -> Result<(), AggregateError> {
    if agg.groups.len() < 2 {
        return Ok(());
    }
    on(Event::Stage("merging group proofs"));
    let t = Instant::now();
    // Merging consumes proofs; the groups keep their own copies.
    let copies = agg
        .groups
        .iter()
        .map(|g| {
            let p = deserialize_agg(&serialize_agg(&g.proof)).expect("proof round trip");
            (p, g.statement)
        })
        .collect();
    let tree = merge_all(&agg.group_key, copies, &mut |level, index, of| {
        on(Event::Merge { level, index, of })
    })?;
    if tree.root().statement != agg.statement {
        return Err(AggregateError::Chain("merged statement differs from the chained groups".into()));
    }
    agg.merged = Some(tree);
    agg.merge_ms = ms(t);
    Ok(())
}

/// Verifier side, without the merge: every group proof against `key` and the chain of their
/// public statements. Returns the election statement (compare it with the signed election
/// using [`AggregateStatement::check_election`]).
pub fn verify_groups(
    key: &AggregateVerifier,
    groups: &[(AggProof, AggregateStatement)],
) -> Result<AggregateStatement, AggregateError> {
    for (i, (proof, st)) in groups.iter().enumerate() {
        key.verify(proof, st)
            .map_err(|e| AggregateError::Verify(format!("group {i}: {e:?}")))?;
    }
    AggregateStatement::chain(&groups.iter().map(|(_, s)| *s).collect::<Vec<_>>())
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_at_once_follow_the_actual_group_size() {
        // 32 ballots forced into groups of 16 (2 groups, 4.7 GB each): both fit 18.5 GB at once.
        let two = Plan::new(32, 4).unwrap();
        assert_eq!((two.groups, two.group_depth), (2, 4));
        assert_eq!(parallel_for_budget(18.5, &two, 8), 2);
        // Not with only one fitting, nor more than the cores or the groups.
        assert_eq!(parallel_for_budget(9.0, &two, 8), 1);
        assert_eq!(parallel_for_budget(64.0, &two, 1), 1);
        // 128 ballots in groups of 32 (9.4 GB): 2 at once under 24 GB, as before.
        let (depth, parallel, merge) = options_for_budget(24.0, 128, 8);
        assert_eq!((depth, parallel, merge), (5, 2, true));
    }
}
