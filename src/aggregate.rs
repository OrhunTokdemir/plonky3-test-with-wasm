//! Recursive aggregation of ballot proofs into *group proofs*.
//!
//! After voting closes, the aggregator sorts all accepted ballots by nullifier and splits them
//! into groups of `2^group_depth` slots (`group_depth <= MAX_GROUP_DEPTH`, chosen from the memory
//! budget; see [`crate::election`]). A group is a Plonky3-recursion circuit that runs the
//! `VoterAir` STARK verifier once per slot and then proves, from the ballots' public values:
//!
//! - every ballot has the same eligibility root and election id;
//! - the *active* slots form a prefix (the last group may be partly filled; an inactive slot
//!   holds a copy of an active ballot and contributes nothing);
//! - the active nullifiers are **strictly increasing** by their 62-bit key (first two limbs, see
//!   [`nullifier_key`]), so no nullifier repeats inside the group, and the last one is below the
//!   `next_key` the group commits to;
//! - the tally, and a receipt root over `receipt_leaf(nullifier, vote)` (zero leaf when inactive).
//!
//! The public statement ([`AggregateStatement`], layout [`agg_pv`]) is a *state transition*
//! `[initial state, final state, count]`. A [`State`] carries the boundary nullifier key, the
//! eligibility root, the election id, the running tally and a running receipt commitment
//! `acc' = compress(acc, receipt_root)`. A group's initial key is its first nullifier key and its
//! final key is the next group's first key, so the chain condition `final_i == initial_{i+1}`
//! proves that nullifiers increase strictly across *all* groups: nobody voted twice anywhere.
//! [`crate::merge`] checks that continuity inside a merge circuit; without merging the verifier
//! checks it on the public statements ([`AggregateStatement::chain`]).
//!
//! Each group is proven with a non-hiding FRI config ([`AggConfig`]): it only attests to values
//! that are already public, and an unsalted preprocessing commitment lets anyone rebuild the
//! verifier key ([`AggregateVerifier::derive_group`]) instead of trusting the aggregator's.

use p3_baby_bear::BabyBear;
use p3_challenger::DuplexChallenger;
use p3_circuit::ops::{Poseidon2PermCall, generate_poseidon2_trace, generate_recompose_trace};
use p3_circuit::{
    Circuit, CircuitBuilder, CircuitRunner, ExprId, NonPrimitiveOpId, StatementExport,
    StatementSchema,
};
use p3_circuit_prover::{
    AirVariant, BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile,
    PreparedCircuitProver, StatementAirBuilder, StatementPreprocessor, StatementProver,
    TablePacking,
};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_lookup::logup::LogUpGadget;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_poseidon2_circuit_air::BabyBearD4Width16;
use p3_recursion::pcs::fri::{
    FriProofTargets, InputProofTargets, MerkleCapTargets, RecExtensionValMmcs, RecValMmcs,
    Witness as FriWitness,
};
use p3_recursion::pcs::fri::{HidingFriProofTargets, RecValHidingMmcs};
use p3_recursion::pcs::{
    restore_fri_query_paths, restore_hiding_fri_query_paths, set_fri_mmcs_private_data,
};
use p3_recursion::{
    FriRecursionBackend, FriRecursionBackendForExt, FriRecursionConfig, FriVerifierParams,
    NativeFriParams, OpeningTranscript, PcsRecursionBackend, Poseidon2Config, RecursionInput,
    RecursiveAir, StarkVerifierInputsBuilder, VerificationError, merge_hiding_random_openings,
    observe_opened_values, verify_p3_uni_proof_circuit,
};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{StarkConfig, StarkGenericConfig, Val};
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::air::{NUM_CANDIDATES, VoterAir, Witness, public_values, pv};
use crate::ballot::Ballot;
use crate::hash::{DIGEST, DOMAIN_RECEIPT, Digest, F, compress, hash_leaf, nullifier, perm};
use crate::receipts::Receipts;
use crate::registry::{SignedRoot, random_secret};
use crate::stark::{
    Challenge, ChallengeMmcs, Challenger as LeafChallenger, Config, Pcs as LeafPcs, Proof, config,
    deserialize, fri_params, hiding_mmcs, plain_mmcs, prove_eligibility, verify_eligibility_at,
};
use crate::tree::{DEFAULT_DEPTH, MAX_GROUP_DEPTH, depth_supported};

/// Extension degree of the recursion circuit (same as the STARK challenge field).
const D: usize = 4;
const CANDIDATES: usize = NUM_CANDIDATES as usize;

/// Public statement layout of a group (and merged) proof: `[initial, final, count]`, where each
/// state is `key[2] ‖ root[8] ‖ election_id ‖ tally[3] ‖ acc[8]` (22 base-field elements).
pub mod agg_pv {
    use super::{CANDIDATES, DIGEST};
    /// Boundary nullifier key (2 limbs).
    pub const KEY: usize = 0;
    pub const ROOT: usize = KEY + 2;
    pub const ELECTION_ID: usize = ROOT + DIGEST;
    pub const TALLY: usize = ELECTION_ID + 1;
    /// Running receipt commitment.
    pub const ACC: usize = TALLY + CANDIDATES;
    /// Width of one state.
    pub const STATE: usize = ACC + DIGEST;
    pub const INITIAL: usize = 0;
    pub const FINAL: usize = STATE;
    pub const COUNT: usize = 2 * STATE;
    pub const LEN: usize = COUNT + 1;
    /// Bit width of `count` in the merge layer's range checks (counts up to 2047).
    pub const COUNT_BITS: u8 = 11;
}

/// Ordering key of a nullifier: its first two limbs, compared lexicographically as canonical
/// integers (62 bits). Equal nullifiers have equal keys, so strictly increasing keys rule out a
/// repeated nullifier. (Distinct voters share a key with probability ~2^-62 per pair; that only
/// makes aggregation fail, it never accepts a double vote.)
pub fn nullifier_key(nullifier: &Digest) -> [F; 2] {
    [nullifier[0], nullifier[1]]
}

/// Final key of the last group: above every real key.
pub const KEY_END: [F; 2] = [F::NEG_ONE, F::NEG_ONE];

/// `a < b` for nullifier keys.
pub fn key_lt(a: &[F; 2], b: &[F; 2]) -> bool {
    let k = |x: &[F; 2]| (x[0].as_canonical_u32(), x[1].as_canonical_u32());
    k(a) < k(b)
}

/// One end of a state transition (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub key: [F; 2],
    pub root: Digest,
    pub election_id: u32,
    pub tally: [u32; CANDIDATES],
    pub acc: Digest,
}

impl State {
    fn push_fields(&self, v: &mut Vec<F>) {
        v.extend_from_slice(&self.key);
        v.extend_from_slice(&self.root);
        v.push(F::from_u32(self.election_id));
        v.extend(self.tally.map(F::from_u32));
        v.extend_from_slice(&self.acc);
    }

    fn from_u32s(v: &[u32]) -> Self {
        let digest = |at: usize| -> Digest { core::array::from_fn(|j| F::from_u32(v[at + j])) };
        Self {
            key: [F::from_u32(v[agg_pv::KEY]), F::from_u32(v[agg_pv::KEY + 1])],
            root: digest(agg_pv::ROOT),
            election_id: v[agg_pv::ELECTION_ID],
            tally: core::array::from_fn(|c| v[agg_pv::TALLY + c]),
            acc: digest(agg_pv::ACC),
        }
    }
}

/// Public statement of a group or merged proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggregateStatement {
    pub initial: State,
    pub fin: State,
    /// Number of ballots covered.
    pub count: u32,
}

impl AggregateStatement {
    /// Statement of one group, computed natively.
    ///
    /// `entries` are the group's active `(nullifier, vote)` pairs in slot order, `slots` its
    /// size, `initial_tally`/`initial_acc` the running values before it and `next_key` the
    /// first key of the following group ([`KEY_END`] for the last one).
    pub fn for_group(
        root: &Digest,
        election_id: u32,
        entries: &[(Digest, u32)],
        slots: usize,
        initial_tally: [u32; CANDIDATES],
        initial_acc: Digest,
        next_key: [F; 2],
    ) -> Self {
        let mut tally = initial_tally;
        for &(_, vote) in entries {
            tally[vote as usize] += 1;
        }
        let receipt_root = Receipts::padded(entries, slots).root();
        let first = entries.first().map_or(next_key, |(nf, _)| nullifier_key(nf));
        Self {
            initial: State {
                key: first,
                root: *root,
                election_id,
                tally: initial_tally,
                acc: initial_acc,
            },
            fin: State {
                key: next_key,
                root: *root,
                election_id,
                tally,
                acc: compress(&initial_acc, &receipt_root),
            },
            count: entries.len() as u32,
        }
    }

    /// Statement of a whole election held in one group (all ballots, `slots >= entries.len()`).
    pub fn compute_entries(
        eligibility_root: &Digest,
        election_id: u32,
        entries: &[(Digest, u32)],
        slots: usize,
    ) -> Self {
        Self::for_group(
            eligibility_root,
            election_id,
            entries,
            slots,
            [0; CANDIDATES],
            [F::ZERO; DIGEST],
            KEY_END,
        )
    }

    /// Compose consecutive statements: each one's final state must equal the next one's initial
    /// state. This is exactly what the merge circuit enforces.
    pub fn chain(parts: &[Self]) -> Result<Self, AggregateError> {
        let first = parts.first().ok_or(AggregateError::WrongCount(0))?;
        let mut count = 0u32;
        for (i, w) in parts.windows(2).enumerate() {
            if w[0].fin != w[1].initial {
                return Err(AggregateError::Chain(format!(
                    "group {} ends in a different state than group {} starts",
                    i,
                    i + 1
                )));
            }
        }
        for p in parts {
            count += p.count;
        }
        Ok(Self {
            initial: first.initial,
            fin: parts.last().unwrap().fin,
            count,
        })
    }

    /// Does this statement describe a whole election for `root` and `election_id`?
    /// It must start from an empty tally and receipt commitment and keep the root and id.
    pub fn check_election(&self, root: &Digest, election_id: u32) -> Result<(), String> {
        if self.initial.root != *root || self.fin.root != *root {
            return Err("eligibility root differs from the signed root".into());
        }
        if self.initial.election_id != election_id || self.fin.election_id != election_id {
            return Err("election id differs".into());
        }
        if self.initial.tally != [0; CANDIDATES] || self.initial.acc != [F::ZERO; DIGEST] {
            return Err("does not start from an empty tally and receipt commitment".into());
        }
        if self.fin.tally.iter().sum::<u32>() != self.count {
            return Err("tally does not add up to the ballot count".into());
        }
        Ok(())
    }

    pub fn eligibility_root(&self) -> Digest {
        self.fin.root
    }

    pub fn election_id(&self) -> u32 {
        self.fin.election_id
    }

    /// Tally added by the ballots under this statement.
    pub fn tally(&self) -> [u32; CANDIDATES] {
        core::array::from_fn(|c| self.fin.tally[c].wrapping_sub(self.initial.tally[c]))
    }

    /// The receipt commitment a voter checks their receipt against
    /// ([`crate::receipts::receipt_commitment`]).
    pub fn receipt_commitment(&self) -> Digest {
        self.fin.acc
    }

    pub fn to_fields(&self) -> Vec<F> {
        let mut v = Vec::with_capacity(agg_pv::LEN);
        self.initial.push_fields(&mut v);
        self.fin.push_fields(&mut v);
        v.push(F::from_u32(self.count));
        v
    }

    /// Rejects wrong lengths and non-canonical values.
    pub fn from_u32s(v: &[u32]) -> Option<Self> {
        if v.len() != agg_pv::LEN || v.iter().any(|&x| x >= F::ORDER_U32) {
            return None;
        }
        Some(Self {
            initial: State::from_u32s(&v[agg_pv::INITIAL..]),
            fin: State::from_u32s(&v[agg_pv::FINAL..]),
            count: v[agg_pv::COUNT],
        })
    }

    pub fn to_u32s(&self) -> Vec<u32> {
        self.to_fields()
            .iter()
            .map(|x| x.as_canonical_u32())
            .collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AggregateError {
    /// No ballots, too many for one group, or a shape that does not fit the tree depth.
    WrongCount(usize),
    MalformedProof(usize),
    InvalidChild(usize, String),
    DuplicateNullifier(usize, usize),
    /// Two distinct nullifiers share an ordering key (~2^-62 per pair); cannot be aggregated.
    KeyCollision(usize, usize),
    /// Consecutive statements do not chain.
    Chain(String),
    /// The recursion circuit could not be built or its witness does not satisfy it.
    Circuit(String),
    Prove(String),
    Verify(String),
}


fn circuit_err(e: impl core::fmt::Debug) -> AggregateError {
    AggregateError::Circuit(format!("{e:?}"))
}

// ---------------------------------------------------------------------------------------------
// Input (leaf) config: lets the ballot STARKs from `crate::stark` be verified in-circuit.
// A BabyBear port of the upstream `koala_bear_d4_poseidon2_salted` built-in.

/// Poseidon2 permutation the recursive verifier uses for the challenger and Merkle hashing.
pub const POSEIDON2_CIRCUIT: Poseidon2Config = Poseidon2Config::BABY_BEAR_D4_W16;

/// FRI parameters of a ballot proof, in the two forms the recursion crate checks.
#[derive(Clone)]
pub struct LeafRecursionParams {
    native: NativeFriParams,
    verifier: FriVerifierParams,
}

impl LeafRecursionParams {
    pub(crate) fn new<M>(params: &FriParameters<M>) -> Self {
        Self {
            native: NativeFriParams::try_from_native::<F, _>(params).expect("valid FRI parameters"),
            verifier: FriVerifierParams::with_mmcs(
                params.log_blowup,
                params.log_final_poly_len,
                params.max_log_arity,
                params.commit_proof_of_work_bits,
                params.query_proof_of_work_bits,
                params.num_queries,
                POSEIDON2_CIRCUIT,
            ),
        }
    }
}

type LeafRecMmcs = RecValHidingMmcs<F, 8, 4, Hash, Compress, StdRng>;
type LeafInputProof = InputProofTargets<F, Challenge, LeafRecMmcs>;
type LeafOpeningProof = HidingFriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, 8, LeafRecMmcs>,
    LeafInputProof,
    FriWitness<F>,
>;

impl FriRecursionConfig for Config {
    type Commitment = MerkleCapTargets<F, 8>;
    type InputProof = LeafInputProof;
    type OpeningProof = LeafOpeningProof;
    type RawOpeningProof = <LeafPcs as p3_commit::Pcs<Challenge, LeafChallenger>>::Proof;

    const DIGEST_ELEMS: usize = 8;

    fn native_fri_validation_params(&self) -> Option<NativeFriParams> {
        Some(self.recursion.native)
    }

    fn with_fri_opening_proof<'a, A, T>(
        prev: &RecursionInput<'a, Self, A>,
        f: impl FnOnce(&Self::RawOpeningProof) -> T,
    ) -> T
    where
        A: RecursiveAir<Val<Self>, Self::Challenge, LogUpGadget>,
    {
        match prev {
            RecursionInput::UniStark { proof, .. } => f(&proof.opening_proof),
            RecursionInput::BatchStark { proof, .. } => f(&proof.proof.opening_proof),
        }
    }

    fn prepare_circuit_for_verification(
        &self,
        circuit: &mut CircuitBuilder<Challenge>,
    ) -> Result<(), VerificationError> {
        enable_circuit_ops(circuit);
        Ok(())
    }

    fn pcs_verifier_params(&self) -> &FriVerifierParams {
        &self.recursion.verifier
    }

    fn set_fri_private_data(
        _config: &Self,
        runner: &mut CircuitRunner<'_, Challenge>,
        op_ids: &[NonPrimitiveOpId],
        opening_proof: &Self::RawOpeningProof,
        transcript: OpeningTranscript<Self>,
    ) -> Result<(), &'static str> {
        // Verification only: these instances never commit, so their RNG is never drawn from.
        let input_hiding_mmcs = hiding_mmcs(StdRng::seed_from_u64(0));
        let fri_params = fri_params(ChallengeMmcs::new(hiding_mmcs(StdRng::seed_from_u64(0))));
        let OpeningTranscript {
            mut challenger,
            mut commitments_with_opening_points,
        } = transcript;
        merge_hiding_random_openings::<Self>(&mut commitments_with_opening_points, &opening_proof.0)
            .map_err(|_| "Failed to merge hiding FRI random openings")?;
        observe_opened_values::<Self>(
            &mut challenger,
            &commitments_with_opening_points,
            fri_params.batch_proof_of_work_bits,
        );
        let claims: Vec<_> = commitments_with_opening_points
            .into_iter()
            .map(Into::into)
            .collect();
        let query_paths = restore_hiding_fri_query_paths(
            &fri_params,
            &input_hiding_mmcs,
            &plain_mmcs(),
            &plain_mmcs(),
            &opening_proof.1,
            &mut challenger,
            &claims,
        )
        .map_err(|_| "Failed to restore salted FRI query paths")?;
        set_fri_mmcs_private_data::<F, Challenge, 8>(runner, op_ids, &query_paths, POSEIDON2_CIRCUIT)
    }
}

// ---------------------------------------------------------------------------------------------
// Output config: plain (non-hiding) FRI over the same Poseidon2/BabyBear primitives.

type Perm = p3_baby_bear::Poseidon2BabyBear<16>;
type Hash = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type AggMmcs = MerkleTreeMmcs<<F as Field>::Packing, <F as Field>::Packing, Hash, Compress, 2, 8>;
type AggChallengeMmcs = ExtensionMmcs<F, Challenge, AggMmcs>;
type AggChallenger = DuplexChallenger<F, Perm, 16, 8>;
type AggPcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, AggMmcs, AggChallengeMmcs>;
type AggRecMmcs = RecValMmcs<F, 8, Hash, Compress>;
type AggInputProof = InputProofTargets<F, Challenge, AggRecMmcs>;
type AggOpeningProof = FriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, 8, AggRecMmcs>,
    AggInputProof,
    FriWitness<F>,
>;

fn agg_mmcs() -> AggMmcs {
    AggMmcs::new(Hash::new(perm().clone()), Compress::new(perm().clone()), 0)
}

/// Blowup 8 (the circuit tables have higher constraint degree than `VoterAir`),
/// 40 queries + 16-bit grinding: ~136 conjectured bits.
fn agg_fri_params() -> FriParameters<AggChallengeMmcs> {
    FriParameters {
        log_blowup: 3,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 40,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: AggChallengeMmcs::new(agg_mmcs()),
    }
}

#[derive(Clone)]
pub struct AggConfig {
    inner: StarkConfig<AggPcs, Challenge, AggChallenger>,
    native_fri_params: NativeFriParams,
    fri_verifier_params: FriVerifierParams,
}

impl AggConfig {
    pub fn new() -> Self {
        let params = agg_fri_params();
        let native_fri_params =
            NativeFriParams::try_from_native::<F, _>(&params).expect("valid FRI parameters");
        let fri_verifier_params = FriVerifierParams::with_mmcs(
            params.log_blowup,
            params.log_final_poly_len,
            params.max_log_arity,
            params.commit_proof_of_work_bits,
            params.query_proof_of_work_bits,
            params.num_queries,
            POSEIDON2_CIRCUIT,
        );
        let pcs = AggPcs::new(Radix2DitParallel::default(), agg_mmcs(), params);
        Self {
            inner: StarkConfig::new(pcs, AggChallenger::new(perm().clone())),
            native_fri_params,
            fri_verifier_params,
        }
    }
}

impl Default for AggConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl StarkGenericConfig for AggConfig {
    type Pcs = AggPcs;
    type Challenge = Challenge;
    type Challenger = AggChallenger;

    fn pcs(&self) -> &Self::Pcs {
        self.inner.pcs()
    }

    fn initialise_challenger(&self) -> Self::Challenger {
        self.inner.initialise_challenger()
    }
}

/// Lets the aggregate itself be verified by a further recursion layer, and gives the backend
/// the table provers for proving under this config.
impl FriRecursionConfig for AggConfig {
    type Commitment = MerkleCapTargets<F, 8>;
    type InputProof = AggInputProof;
    type OpeningProof = AggOpeningProof;
    type RawOpeningProof = <AggPcs as p3_commit::Pcs<Challenge, AggChallenger>>::Proof;

    const DIGEST_ELEMS: usize = 8;

    fn native_fri_validation_params(&self) -> Option<NativeFriParams> {
        Some(self.native_fri_params)
    }

    fn with_fri_opening_proof<'a, A, T>(
        prev: &RecursionInput<'a, Self, A>,
        f: impl FnOnce(&Self::RawOpeningProof) -> T,
    ) -> T
    where
        A: RecursiveAir<Val<Self>, Self::Challenge, LogUpGadget>,
    {
        match prev {
            RecursionInput::UniStark { proof, .. } => f(&proof.opening_proof),
            RecursionInput::BatchStark { proof, .. } => f(&proof.proof.opening_proof),
        }
    }

    fn prepare_circuit_for_verification(
        &self,
        circuit: &mut CircuitBuilder<Challenge>,
    ) -> Result<(), VerificationError> {
        enable_circuit_ops(circuit);
        Ok(())
    }

    fn pcs_verifier_params(&self) -> &FriVerifierParams {
        &self.fri_verifier_params
    }

    fn set_fri_private_data(
        _config: &Self,
        runner: &mut CircuitRunner<'_, Challenge>,
        op_ids: &[NonPrimitiveOpId],
        opening_proof: &Self::RawOpeningProof,
        transcript: OpeningTranscript<Self>,
    ) -> Result<(), &'static str> {
        let fri_params = agg_fri_params();
        let OpeningTranscript {
            mut challenger,
            commitments_with_opening_points,
        } = transcript;
        observe_opened_values::<Self>(
            &mut challenger,
            &commitments_with_opening_points,
            fri_params.batch_proof_of_work_bits,
        );
        let claims: Vec<_> = commitments_with_opening_points
            .into_iter()
            .map(Into::into)
            .collect();
        let query_paths = restore_fri_query_paths(
            &fri_params,
            &agg_mmcs(),
            &agg_mmcs(),
            opening_proof,
            &mut challenger,
            &claims,
        )
        .map_err(|_| "Failed to restore FRI query paths")?;
        set_fri_mmcs_private_data::<F, Challenge, 8>(
            runner,
            op_ids,
            &query_paths,
            POSEIDON2_CIRCUIT,
        )
    }
}

fn enable_circuit_ops(circuit: &mut CircuitBuilder<Challenge>) {
    circuit.enable_poseidon2_perm::<BabyBearD4Width16, _>(
        generate_poseidon2_trace::<Challenge, BabyBearD4Width16>,
        perm().clone(),
    );
    circuit.enable_recompose::<BabyBear>(generate_recompose_trace::<BabyBear, Challenge>);
    circuit.set_recompose_coeff_ctl_for_decompose_links(true);
}

// ---------------------------------------------------------------------------------------------
// Circuit.

type Backend = FriRecursionBackendForExt<D, 16, 8, p3_recursion::Poseidon2Config>;
type ChildInputs = StarkVerifierInputsBuilder<
    Config,
    <Config as FriRecursionConfig>::Commitment,
    <Config as FriRecursionConfig>::OpeningProof,
>;

fn backend() -> Backend {
    FriRecursionBackend::<16, 8, _>::new(POSEIDON2_CIRCUIT).for_extension_degree::<D>()
}

/// Allocated verifier inputs of one child proof.
struct ChildSlot {
    inputs: ChildInputs,
    op_ids: Vec<NonPrimitiveOpId>,
}

struct AggCircuit {
    circuit: Circuit<Challenge>,
    slots: Vec<ChildSlot>,
    schema: StatementSchema,
}

/// Base-field value of an extension target, constrained to have zero higher coefficients.
fn base_value(b: &mut CircuitBuilder<Challenge>, x: ExprId) -> Result<ExprId, AggregateError> {
    let coeffs = b
        .decompose_ext_to_base_coeffs_with_coeff_lookups::<BabyBear>(x)
        .map_err(circuit_err)?;
    for &c in &coeffs[1..] {
        b.assert_zero(c);
    }
    Ok(coeffs[0])
}

/// Pack 8 base values into the 2 extension limbs of a Poseidon2 rate (4 coefficients each).
fn limbs(
    b: &mut CircuitBuilder<Challenge>,
    vals: &[ExprId],
) -> Result<Vec<ExprId>, AggregateError> {
    vals.chunks(D)
        .map(|c| {
            b.recompose_base_coeffs_to_ext_with_coeff_lookups::<BabyBear>(c)
                .map_err(circuit_err)
        })
        .collect()
}

/// One width-16 Poseidon2 permutation over 4 extension limbs; returns the 8 base-field
/// outputs, matching the native `truncate(perm(state))` in `hash.rs`.
fn perm_digest(
    b: &mut CircuitBuilder<Challenge>,
    state: [ExprId; 4],
) -> Result<Vec<ExprId>, AggregateError> {
    let (_, outputs) = b
        .add_poseidon2_perm(&Poseidon2PermCall {
            config: POSEIDON2_CIRCUIT,
            new_start: true,
            merkle_path: false,
            mmcs_bit: None,
            mmcs_bit2: None,
            inputs: state.map(Some).to_vec(),
            out_ctl: vec![true, true],
            return_all_outputs: false,
            absorb_len: 0,
        })
        .map_err(circuit_err)?;
    let mut digest = Vec::with_capacity(DIGEST);
    for out in outputs.into_iter().take(2) {
        let limb = out.ok_or_else(|| circuit_err("missing Poseidon2 output"))?;
        digest.extend(
            b.decompose_ext_to_base_coeffs_with_coeff_lookups::<BabyBear>(limb)
                .map_err(circuit_err)?,
        );
    }
    Ok(digest)
}


/// A base-field circuit input (public input wire with zero higher coefficients).
fn base_input(b: &mut CircuitBuilder<Challenge>) -> Result<ExprId, AggregateError> {
    let t = b.public_input();
    base_value(b, t)
}

/// Canonical bits of a nullifier key, most significant first (2 × 31 bits).
/// `decompose_to_bits` pins every limb to its canonical representation, so a key has exactly
/// one bit string.
fn key_bits(
    b: &mut CircuitBuilder<Challenge>,
    key: [ExprId; 2],
) -> Result<Vec<ExprId>, AggregateError> {
    let mut out = Vec::with_capacity(62);
    for limb in key {
        let mut bits = b
            .decompose_to_bits::<BabyBear>(limb, 31)
            .map_err(circuit_err)?;
        bits.reverse();
        out.extend(bits);
    }
    Ok(out)
}

/// `1` if `x < y` as unsigned integers (MSB-first boolean bit strings of equal length), else `0`.
fn less_than(b: &mut CircuitBuilder<Challenge>, x: &[ExprId], y: &[ExprId], one: ExprId) -> ExprId {
    let mut lt = b.define_const(Challenge::ZERO);
    let mut eq = one;
    for (&xi, &yi) in x.iter().zip(y) {
        // lt += eq · (1 - x_i) · y_i: first differing bit has x_i = 0, y_i = 1.
        let not_x = b.sub(one, xi);
        let t = b.mul(not_x, yi);
        let et = b.mul(eq, t);
        lt = b.add(lt, et);
        // eq · (1 - (x_i - y_i)^2): still equal so far.
        let d = b.sub(xi, yi);
        let d2 = b.mul(d, d);
        let same = b.sub(one, d2);
        eq = b.mul(eq, same);
    }
    lt
}

/// Allowed group shapes: a supported tree depth and `1..=MAX_GROUP_DEPTH`.
fn check_shape(tree_depth: usize, group_depth: usize) -> Result<(), AggregateError> {
    if !depth_supported(tree_depth) || !(1..=MAX_GROUP_DEPTH).contains(&group_depth) {
        return Err(AggregateError::WrongCount(1usize << group_depth.min(31)));
    }
    Ok(())
}

/// Build the group circuit for `2^group_depth` slots of depth-`tree_depth` ballots. Its shape
/// depends only on the two depths and the shape of `template` (a depth-`tree_depth` proof),
/// never on its values, so any such `VoterAir` proof under [`Config`] yields the same circuit.
///
/// Public inputs, after the children's: `active[slots]`, `initial_tally[3]`, `initial_acc[8]`,
/// `next_key[2]` (see [`GroupProver::prove`]).
fn build_group_circuit(
    cfg: &Config,
    backend: &Backend,
    template: &Proof,
    tree_depth: usize,
    group_depth: usize,
) -> Result<AggCircuit, AggregateError> {
    check_shape(tree_depth, group_depth)?;
    let n = 1usize << group_depth;
    let air = VoterAir::new(tree_depth);
    let mut b = CircuitBuilder::<Challenge>::new();
    PcsRecursionBackend::<Config, VoterAir, D>::prepare_circuit(backend, cfg, &mut b)
        .map_err(circuit_err)?;

    // 1. Verify every slot's ballot STARK and read its public values as base-field targets.
    let mut slots = Vec::with_capacity(n);
    let mut pvs: Vec<Vec<ExprId>> = Vec::with_capacity(n);
    for _ in 0..n {
        let inputs =
            ChildInputs::try_allocate(&mut b, template, None, pv::LEN).map_err(circuit_err)?;
        let op_ids = verify_p3_uni_proof_circuit::<
            VoterAir,
            Config,
            <Config as FriRecursionConfig>::Commitment,
            <Config as FriRecursionConfig>::InputProof,
            <Config as FriRecursionConfig>::OpeningProof,
            _,
            16,
            8,
        >(
            cfg,
            &air,
            &mut b,
            &inputs.proof_targets,
            &inputs.air_public_targets,
            &inputs.preprocessed_commit,
            cfg.pcs_verifier_params(),
            POSEIDON2_CIRCUIT,
        )
        .map_err(circuit_err)?;
        pvs.push(
            inputs
                .air_public_targets
                .iter()
                .map(|&t| base_value(&mut b, t))
                .collect::<Result<_, _>>()?,
        );
        slots.push(ChildSlot { inputs, op_ids });
    }

    // 2. Same eligibility root and election id everywhere.
    for child in &pvs[1..] {
        for j in 0..DIGEST {
            b.connect(child[pv::ROOT + j], pvs[0][pv::ROOT + j]);
        }
        b.connect(child[pv::ELECTION_ID], pvs[0][pv::ELECTION_ID]);
    }

    // 3. Witness inputs.
    let act: Vec<ExprId> = (0..n).map(|_| base_input(&mut b)).collect::<Result<_, _>>()?;
    let init_tally: Vec<ExprId> =
        (0..CANDIDATES).map(|_| base_input(&mut b)).collect::<Result<_, _>>()?;
    let init_acc: Vec<ExprId> = (0..DIGEST).map(|_| base_input(&mut b)).collect::<Result<_, _>>()?;
    let next_key = [base_input(&mut b)?, base_input(&mut b)?];

    let zero = b.define_const(Challenge::ZERO);
    let one = b.define_const(Challenge::ONE);

    // 4. Active slots are a non-empty prefix: act ∈ {0,1}, act[0] = 1, act[i] ≤ act[i-1].
    b.connect(act[0], one);
    for i in 0..n {
        let am1 = b.sub(act[i], one);
        let p = b.mul(act[i], am1);
        b.assert_zero(p);
        if i > 0 {
            let gap = b.sub(one, act[i - 1]);
            let p = b.mul(act[i], gap);
            b.assert_zero(p);
        }
    }

    // 5. Strictly increasing nullifier keys over the active slots, and last active < next_key.
    let keys: Vec<[ExprId; 2]> = pvs
        .iter()
        .map(|c| [c[pv::NULLIFIER], c[pv::NULLIFIER + 1]])
        .collect();
    let bits: Vec<Vec<ExprId>> = keys
        .iter()
        .map(|&k| key_bits(&mut b, k))
        .collect::<Result<_, _>>()?;
    for i in 1..n {
        let lt = less_than(&mut b, &bits[i - 1], &bits[i], one);
        let miss = b.sub(lt, one);
        let p = b.mul(act[i], miss);
        b.assert_zero(p);
    }
    // The last active key: Σ (act[i] - act[i+1]) · key[i], exactly one weight is 1.
    let mut last = [zero, zero];
    for i in 0..n {
        let w = if i + 1 < n { b.sub(act[i], act[i + 1]) } else { act[i] };
        for l in 0..2 {
            let t = b.mul(w, keys[i][l]);
            last[l] = b.add(last[l], t);
        }
    }
    let last_bits = key_bits(&mut b, last)?;
    let next_bits = key_bits(&mut b, next_key)?;
    let lt = less_than(&mut b, &last_bits, &next_bits, one);
    b.connect(lt, one);

    // 6. Receipt leaves (zero when inactive) and the group's receipt root,
    //    same pairing as `MerkleTree::new`.
    let domain = b.define_const(Challenge::from_u32(DOMAIN_RECEIPT));
    let mut level = Vec::with_capacity(n);
    for (i, child) in pvs.iter().enumerate() {
        let nf = limbs(&mut b, &child[pv::NULLIFIER..pv::NULLIFIER + DIGEST])?;
        let tail = limbs(&mut b, &[child[pv::VOTE], domain, zero, zero])?;
        let leaf = perm_digest(&mut b, [nf[0], nf[1], tail[0], zero])?;
        let mut masked = Vec::with_capacity(DIGEST);
        for x in leaf {
            let m = b.mul(act[i], x);
            masked.push(base_value(&mut b, m)?);
        }
        level.push(masked);
    }
    for _ in 0..group_depth {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let l = limbs(&mut b, &pair[0])?;
            let r = limbs(&mut b, &pair[1])?;
            next.push(perm_digest(&mut b, [l[0], l[1], r[0], r[1]])?);
        }
        level = next;
    }
    let receipt_root = level.pop().expect("tree has a root");

    // 7. Running tally. Each child's AIR already pins vote ∈ {0,1,2}; these are its indicator
    //    polynomials, counted only for active slots.
    let two = b.define_const(Challenge::TWO);
    let half = b.define_const(Challenge::TWO.inverse());
    let mut tally = init_tally.clone();
    let mut count = zero;
    for (i, child) in pvs.iter().enumerate() {
        let v = child[pv::VOTE];
        let v_1 = b.sub(v, one);
        let v_2 = b.sub(v, two);
        let two_v = b.sub(two, v);
        let p0 = b.mul(v_1, v_2);
        let is0 = b.mul(p0, half);
        let is1 = b.mul(v, two_v);
        let p2 = b.mul(v, v_1);
        let is2 = b.mul(p2, half);
        for (acc, ind) in tally.iter_mut().zip([is0, is1, is2]) {
            let t = b.mul(act[i], ind);
            *acc = b.add(*acc, t);
        }
        count = b.add(count, act[i]);
    }

    // 8. Receipt commitment: acc' = compress(acc, receipt_root).
    let a = limbs(&mut b, &init_acc)?;
    let r = limbs(&mut b, &receipt_root)?;
    let acc = perm_digest(&mut b, [a[0], a[1], r[0], r[1]])?;

    // 9. Statement `[initial, final, count]` in `agg_pv` order.
    let root = &pvs[0][pv::ROOT..pv::ROOT + DIGEST];
    let eid = pvs[0][pv::ELECTION_ID];
    let mut exports: Vec<ExprId> = Vec::with_capacity(agg_pv::LEN);
    exports.extend(keys[0]);
    exports.extend_from_slice(root);
    exports.push(eid);
    exports.extend(&init_tally);
    exports.extend(&init_acc);
    exports.extend(next_key);
    exports.extend_from_slice(root);
    exports.push(eid);
    exports.extend(&tally);
    exports.extend(&acc);
    exports.push(count);
    let exports: Vec<_> = exports.into_iter().map(StatementExport::Base).collect();
    let schema = b
        .set_statement_exports::<BabyBear>(&exports)
        .map_err(circuit_err)?;
    debug_assert_eq!(schema.base_len(), agg_pv::LEN);

    let circuit = b.build().map_err(circuit_err)?;
    Ok(AggCircuit {
        circuit,
        slots,
        schema,
    })
}

/// Commit to the circuit relation once; returns the batch prover over [`AggConfig`].
fn prepare(
    agg: &AggCircuit,
    backend: &Backend,
) -> Result<PreparedCircuitProver<AggConfig>, AggregateError> {
    let mut prover = BatchStarkProver::new(AggConfig::new())
        .with_table_packing(TablePacking::new(1, 4))
        .with_alu_variant(AirVariant::Baseline);
    for p in PcsRecursionBackend::<AggConfig, VoterAir, D>::non_primitive_provers(backend, D) {
        prover.register_table_prover(p);
    }
    prover.register_table_prover(Box::new(StatementProver::<D>::new(agg.schema.clone())));
    let mut preprocessors =
        PcsRecursionBackend::<AggConfig, VoterAir, D>::non_primitive_preprocessors(backend);
    preprocessors.push(Box::new(StatementPreprocessor::new(agg.schema.clone())));
    let mut air_builders =
        PcsRecursionBackend::<AggConfig, VoterAir, D>::non_primitive_air_builders(backend);
    air_builders.push(Box::new(StatementAirBuilder::<D>::new(agg.schema.clone())));
    prover
        .prepare_circuit::<Challenge, D>(
            &agg.circuit,
            &preprocessors,
            &air_builders,
            ConstraintProfile::Standard,
        )
        .map_err(|e| AggregateError::Prove(format!("{e:?}")))
}

// ---------------------------------------------------------------------------------------------
// Public API.

pub type AggProof = BatchStarkProof<AggConfig>;

/// A group circuit, committed once and reused for every group of the same shape.
pub struct GroupProver {
    tree_depth: usize,
    group_depth: usize,
    cfg: Config,
    backend: Backend,
    agg: AggCircuit,
    prover: PreparedCircuitProver<AggConfig>,
}

impl GroupProver {
    /// Build and commit the circuit for `2^group_depth` slots of depth-`tree_depth` ballots.
    /// `template` is any depth-`tree_depth` ballot proof (only its shape is used).
    pub fn new(template: &Proof, tree_depth: usize, group_depth: usize) -> Result<Self, AggregateError> {
        check_shape(tree_depth, group_depth)?;
        let cfg = config();
        let backend = backend();
        let agg = build_group_circuit(&cfg, &backend, template, tree_depth, group_depth)?;
        let prover = prepare(&agg, &backend)?;
        Ok(Self {
            tree_depth,
            group_depth,
            cfg,
            backend,
            agg,
            prover,
        })
    }

    pub fn slots(&self) -> usize {
        1 << self.group_depth
    }

    pub fn tree_depth(&self) -> usize {
        self.tree_depth
    }

    pub fn group_depth(&self) -> usize {
        self.group_depth
    }

    /// Verifier key of this shape. Anyone can rebuild it ([`AggregateVerifier::derive_group`]).
    pub fn verifier(&self) -> AggregateVerifier {
        AggregateVerifier(self.prover.verifier())
    }

    /// Prove one group without native checks.
    ///
    /// `children` are the active ballots `(proof, public values)` in slot order (1 to `slots`);
    /// the remaining slots get copies of the first one and stay inactive. The statement is
    /// computed natively; the proof only verifies if the circuit accepts it.
    pub fn prove(
        &self,
        children: &[(Proof, Vec<F>)],
        initial_tally: [u32; CANDIDATES],
        initial_acc: Digest,
        next_key: [F; 2],
    ) -> Result<(AggProof, AggregateStatement), AggregateError> {
        let n = self.slots();
        if children.is_empty() || children.len() > n {
            return Err(AggregateError::WrongCount(children.len()));
        }
        let air = VoterAir::new(self.tree_depth);
        let filled: Vec<&(Proof, Vec<F>)> = (0..n)
            .map(|i| children.get(i).unwrap_or(&children[0]))
            .collect();

        let mut public = Vec::new();
        let mut private = Vec::new();
        for (i, (slot, (proof, pis))) in self.agg.slots.iter().zip(filled.iter().copied()).enumerate() {
            let bad = |e: VerificationError| AggregateError::InvalidChild(i, format!("{e:?}"));
            public.extend(
                slot.inputs
                    .try_pack_public_values(pis, proof, &None)
                    .map_err(bad)?,
            );
            private.extend(slot.inputs.try_pack_private_values(proof).map_err(bad)?);
        }
        public.extend((0..n).map(|i| Challenge::from_bool(i < children.len())));
        public.extend(initial_tally.map(Challenge::from_u32));
        public.extend(initial_acc.map(Challenge::from));
        public.extend(next_key.map(Challenge::from));

        let traces = {
            let mut runner = self.agg.circuit.runner();
            runner.set_public_inputs(&public).map_err(circuit_err)?;
            runner.set_private_inputs(&private).map_err(circuit_err)?;
            for (i, (slot, (proof, pis))) in self.agg.slots.iter().zip(filled.iter().copied()).enumerate() {
                let input = RecursionInput::UniStark {
                    proof,
                    air: &air,
                    public_inputs: pis.clone(),
                    preprocessed_commit: None,
                };
                PcsRecursionBackend::<Config, VoterAir, D>::set_private_data(
                    &self.backend,
                    &self.cfg,
                    &mut runner,
                    &slot.op_ids,
                    &input,
                )
                .map_err(|e| AggregateError::InvalidChild(i, e.to_string()))?;
            }
            runner.run().map_err(circuit_err)?
        };

        let entries = entries_of(children);
        let root: Digest = children[0].1[pv::ROOT..pv::ROOT + DIGEST]
            .try_into()
            .unwrap();
        let election_id = children[0].1[pv::ELECTION_ID].as_canonical_u32();
        let statement = AggregateStatement::for_group(
            &root,
            election_id,
            &entries,
            n,
            initial_tally,
            initial_acc,
            next_key,
        );
        let proof = self
            .prover
            .prove(&traces)
            .map_err(|e| AggregateError::Prove(format!("{e:?}")))?;
        Ok((proof, statement))
    }
}

/// `(nullifier, vote)` of each child, in order.
pub fn entries_of(children: &[(Proof, Vec<F>)]) -> Vec<(Digest, u32)> {
    children
        .iter()
        .map(|(_, pis)| {
            let nf: Digest = pis[pv::NULLIFIER..pv::NULLIFIER + DIGEST]
                .try_into()
                .unwrap();
            (nf, pis[pv::VOTE].as_canonical_u32())
        })
        .collect()
}

/// Smallest group depth (at least 1) whose `2^depth` slots hold `n` ballots.
pub fn group_depth_for(n: usize) -> usize {
    n.max(2).next_power_of_two().trailing_zeros() as usize
}

/// Native checks of every ballot, then sort by nullifier key.
///
/// Rejects a repeated nullifier, an out-of-range vote, a malformed proof and any ballot STARK
/// that does not verify for `(root, election_id)` at `tree_depth`. Returns the
/// `(proof, public values)` pairs in strictly increasing key order.
pub fn verified_sorted_children(
    ballots: &[Ballot],
    root: &Digest,
    election_id: u32,
    tree_depth: usize,
) -> Result<Vec<(Proof, Vec<F>)>, AggregateError> {
    let order = sort_ballots(ballots)?;
    let mut children = Vec::with_capacity(ballots.len());
    for i in order {
        let ballot = &ballots[i];
        if ballot.vote >= NUM_CANDIDATES {
            return Err(AggregateError::InvalidChild(i, "vote out of range".into()));
        }
        let proof = deserialize(&ballot.proof).ok_or(AggregateError::MalformedProof(i))?;
        let pis = public_values(root, &ballot.nullifier, election_id, ballot.vote);
        verify_eligibility_at(&proof, &pis, tree_depth)
            .map_err(|e| AggregateError::InvalidChild(i, e))?;
        children.push((proof, pis));
    }
    Ok(children)
}

/// Ballot indices in strictly increasing nullifier-key order. Rejects a repeated nullifier
/// (`DuplicateNullifier`, original indices) and the negligible case of two distinct nullifiers
/// with the same key (`KeyCollision`).
pub fn sort_ballots(ballots: &[Ballot]) -> Result<Vec<usize>, AggregateError> {
    let key = |i: usize| {
        let k = nullifier_key(&ballots[i].nullifier);
        (k[0].as_canonical_u32(), k[1].as_canonical_u32())
    };
    let mut order: Vec<usize> = (0..ballots.len()).collect();
    order.sort_by_key(|&i| key(i));
    for w in order.windows(2) {
        if key(w[0]) == key(w[1]) {
            let (a, b) = (w[0].min(w[1]), w[0].max(w[1]));
            return Err(if ballots[a].nullifier == ballots[b].nullifier {
                AggregateError::DuplicateNullifier(a, b)
            } else {
                AggregateError::KeyCollision(a, b)
            });
        }
    }
    Ok(order)
}

/// A single-group aggregate: the proof, its statement and the receipts of its ballots.
pub struct AggregateBundle {
    pub proof: AggProof,
    pub statement: AggregateStatement,
    /// Kept by the aggregator to hand each voter their path; not part of the proof.
    pub receipts: Receipts,
}

/// Aggregator side, one group holding the whole election (up to `2^MAX_GROUP_DEPTH` ballots):
/// native checks, sort, prove. Larger elections go through [`crate::election`].
pub fn aggregate(ballots: &[Ballot], signed: &SignedRoot) -> Result<AggregateBundle, AggregateError> {
    aggregate_for_root(ballots, &signed.root, signed.election_id, signed.depth())
}

/// Like [`aggregate`], for a caller that only has the (already trusted) root, election id and
/// tree depth, e.g. the native aggregator service. The registrar signature over `root` is
/// checked by whoever compares `statement.eligibility_root()` with the signed root.
pub fn aggregate_for_root(
    ballots: &[Ballot],
    root: &Digest,
    election_id: u32,
    tree_depth: usize,
) -> Result<AggregateBundle, AggregateError> {
    if ballots.is_empty() || ballots.len() > 1 << MAX_GROUP_DEPTH {
        return Err(AggregateError::WrongCount(ballots.len()));
    }
    let children = verified_sorted_children(ballots, root, election_id, tree_depth)?;
    aggregate_unchecked(&children, tree_depth)
}

/// Prove one whole-election group of `(proof, public values)` pairs, in the given order, without
/// native checks.
///
/// Exposed so tests can show the *circuit* rejects bad children; use [`aggregate`].
#[doc(hidden)]
pub fn aggregate_unchecked(
    children: &[(Proof, Vec<F>)],
    tree_depth: usize,
) -> Result<AggregateBundle, AggregateError> {
    if children.is_empty() || children.len() > 1 << MAX_GROUP_DEPTH {
        return Err(AggregateError::WrongCount(children.len()));
    }
    let group = GroupProver::new(&children[0].0, tree_depth, group_depth_for(children.len()))?;
    let (proof, statement) = group.prove(children, [0; CANDIDATES], [F::ZERO; DIGEST], KEY_END)?;
    Ok(AggregateBundle {
        proof,
        statement,
        receipts: Receipts::padded(&entries_of(children), group.slots()),
    })
}

/// Verifier key for group proofs of one shape: the committed circuit relation.
#[derive(Clone)]
pub struct AggregateVerifier(CircuitVerifier<AggConfig>);

impl AggregateVerifier {
    /// Key for a default-depth election held in one group.
    pub fn derive() -> Result<Self, AggregateError> {
        Self::derive_for(DEFAULT_DEPTH)
    }

    /// Key for a depth-`depth` election held in one group of `2^depth` slots.
    pub fn derive_for(depth: usize) -> Result<Self, AggregateError> {
        Self::derive_group(depth, depth)
    }

    /// Rebuild the key for groups of `2^group_depth` depth-`tree_depth` ballots from scratch.
    /// Proves one throwaway ballot (random voter, random path) only to learn the child proof
    /// shape; the result does not depend on it.
    pub fn derive_group(tree_depth: usize, group_depth: usize) -> Result<Self, AggregateError> {
        check_shape(tree_depth, group_depth)?;
        Self::from_template_group(&throwaway_ballot(tree_depth)?, tree_depth, group_depth)
    }

    /// Key for the default depth from any default-depth eligibility proof.
    pub fn from_template(template: &Proof) -> Result<Self, AggregateError> {
        Self::from_template_at(template, DEFAULT_DEPTH)
    }

    /// Key for one-group depth-`depth` elections from any depth-`depth` eligibility proof.
    pub fn from_template_at(template: &Proof, depth: usize) -> Result<Self, AggregateError> {
        Self::from_template_group(template, depth, depth)
    }

    /// Key for groups of `2^group_depth` slots from any depth-`tree_depth` eligibility proof.
    pub fn from_template_group(
        template: &Proof,
        tree_depth: usize,
        group_depth: usize,
    ) -> Result<Self, AggregateError> {
        check_shape(tree_depth, group_depth)?;
        let backend = backend();
        let agg = build_group_circuit(&config(), &backend, template, tree_depth, group_depth)?;
        Ok(Self(prepare(&agg, &backend)?.verifier()))
    }

    pub fn verify(
        &self,
        proof: &AggProof,
        statement: &AggregateStatement,
    ) -> Result<(), AggregateError> {
        self.0
            .verify(proof, &statement.to_fields())
            .map_err(|e| AggregateError::Verify(format!("{e:?}")))
    }

    /// The underlying circuit verifier (the merge layer takes it as a child authority).
    pub fn circuit_verifier(&self) -> &CircuitVerifier<AggConfig> {
        &self.0
    }

    pub fn from_circuit_verifier(v: CircuitVerifier<AggConfig>) -> Self {
        Self(v)
    }
}

/// A valid depth-`tree_depth` ballot proof for a random voter in a random tree (only the path
/// matters, so the siblings are random digests).
fn throwaway_ballot(tree_depth: usize) -> Result<Proof, AggregateError> {
    let secret = random_secret();
    let path = crate::tree::MerklePath {
        siblings: (0..tree_depth).map(|_| hash_leaf(&random_secret())).collect(),
        bits: vec![false; tree_depth],
    };
    let root = crate::tree::root_from_path(&hash_leaf(&secret), &path);
    let witness = Witness {
        secret,
        path,
        election_id: 0,
    };
    let pis = public_values(&root, &nullifier(&secret, 0), 0, 0);
    prove_eligibility(&witness, &pis).map_err(AggregateError::Prove)
}

pub fn serialize_agg(proof: &AggProof) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("aggregate proof serialization")
}

pub fn deserialize_agg(bytes: &[u8]) -> Option<AggProof> {
    postcard::from_bytes(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{compress, receipt_leaf};

    /// The in-circuit Poseidon2 gadget must agree with native `receipt_leaf` and `compress`.
    #[test]
    fn in_circuit_poseidon2_matches_native() {
        assert!(
            run_hash_circuit(2, 2).is_ok(),
            "in-circuit hash differs from native"
        );
        // Sanity: the check has teeth.
        assert!(run_hash_circuit(2, 1).is_err());
    }

    /// Circuit hashes `vote`, compares against the native hash of `expected_vote`.
    fn run_hash_circuit(vote: u32, expected_vote: u32) -> Result<(), String> {
        let nf = random_secret();
        let other = random_secret();

        let mut b = CircuitBuilder::<Challenge>::new();
        enable_circuit_ops(&mut b);
        let pi: Vec<ExprId> = (0..DIGEST * 2 + 1).map(|_| b.public_input()).collect();
        let base: Vec<ExprId> = pi.iter().map(|&t| base_value(&mut b, t).unwrap()).collect();
        let zero = b.define_const(Challenge::ZERO);
        let domain = b.define_const(Challenge::from_u32(DOMAIN_RECEIPT));
        let n = limbs(&mut b, &base[..DIGEST]).unwrap();
        let tail = limbs(&mut b, &[base[2 * DIGEST], domain, zero, zero]).unwrap();
        let leaf = perm_digest(&mut b, [n[0], n[1], tail[0], zero]).unwrap();
        let o = limbs(&mut b, &base[DIGEST..2 * DIGEST]).unwrap();
        let l = limbs(&mut b, &leaf).unwrap();
        let node = perm_digest(&mut b, [l[0], l[1], o[0], o[1]]).unwrap();
        let expected_leaf = receipt_leaf(&nf, expected_vote);
        let expected_node = compress(&expected_leaf, &other);
        for j in 0..DIGEST {
            let c = b.define_const(Challenge::from(expected_node[j]));
            b.connect(node[j], c);
            let c = b.define_const(Challenge::from(expected_leaf[j]));
            b.connect(leaf[j], c);
        }
        let circuit = b.build().unwrap();

        let mut inputs: Vec<Challenge> = nf
            .iter()
            .chain(&other)
            .map(|&x| Challenge::from(x))
            .collect();
        inputs.push(Challenge::from_u32(vote));
        let mut runner = circuit.runner();
        runner.set_public_inputs(&inputs).unwrap();
        runner.run().map(|_| ()).map_err(|e| format!("{e:?}"))
    }
}
