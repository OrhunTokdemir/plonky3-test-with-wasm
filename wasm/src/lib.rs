//! wasm-bindgen wrapper around `voter_stark` for in-browser benchmarking.
//!
//! `Election` is the registrar + ballot box (lives in one coordinator worker).
//! `prove_ballot` is stateless so any number of workers can prove in parallel.
//! Timing is done in JS with `performance.now()`; `std::time::Instant` panics on wasm32.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use voter_stark::air::{NUM_CANDIDATES, Witness, public_values};
use voter_stark::ballot::{Ballot, BallotBox};
use voter_stark::hash::{DIGEST, Digest, F, hash_leaf, nullifier};
use voter_stark::receipts::{decode_path, verify_receipt as check_receipt};
use voter_stark::registry::{Registrar, SignedRoot, Voter};
use voter_stark::stark::{deserialize, prove_eligibility, serialize, verify_eligibility_at};
use voter_stark::tree::{DEFAULT_DEPTH, MAX_DEPTH, MIN_DEPTH, MerkleTree, depth_supported};
use wasm_bindgen::prelude::*;

const ELECTION_ID: u32 = 2026;

#[wasm_bindgen]
pub struct Election {
    voters: Vec<Voter>,
    signed: SignedRoot,
    ballot_box: BallotBox,
}

#[wasm_bindgen]
impl Election {
    /// ML-DSA-65 keygen, register `2^depth` voters, sign `(election_id, depth, root)`, open the
    /// ballot box. `depth` must be in `min_depth()..=max_depth()`.
    #[wasm_bindgen(constructor)]
    pub fn new(depth: u32) -> Result<Election, JsError> {
        let depth = checked_depth(depth)?;
        let registrar = Registrar::new();
        let (voters, _tree, signed) = registrar.register_with_depth(ELECTION_ID, depth);
        let ballot_box = BallotBox::new(signed.clone(), &registrar.verifying_key())
            .map_err(|e| JsError::new(&format!("{e:?}")))?;
        Ok(Election {
            voters,
            signed,
            ballot_box,
        })
    }

    /// All voter secrets, flattened (2^depth x DIGEST). Handed to prover workers.
    pub fn secrets(&self) -> Vec<u32> {
        self.voters
            .iter()
            .flat_map(|v| v.secret.map(|x| x.as_canonical_u32()))
            .collect()
    }

    /// Merkle leaves `H(secret)` of all voters, flattened (2^depth x DIGEST). Public data.
    pub fn leaves(&self) -> Vec<u32> {
        self.voters
            .iter()
            .flat_map(|v| hash_leaf(&v.secret).map(|x| x.as_canonical_u32()))
            .collect()
    }

    pub fn election_id(&self) -> u32 {
        self.signed.election_id
    }

    /// Voter-tree depth (signed together with the root).
    pub fn depth(&self) -> u32 {
        self.signed.depth
    }

    /// Registrar-signed eligibility root; the native aggregator needs it.
    pub fn root(&self) -> Vec<u32> {
        self.signed.root.map(|x| x.as_canonical_u32()).to_vec()
    }

    /// ML-DSA-65 encoded registrar signature over `(election_id, depth, root)`; the native aggregator
    /// embeds it in each saved ballot file so the file verifies on its own.
    pub fn root_signature(&self) -> Vec<u8> {
        self.signed.signature.encode().to_vec()
    }

    /// Verify and record a ballot. Returns `Ok(())` or the `BallotError` as text.
    pub fn submit(&mut self, nullifier: &[u32], vote: u32, proof: &[u8]) -> Result<String, JsError> {
        let ballot = Ballot {
            nullifier: to_digest(nullifier)?,
            vote,
            proof: proof.to_vec(),
        };
        Ok(format!("{:?}", self.ballot_box.submit(&ballot)))
    }

    /// The ballot box's checks except the spent-nullifier set: vote range, proof bytes and the
    /// STARK against this election's signed (root, election id, depth). Records nothing.
    /// Used by the attack UI so a voter who already voted does not mask the proof check.
    pub fn check_proof(&self, nullifier: &[u32], vote: u32, proof: &[u8]) -> Result<String, JsError> {
        let nf = to_digest(nullifier)?;
        if vote >= NUM_CANDIDATES {
            return Ok("Err(InvalidVote)".into());
        }
        let Some(proof) = deserialize(proof) else {
            return Ok("Err(MalformedProof)".into());
        };
        let pis = public_values(&self.signed.root, &nf, self.signed.election_id, vote);
        Ok(match verify_eligibility_at(&proof, &pis, self.signed.depth()) {
            Ok(()) => "Ok(())".into(),
            Err(e) => format!("Err(InvalidProof({e:?}))"),
        })
    }

    pub fn tally(&self) -> Vec<u32> {
        self.ballot_box.tally.to_vec()
    }
}

/// Voter side: is my `(nullifier, vote)` under the native aggregate's `receipt_root`?
#[wasm_bindgen]
pub fn verify_receipt(nullifier: &[u32], vote: u32, path: &[u32], receipt_root: &[u32]) -> Result<bool, JsError> {
    let path = decode_path(path).ok_or_else(|| JsError::new("bad receipt path"))?;
    Ok(check_receipt(&to_digest(nullifier)?, vote, &path, &to_digest(receipt_root)?))
}

#[wasm_bindgen]
pub struct ProvedBallot {
    nullifier: Vec<u32>,
    proof: Vec<u8>,
}

#[wasm_bindgen]
impl ProvedBallot {
    #[wasm_bindgen(getter)]
    pub fn nullifier(&self) -> Vec<u32> {
        self.nullifier.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn proof(&self) -> Vec<u8> {
        self.proof.clone()
    }
}

/// Voter side: rebuild the depth-`depth` tree from the secrets and prove eligibility for voter
/// `index`.
#[wasm_bindgen]
pub fn prove_ballot(
    secrets: &[u32],
    election_id: u32,
    depth: u32,
    index: usize,
    vote: u32,
) -> Result<ProvedBallot, JsError> {
    let n = 1usize << checked_depth(depth)?;
    if secrets.len() != n * DIGEST || index >= n {
        return Err(JsError::new("bad secrets length or voter index"));
    }
    let secrets: Vec<Digest> = secrets
        .chunks(DIGEST)
        .map(to_digest)
        .collect::<Result<_, _>>()?;
    let leaves: Vec<Digest> = secrets.iter().map(hash_leaf).collect();
    let tree = MerkleTree::new(&leaves);
    let secret = secrets[index];
    let nf = nullifier(&secret, election_id);
    let witness = Witness {
        secret,
        path: tree.path(index),
        election_id,
    };
    let pis = public_values(&tree.root(), &nf, election_id, vote);
    let proof = prove_eligibility(&witness, &pis).map_err(|e| JsError::new(&e))?;
    Ok(ProvedBallot {
        nullifier: nf.map(|x| x.as_canonical_u32()).to_vec(),
        proof: serialize(&proof),
    })
}

#[wasm_bindgen]
pub fn min_depth() -> u32 {
    MIN_DEPTH as u32
}

#[wasm_bindgen]
pub fn max_depth() -> u32 {
    MAX_DEPTH as u32
}

#[wasm_bindgen]
pub fn default_depth() -> u32 {
    DEFAULT_DEPTH as u32
}

fn checked_depth(depth: u32) -> Result<usize, JsError> {
    let d = depth as usize;
    if !depth_supported(d) {
        return Err(JsError::new(&format!(
            "tree depth must be in {MIN_DEPTH}..={MAX_DEPTH}, got {depth}"
        )));
    }
    Ok(d)
}

#[wasm_bindgen]
pub fn num_candidates() -> u32 {
    NUM_CANDIDATES
}

fn to_digest(v: &[u32]) -> Result<Digest, JsError> {
    let v: [u32; DIGEST] = v
        .try_into()
        .map_err(|_| JsError::new("digest must be 8 u32s"))?;
    if v.iter().any(|&x| x >= F::ORDER_U32) {
        return Err(JsError::new("non-canonical field element"));
    }
    Ok(v.map(F::from_u32))
}
