//! wasm-bindgen wrapper around `voter_stark` for in-browser benchmarking.
//!
//! `Election` is the registrar + ballot box (lives in one coordinator worker).
//! `prove_ballot_signed` is stateless so any number of workers can prove in parallel. It is the
//! voter's device: it first checks that the election package (root, signature, registrar key,
//! own path) really comes from the registrar, and refuses to prove otherwise.
//! Timing is done in JS with `performance.now()`; `std::time::Instant` panics on wasm32.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use voter_stark::air::{NUM_CANDIDATES, Witness, public_values};
use voter_stark::ballot::{Ballot, BallotBox};
use voter_stark::hash::{DIGEST, Digest, F, hash_leaf, nullifier};
use voter_stark::package::{check_election_package as check_package, encode_key, prove_with_package};
use voter_stark::receipts::{decode_path, encode_path, verify_receipt_in};
use voter_stark::registry::{Registrar, SignedRoot, Voter};
use voter_stark::stark::{deserialize, prove_eligibility, serialize, verify_eligibility_at};
use voter_stark::tree::{
    DEFAULT_DEPTH, MAX_DEPTH, MAX_GROUP_DEPTH, MAX_TURNOUT_DEPTH, MIN_DEPTH, MerkleTree,
    RECOMMENDED_MAX_DEPTH, depth_supported,
};
use wasm_bindgen::prelude::*;

const ELECTION_ID: u32 = 2026;

#[wasm_bindgen]
pub struct Election {
    voters: Vec<Voter>,
    tree: MerkleTree,
    signed: SignedRoot,
    registrar_key: Vec<u8>,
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
        let (voters, tree, signed) = registrar.register_with_depth(ELECTION_ID, depth);
        let ballot_box = BallotBox::new(signed.clone(), &registrar.verifying_key())
            .map_err(|e| JsError::new(&format!("{e:?}")))?;
        Ok(Election {
            voters,
            tree,
            signed,
            registrar_key: encode_key(&registrar.verifying_key()),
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

    /// The registrar's ML-DSA-65 public key (1952 bytes). Public: voters compare its fingerprint
    /// with the one the registrar publishes.
    pub fn registrar_key(&self) -> Vec<u8> {
        self.registrar_key.clone()
    }

    /// Voter `index`'s Merkle path, `encode_path` format (`9 * depth` u32s). Handed to that voter.
    pub fn path(&self, index: usize) -> Result<Vec<u32>, JsError> {
        if index >= self.tree.num_leaves() {
            return Err(JsError::new("voter index out of range"));
        }
        Ok(encode_path(&self.tree.path(index)))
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

/// Voter side: is my `(nullifier, vote)` in group `group` of the native aggregate, and do the
/// published group receipt roots (`group_roots`, flattened `g x 8`) fold to the proven receipt
/// `commitment`?
#[wasm_bindgen]
pub fn verify_receipt(
    nullifier: &[u32],
    vote: u32,
    path: &[u32],
    group: u32,
    group_roots: &[u32],
    commitment: &[u32],
) -> Result<bool, JsError> {
    let path = decode_path(path).ok_or_else(|| JsError::new("bad receipt path"))?;
    if group_roots.is_empty() || group_roots.len() % DIGEST != 0 {
        return Err(JsError::new("group roots must be g x 8 u32s"));
    }
    let roots: Vec<Digest> = group_roots
        .chunks(DIGEST)
        .map(to_digest)
        .collect::<Result<_, _>>()?;
    Ok(verify_receipt_in(
        &to_digest(nullifier)?,
        vote,
        &path,
        group as usize,
        &roots,
        &to_digest(commitment)?,
    ))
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

/// Voter device: does this election package really come from the registrar, and is my own
/// registration in its signed voter list? Returns `Ok(())` or `Err(<reason>)` as text, never throws
/// on bad data (so a hostile package is a clean refusal). Comparing the key fingerprint and the
/// election id with the published ones is done by the caller.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn check_election_package(
    election_id: u32,
    depth: u32,
    root: &[u32],
    signature: &[u8],
    registrar_key: &[u8],
    secret: &[u32],
    path: &[u32],
) -> String {
    let (Ok(root), Ok(secret)) = (to_digest(root), to_digest(secret)) else {
        return "Err(NonCanonical)".into();
    };
    let Some(path) = decode_path(path) else {
        return "Err(NotInVoterList)".into();
    };
    match check_package(election_id, depth, &root, signature, registrar_key, &secret, &path) {
        Ok(_) => "Ok(())".into(),
        Err(e) => format!("Err({e:?})"),
    }
}

/// Voter device: check the election package (see `check_election_package`), then prove a ballot
/// whose public root is the registrar's signed root. Throws `refused: Err(..)` on a bad package.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn prove_ballot_signed(
    election_id: u32,
    depth: u32,
    root: &[u32],
    signature: &[u8],
    registrar_key: &[u8],
    secret: &[u32],
    path: &[u32],
    vote: u32,
) -> Result<ProvedBallot, JsError> {
    let root = to_digest(root)?;
    let secret = to_digest(secret)?;
    let path = decode_path(path).ok_or_else(|| JsError::new("refused: Err(NotInVoterList)"))?;
    let (nf, proof) =
        prove_with_package(election_id, depth, &root, signature, registrar_key, &secret, &path, vote)
            .map_err(|e| JsError::new(&e))?;
    Ok(ProvedBallot {
        nullifier: nf.map(|x| x.as_canonical_u32()).to_vec(),
        proof: serialize(&proof),
    })
}

/// A complete election package signed by a *new, rogue* registrar over a voter list built from
/// `leaves` (flattened `2^depth x 8`). Security tests only: an attacker who copies a real voter's
/// public leaf into their own list can produce a package whose signature and membership checks
/// pass; only comparing the key fingerprint with the published one catches it.
#[wasm_bindgen]
pub struct RoguePackage {
    root: Vec<u32>,
    signature: Vec<u8>,
    key: Vec<u8>,
    path: Vec<u32>,
}

#[wasm_bindgen]
impl RoguePackage {
    #[wasm_bindgen(getter)]
    pub fn root(&self) -> Vec<u32> {
        self.root.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn signature(&self) -> Vec<u8> {
        self.signature.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.key.clone()
    }
    /// The target voter's path in the rogue list (`9·depth` u32s).
    #[wasm_bindgen(getter)]
    pub fn path(&self) -> Vec<u32> {
        self.path.clone()
    }
}

#[wasm_bindgen]
pub fn rogue_package(leaves: &[u32], election_id: u32, depth: u32, voter: usize) -> Result<RoguePackage, JsError> {
    let d = checked_depth(depth)?;
    if leaves.len() != (DIGEST << d) || voter >= 1 << d {
        return Err(JsError::new("leaves must be 2^depth x 8 u32s, voter < 2^depth"));
    }
    let leaves: Vec<Digest> = leaves.chunks(DIGEST).map(to_digest).collect::<Result<_, _>>()?;
    let tree = MerkleTree::new(&leaves);
    let rogue = Registrar::new();
    let signed = rogue.sign_root(election_id, d, tree.root());
    Ok(RoguePackage {
        root: signed.root.map(|x| x.as_canonical_u32()).to_vec(),
        signature: signed.signature.encode().to_vec(),
        key: encode_key(&rogue.verifying_key()),
        path: encode_path(&tree.path(voter)),
    })
}

/// Demo shortcut (not used by the web app any more): rebuild the depth-`depth` tree from *all*
/// secrets and prove eligibility for voter `index` without checking any signature.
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

/// Largest depth offered without the "experimental" warning.
#[wasm_bindgen]
pub fn recommended_max_depth() -> u32 {
    RECOMMENDED_MAX_DEPTH as u32
}

/// At most `2^max_turnout_depth()` ballots per aggregation.
#[wasm_bindgen]
pub fn max_turnout_depth() -> u32 {
    MAX_TURNOUT_DEPTH as u32
}

/// Largest aggregation group: `2^max_group_depth()` ballots per group proof.
#[wasm_bindgen]
pub fn max_group_depth() -> u32 {
    MAX_GROUP_DEPTH as u32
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
