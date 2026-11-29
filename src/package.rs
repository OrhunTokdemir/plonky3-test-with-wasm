//! Voter side: check that an election package really comes from the registrar *before* proving.
//!
//! A voter receives an "election package" over a channel that may be hostile:
//! `(election_id, depth, root, root signature, registrar public key)` plus their own secret and
//! Merkle path. The registrar's key fingerprint and the election id are published on a channel the
//! voter trusts (e.g. the official election website); comparing those is the caller's job
//! (the web worker does it with SHA-256). This module does the cryptographic part:
//!
//! 1. the ML-DSA-65 signature over `(election_id, depth, root)` verifies with the given key, and
//! 2. `H(secret)` plus the voter's path recomputes exactly the signed root.
//!
//! Only then [`prove_with_package`] builds a ballot, whose public root is the signed root.

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use p3_field::PrimeField32;

use crate::air::{Witness, public_values};
use crate::hash::{Digest, hash_leaf, nullifier};
use crate::registry::SignedRoot;
use crate::stark::{Proof, prove_eligibility};
use crate::tree::{MerklePath, depth_supported, root_from_path};

/// Why a voter device refuses to prove with a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageError {
    /// The registrar key is not a 1952-byte ML-DSA-65 verifying key.
    MalformedKey,
    /// The signature is not a valid ML-DSA-65 signature encoding.
    MalformedSignature,
    /// The claimed tree depth is outside `MIN_DEPTH..=MAX_DEPTH`.
    UnsupportedDepth,
    /// The signature does not match `(election_id, depth, root)` under this key.
    BadRootSignature,
    /// The voter's leaf and path do not lead to the signed root.
    NotInVoterList,
}

/// Encoded ML-DSA-65 verifying key (1952 bytes): what the registrar publishes.
pub fn encode_key(vk: &VerifyingKey<MlDsa65>) -> Vec<u8> {
    vk.encode().to_vec()
}

/// Decode a published registrar key; `None` if the length is wrong.
pub fn decode_key(bytes: &[u8]) -> Option<VerifyingKey<MlDsa65>> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).ok()?;
    Some(VerifyingKey::<MlDsa65>::decode(&enc))
}

/// Checks 1 and 2 above. Returns the verified [`SignedRoot`].
pub fn check_election_package(
    election_id: u32,
    depth: u32,
    root: &Digest,
    signature: &[u8],
    registrar_key: &[u8],
    secret: &Digest,
    path: &MerklePath,
) -> Result<SignedRoot, PackageError> {
    let vk = decode_key(registrar_key).ok_or(PackageError::MalformedKey)?;
    let signature =
        Signature::<MlDsa65>::try_from(signature).map_err(|_| PackageError::MalformedSignature)?;
    if !depth_supported(depth as usize) {
        return Err(PackageError::UnsupportedDepth);
    }
    let signed = SignedRoot {
        election_id,
        depth,
        root: *root,
        signature,
    };
    if !signed.verify(&vk) {
        return Err(PackageError::BadRootSignature);
    }
    if path.depth() != depth as usize
        || path.bits.len() != path.siblings.len()
        || root_from_path(&hash_leaf(secret), path) != *root
    {
        return Err(PackageError::NotInVoterList);
    }
    Ok(signed)
}

/// Check the package, then prove a ballot against the signed root.
/// Returns the nullifier and the proof.
#[allow(clippy::too_many_arguments)]
pub fn prove_with_package(
    election_id: u32,
    depth: u32,
    root: &Digest,
    signature: &[u8],
    registrar_key: &[u8],
    secret: &Digest,
    path: &MerklePath,
    vote: u32,
) -> Result<(Digest, Proof), String> {
    let signed = check_election_package(
        election_id,
        depth,
        root,
        signature,
        registrar_key,
        secret,
        path,
    )
    .map_err(|e| format!("refused: {e:?}"))?;
    let nf = nullifier(secret, election_id);
    let witness = Witness {
        secret: *secret,
        path: path.clone(),
        election_id,
    };
    let pis = public_values(&signed.root, &nf, election_id, vote);
    let proof = prove_eligibility(&witness, &pis)?;
    Ok((nf, proof))
}

/// Canonical u32 form of a digest (for JSON/JS callers).
pub fn digest_u32s(d: &Digest) -> Vec<u32> {
    d.map(|x| x.as_canonical_u32()).to_vec()
}
