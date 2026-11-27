//! Receipt tree: lets each voter check their own ballot against an aggregate proof.
//!
//! The aggregate proof publishes `receipt_root`, the root of a Merkle tree (same depth as the voter
//! tree, one leaf per aggregated ballot) whose leaf `i`
//! is `receipt_leaf(nullifier_i, vote_i)` (in ballot order). The aggregator hands each voter
//! the authentication path for their leaf. The voter recomputes the leaf from their own
//! nullifier and vote, so they learn nothing about other ballots beyond sibling hashes.

use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::hash::{DIGEST, Digest, F, receipt_leaf};
use crate::tree::{DEPTH, MerklePath, MerkleTree, depth_supported, root_from_path};

/// Flat `u32` length of an encoded [`MerklePath`] of `depth` levels: siblings then direction bits.
pub const fn path_u32s(depth: usize) -> usize {
    depth * (DIGEST + 1)
}

/// Encoded path length at the default depth.
pub const PATH_U32S: usize = path_u32s(DEPTH);

pub struct Receipts {
    entries: Vec<(Digest, u32)>,
    tree: MerkleTree,
}

impl Receipts {
    /// `entries[i] = (nullifier, vote)` of the `i`-th aggregated ballot. Panics unless the count
    /// is `2^depth` for a supported depth.
    pub fn new(entries: &[(Digest, u32)]) -> Self {
        let leaves: Vec<Digest> = entries
            .iter()
            .map(|(nf, vote)| receipt_leaf(nf, *vote))
            .collect();
        Self {
            entries: entries.to_vec(),
            tree: MerkleTree::new(&leaves),
        }
    }

    pub fn depth(&self) -> usize {
        self.tree.depth()
    }

    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    pub fn index_of(&self, nullifier: &Digest) -> Option<usize> {
        self.entries.iter().position(|(nf, _)| nf == nullifier)
    }

    pub fn path(&self, index: usize) -> MerklePath {
        self.tree.path(index)
    }
}

/// Voter side: is `(nullifier, vote)` committed under `receipt_root`?
pub fn verify_receipt(
    nullifier: &Digest,
    vote: u32,
    path: &MerklePath,
    receipt_root: &Digest,
) -> bool {
    root_from_path(&receipt_leaf(nullifier, vote), path) == *receipt_root
}

pub fn encode_path(path: &MerklePath) -> Vec<u32> {
    let mut out: Vec<u32> = path
        .siblings
        .iter()
        .flat_map(|s| s.map(|x| x.as_canonical_u32()))
        .collect();
    out.extend(path.bits.iter().map(|&b| u32::from(b)));
    out
}

/// Decode a path; its depth follows from the length. Rejects lengths that are not
/// `path_u32s(depth)` for a supported depth, non-canonical field elements and non-boolean bits.
pub fn decode_path(v: &[u32]) -> Option<MerklePath> {
    let depth = v.len() / (DIGEST + 1);
    if v.len() != path_u32s(depth)
        || !depth_supported(depth)
        || v.iter().any(|&x| x >= F::ORDER_U32)
    {
        return None;
    }
    let (sib, bits) = v.split_at(depth * DIGEST);
    if bits.iter().any(|&b| b > 1) {
        return None;
    }
    Some(MerklePath {
        siblings: sib
            .chunks_exact(DIGEST)
            .map(|c| core::array::from_fn(|j| F::from_u32(c[j])))
            .collect(),
        bits: bits.iter().map(|&b| b == 1).collect(),
    })
}
