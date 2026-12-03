//! Poseidon2 Merkle tree of voter commitments, with a runtime depth in `MIN_DEPTH..=MAX_DEPTH`.
//!
//! The depth is chosen per election (e.g. from the web GUI) and signed by the registrar together
//! with the root (`registry::SignedRoot`), so every verifier knows which `VoterAir` to use.

use crate::hash::{Digest, compress};

/// Depth used when none is given (8 voters).
pub const DEFAULT_DEPTH: usize = 3;
/// Smallest supported depth (2 voters).
pub const MIN_DEPTH: usize = 1;
/// Largest supported depth (65,536 voters). Depths above [`RECOMMENDED_MAX_DEPTH`] are
/// experimental: the tree and the ballot proofs stay cheap, but the web app warns first.
/// The ballot AIR fits up to `TRACE_ROWS - 2` levels (`air.rs`).
pub const MAX_DEPTH: usize = 16;
/// Largest depth the web app offers without an "experimental" warning (1,024 voters).
pub const RECOMMENDED_MAX_DEPTH: usize = 10;
/// Most ballots in one aggregation: `2^MAX_TURNOUT_DEPTH` (whatever the tree depth).
pub const MAX_TURNOUT_DEPTH: usize = 10;
/// Largest aggregation group, `2^MAX_GROUP_DEPTH` ballots per group proof. Group proving
/// memory grows roughly linearly with the group size (~9.4 GB for 32 ballots).
pub const MAX_GROUP_DEPTH: usize = 5;

/// Default depth, kept for callers that use the fixed-size API.
pub const DEPTH: usize = DEFAULT_DEPTH;
/// Number of leaves at the default depth.
pub const NUM_LEAVES: usize = 1 << DEPTH;

/// Is `depth` a supported tree depth?
pub fn depth_supported(depth: usize) -> bool {
    (MIN_DEPTH..=MAX_DEPTH).contains(&depth)
}

/// `Some(depth)` if `n` is `2^depth` for a supported depth.
pub fn depth_for_leaves(n: usize) -> Option<usize> {
    if !n.is_power_of_two() {
        return None;
    }
    let depth = n.trailing_zeros() as usize;
    depth_supported(depth).then_some(depth)
}

/// Authentication path for one leaf, ordered from the leaf level up. Its length is the depth.
#[derive(Clone, Debug)]
pub struct MerklePath {
    pub siblings: Vec<Digest>,
    /// `bits[k] == true` means the running node is the *right* child at level `k`.
    pub bits: Vec<bool>,
}

impl MerklePath {
    pub fn depth(&self) -> usize {
        self.siblings.len()
    }
}

pub struct MerkleTree {
    /// `levels[0]` are the leaves, `levels[depth]` holds only the root.
    levels: Vec<Vec<Digest>>,
}

impl MerkleTree {
    /// Panics unless `leaves.len()` is `2^depth` for a supported depth.
    pub fn new(leaves: &[Digest]) -> Self {
        let depth = depth_for_leaves(leaves.len())
            .unwrap_or_else(|| panic!("unsupported number of leaves: {}", leaves.len()));
        let mut levels = vec![leaves.to_vec()];
        for _ in 0..depth {
            let prev = levels.last().unwrap();
            let next = prev.chunks(2).map(|p| compress(&p[0], &p[1])).collect();
            levels.push(next);
        }
        Self { levels }
    }

    pub fn depth(&self) -> usize {
        self.levels.len() - 1
    }

    pub fn num_leaves(&self) -> usize {
        self.levels[0].len()
    }

    pub fn root(&self) -> Digest {
        self.levels[self.depth()][0]
    }

    pub fn leaf(&self, index: usize) -> Digest {
        self.levels[0][index]
    }

    pub fn path(&self, index: usize) -> MerklePath {
        assert!(index < self.num_leaves());
        let depth = self.depth();
        let mut siblings = Vec::with_capacity(depth);
        let mut bits = Vec::with_capacity(depth);
        for k in 0..depth {
            let i = index >> k;
            siblings.push(self.levels[k][i ^ 1]);
            bits.push(i & 1 == 1);
        }
        MerklePath { siblings, bits }
    }
}

/// Recompute the root from a leaf and its path (native reference for the AIR).
/// Returns a value no honest tree produces if `siblings` and `bits` differ in length.
pub fn root_from_path(leaf: &Digest, path: &MerklePath) -> Digest {
    let mut node = *leaf;
    for (sib, &bit) in path.siblings.iter().zip(&path.bits) {
        node = if bit {
            compress(sib, &node)
        } else {
            compress(&node, sib)
        };
    }
    node
}
