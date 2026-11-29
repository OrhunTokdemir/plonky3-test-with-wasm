//! Registrar: builds the voter tree and signs `(election_id, root)` with ML-DSA-65 (FIPS 204).

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{Generate, MlDsa65, Signature, SigningKey, VerifyingKey};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::hash::{DIGEST, Digest, F, hash_leaf};
use crate::tree::{DEFAULT_DEPTH, MerkleTree, depth_supported};

const ROOT_DOMAIN: &[u8] = b"voter-stark/signed-root/v2";

#[derive(Clone)]
pub struct SignedRoot {
    pub election_id: u32,
    /// Voter-tree depth: selects the `VoterAir` every ballot is verified against.
    pub depth: u32,
    pub root: Digest,
    pub signature: Signature<MlDsa65>,
}

fn root_message(election_id: u32, depth: u32, root: &Digest) -> Vec<u8> {
    let mut m = ROOT_DOMAIN.to_vec();
    m.extend_from_slice(&election_id.to_le_bytes());
    m.extend_from_slice(&depth.to_le_bytes());
    for x in root {
        m.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    m
}

impl SignedRoot {
    /// Signature valid over `(election_id, depth, root)` and the depth is supported.
    pub fn verify(&self, vk: &VerifyingKey<MlDsa65>) -> bool {
        depth_supported(self.depth as usize)
            && vk
                .verify(
                    &root_message(self.election_id, self.depth, &self.root),
                    &self.signature,
                )
                .is_ok()
    }

    pub fn depth(&self) -> usize {
        self.depth as usize
    }
}

/// A voter's private credential.
#[derive(Clone)]
pub struct Voter {
    pub index: usize,
    pub secret: Digest,
}

/// Uniformly random secret of 8 BabyBear elements (~248 bits).
pub fn random_secret() -> Digest {
    core::array::from_fn(|_| loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("OS randomness unavailable");
        let x = u32::from_le_bytes(b) & 0x7fff_ffff;
        if x < F::ORDER_U32 {
            break F::from_u32(x);
        }
    })
}

pub struct Registrar {
    signing_key: SigningKey<MlDsa65>,
}

impl Registrar {
    pub fn new() -> Self {
        Self {
            signing_key: SigningKey::<MlDsa65>::generate(),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey<MlDsa65> {
        self.signing_key.verifying_key()
    }

    /// Sign an arbitrary `(election_id, depth, root)`. Used to stage attacks (a rogue registrar
    /// signing its own voter list); honest registration goes through `register_with_depth`.
    pub fn sign_root(&self, election_id: u32, depth: usize, root: Digest) -> SignedRoot {
        let depth = depth as u32;
        SignedRoot {
            election_id,
            depth,
            root,
            signature: self.signing_key.sign(&root_message(election_id, depth, &root)),
        }
    }

    /// Register `2^DEFAULT_DEPTH` voters. See [`Registrar::register_with_depth`].
    pub fn register(&self, election_id: u32) -> (Vec<Voter>, MerkleTree, SignedRoot) {
        self.register_with_depth(election_id, DEFAULT_DEPTH)
    }

    /// Register `2^depth` voters: each gets a secret, the tree stores only `H(secret)`.
    /// The registrar signs `(election_id, depth, root)`. Panics on an unsupported depth.
    pub fn register_with_depth(
        &self,
        election_id: u32,
        depth: usize,
    ) -> (Vec<Voter>, MerkleTree, SignedRoot) {
        assert!(depth_supported(depth), "unsupported tree depth {depth}");
        let voters: Vec<Voter> = (0..1usize << depth)
            .map(|index| Voter {
                index,
                secret: random_secret(),
            })
            .collect();
        let leaves: Vec<Digest> = voters.iter().map(|v| hash_leaf(&v.secret)).collect();
        let tree = MerkleTree::new(&leaves);
        let root = tree.root();
        let depth = depth as u32;
        let signature = self.signing_key.sign(&root_message(election_id, depth, &root));
        let signed = SignedRoot {
            election_id,
            depth,
            root,
            signature,
        };
        (voters, tree, signed)
    }
}

impl Default for Registrar {
    fn default() -> Self {
        Self::new()
    }
}

pub fn digest_hex(d: &Digest) -> String {
    d.iter()
        .take(DIGEST / 2)
        .map(|x| format!("{:08x}", x.as_canonical_u32()))
        .collect::<String>()
        + "…"
}
