//! Runtime voter-tree depth: ballots prove and verify at every supported depth, the depth is
//! bound to the registrar signature, and proofs do not verify under another depth's AIR.

use std::panic::{AssertUnwindSafe, catch_unwind};

use voter_stark::air::{num_cols, public_values};
use voter_stark::ballot::{BallotBox, BallotError, cast_ballot};
use voter_stark::hash::nullifier;
use voter_stark::receipts::{Receipts, decode_path, encode_path, path_u32s, verify_receipt};
use voter_stark::registry::{Registrar, random_secret};
use voter_stark::stark::{deserialize, verify_eligibility_at};
use voter_stark::tree::{MAX_DEPTH, MIN_DEPTH, MerkleTree, depth_for_leaves, root_from_path};

const EID: u32 = 11;

#[test]
fn every_depth_registers_proves_and_verifies() {
    for depth in MIN_DEPTH..=MAX_DEPTH {
        let reg = Registrar::new();
        let (voters, tree, signed) = reg.register_with_depth(EID, depth);
        assert_eq!(voters.len(), 1 << depth);
        assert_eq!(tree.depth(), depth);
        assert_eq!(signed.depth(), depth);
        let mut bb = BallotBox::new(signed.clone(), &reg.verifying_key()).unwrap();
        // First and last voter: covers all-left and all-right paths.
        for v in [&voters[0], voters.last().unwrap()] {
            assert_eq!(root_from_path(&tree.leaf(v.index), &tree.path(v.index)), tree.root());
            let ballot = cast_ballot(v, &tree, &signed, 1).unwrap();
            assert_eq!(bb.submit(&ballot), Ok(()), "depth {depth} voter {}", v.index);
        }
    }
}

#[test]
fn proof_does_not_verify_under_another_depth() {
    let reg = Registrar::new();
    let (voters, tree, signed) = reg.register_with_depth(EID, 3);
    let v = &voters[5];
    let ballot = cast_ballot(v, &tree, &signed, 2).unwrap();
    let proof = deserialize(&ballot.proof).unwrap();
    let pis = public_values(&signed.root, &nullifier(&v.secret, EID), EID, 2);
    assert!(verify_eligibility_at(&proof, &pis, 3).is_ok());
    for other in [2, 4] {
        assert_ne!(num_cols(other), num_cols(3));
        let rejected = match catch_unwind(AssertUnwindSafe(|| {
            verify_eligibility_at(&proof, &pis, other)
        })) {
            Ok(r) => r.is_err(),
            Err(_) => true,
        };
        assert!(rejected, "depth-3 proof accepted as depth {other}");
    }
    assert!(verify_eligibility_at(&proof, &pis, MAX_DEPTH + 1).is_err());
    assert!(verify_eligibility_at(&proof, &pis, 0).is_err());
}

#[test]
fn depth_is_bound_to_registrar_signature() {
    let reg = Registrar::new();
    let (voters, tree, signed) = reg.register_with_depth(EID, 2);
    assert!(signed.verify(&reg.verifying_key()));
    let mut forged = signed.clone();
    forged.depth = 3;
    assert!(!forged.verify(&reg.verifying_key()));
    assert!(matches!(
        BallotBox::new(forged, &reg.verifying_key()),
        Err(BallotError::BadRootSignature)
    ));
    // The honest box at depth 2 accepts a depth-2 ballot.
    let mut bb = BallotBox::new(signed.clone(), &reg.verifying_key()).unwrap();
    let ballot = cast_ballot(&voters[3], &tree, &signed, 0).unwrap();
    assert_eq!(bb.submit(&ballot), Ok(()));
}

#[test]
fn receipt_paths_round_trip_at_every_depth() {
    for depth in MIN_DEPTH..=MAX_DEPTH {
        let entries: Vec<_> = (0..1usize << depth)
            .map(|i| (random_secret(), i as u32 % 3))
            .collect();
        let receipts = Receipts::new(&entries);
        assert_eq!(receipts.depth(), depth);
        for (i, (nf, vote)) in entries.iter().enumerate() {
            let enc = encode_path(&receipts.path(i));
            assert_eq!(enc.len(), path_u32s(depth));
            let path = decode_path(&enc).expect("decodes");
            assert!(verify_receipt(nf, *vote, &path, &receipts.root()));
            assert!(!verify_receipt(nf, (*vote + 1) % 3, &path, &receipts.root()));
        }
    }
    assert!(decode_path(&[]).is_none());
    assert!(decode_path(&vec![0; path_u32s(MAX_DEPTH + 1)]).is_none());
    assert!(decode_path(&vec![0; path_u32s(2) + 1]).is_none());
}

#[test]
fn unsupported_leaf_counts_rejected() {
    assert_eq!(depth_for_leaves(8), Some(3));
    for n in [0, 1, 3, 7, 12, 1 << (MAX_DEPTH + 1)] {
        assert_eq!(depth_for_leaves(n), None, "{n} leaves");
    }
    let leaves = vec![random_secret(); 6];
    assert!(catch_unwind(|| MerkleTree::new(&leaves)).is_err());
}
