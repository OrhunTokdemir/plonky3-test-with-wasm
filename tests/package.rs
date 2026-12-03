//! Voter side: a device must refuse to prove unless the election package comes from the registrar.

use voter_stark::package::{PackageError, check_election_package, encode_key, prove_with_package};
use voter_stark::registry::Registrar;
use voter_stark::stark::verify_eligibility_at;
use voter_stark::air::public_values;

const EID: u32 = 7;

#[test]
fn honest_package_proves_against_signed_root() {
    let reg = Registrar::new();
    let (voters, tree, signed) = reg.register_with_depth(EID, 2);
    let key = encode_key(&reg.verifying_key());
    let sig = signed.signature.encode().to_vec();
    let v = &voters[1];
    let (nf, proof) = prove_with_package(EID, 2, &signed.root, &sig, &key, &v.secret, &tree.path(1), 2).unwrap();
    verify_eligibility_at(&proof, &public_values(&signed.root, &nf, EID, 2), 2).unwrap();
}

#[test]
fn hostile_packages_are_refused() {
    let reg = Registrar::new();
    let (voters, tree, signed) = reg.register_with_depth(EID, 2);
    let key = encode_key(&reg.verifying_key());
    let sig = signed.signature.encode().to_vec();
    let (s0, p0) = (voters[0].secret, tree.path(0));
    let check = |eid, depth, root: &_, sig: &[u8], key: &[u8], secret: &_, path: &_| {
        check_election_package(eid, depth, root, sig, key, secret, path).map(|_| ())
    };
    assert_eq!(check(EID, 2, &signed.root, &sig, &key, &s0, &p0), Ok(()));

    let mut root = signed.root;
    root[3] += voter_stark::hash::F::new(1);
    assert_eq!(check(EID, 2, &root, &sig, &key, &s0, &p0), Err(PackageError::BadRootSignature));
    assert_eq!(check(EID + 1, 2, &signed.root, &sig, &key, &s0, &p0), Err(PackageError::BadRootSignature));
    assert_eq!(check(EID, 3, &signed.root, &sig, &key, &s0, &p0), Err(PackageError::BadRootSignature));
    let too_deep = voter_stark::tree::MAX_DEPTH as u32 + 1;
    assert_eq!(check(EID, too_deep, &signed.root, &sig, &key, &s0, &p0), Err(PackageError::UnsupportedDepth));

    let mut flipped = sig.clone();
    flipped[100] ^= 1;
    assert!(check(EID, 2, &signed.root, &flipped, &key, &s0, &p0).is_err());
    assert_eq!(check(EID, 2, &signed.root, &sig[..sig.len() / 2], &key, &s0, &p0), Err(PackageError::MalformedSignature));
    assert_eq!(check(EID, 2, &signed.root, &sig, &key[..100], &s0, &p0), Err(PackageError::MalformedKey));

    // Another registrar's genuine signed root, claimed with our key / with their own key.
    let other = Registrar::new();
    let (_, _, osigned) = other.register_with_depth(EID, 2);
    let osig = osigned.signature.encode().to_vec();
    assert_eq!(check(EID, 2, &osigned.root, &osig, &key, &s0, &p0), Err(PackageError::BadRootSignature));
    // With their own key the signature is fine, but our voter is not in their list
    // (the fingerprint check against the published key is the web worker's job).
    let okey = encode_key(&other.verifying_key());
    assert_eq!(check(EID, 2, &osigned.root, &osig, &okey, &s0, &p0), Err(PackageError::NotInVoterList));

    // Genuine root, wrong path / someone else's secret.
    assert_eq!(check(EID, 2, &signed.root, &sig, &key, &s0, &tree.path(1)), Err(PackageError::NotInVoterList));
    assert_eq!(check(EID, 2, &signed.root, &sig, &key, &voters[2].secret, &p0), Err(PackageError::NotInVoterList));

    // And proving refuses before any work.
    let Err(err) = prove_with_package(EID, 2, &root, &sig, &key, &s0, &p0, 0) else { panic!("proved with a forged root") };
    assert!(err.starts_with("refused: BadRootSignature"), "{err}");
}
