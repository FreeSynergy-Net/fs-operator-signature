//! Pattern: Arrange-Act-Assert (the operator `openpgp-detached-sign` against the verify operator `openpgp-detached`: what one signs,
//! the other accepts, with the same fingerprint; the packet carries the purpose as a hashed, non-critical notation).

mod support;

use std::io::Cursor;

use fs_core_operators::Outcome;
use fs_operator_signature_openpgp::Code as VerifyCode;
use fs_operator_signature_sign::testkeys::{
    PURPOSE_NOTATION, ed25519_primary, ed25519_with_subkey, fingerprint, rsa,
};
use pgp::composed::{Deserializable, DetachedSignature};
use pgp::packet::{SignatureType, SignatureVersion, SubpacketData};
use pgp::types::KeyDetails;
use support::{DATA, DAY, NOW, claim, signed, verified};

#[test]
fn a_subkey_signature_verifies_with_the_same_primary_fingerprint() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let signature = signed(&claim(&key, None));
    assert_eq!(signature.fingerprint(), fingerprint(&key));
    let Outcome::Yes(found) = verified(&key, DATA, &signature, "package") else {
        panic!("the verify operator refused")
    };
    assert_eq!(found.0, signature.fingerprint());
}

#[test]
fn a_primary_key_flagged_for_signing_signs_when_there_is_no_subkey() {
    let key = ed25519_primary(*NOW - DAY);
    let signature = signed(&claim(&key, None));
    let Outcome::Yes(found) = verified(&key, DATA, &signature, "package") else {
        panic!("the verify operator refused")
    };
    assert_eq!(found.0, fingerprint(&key));
}

#[test]
fn tampered_data_and_another_purpose_fail_the_verify() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let signature = signed(&claim(&key, None));
    let refused = |outcome: Outcome<_>| match outcome {
        Outcome::No(refusal) => refusal.code,
        other => panic!("not a no: {other:?}"),
    };
    assert_eq!(
        refused(verified(&key, b"other bytes", &signature, "package")),
        VerifyCode::SignatureInvalid.as_str()
    );
    assert_eq!(
        refused(verified(&key, DATA, &signature, "catalog")),
        VerifyCode::PurposeMismatch.as_str()
    );
}

#[test]
fn the_packet_carries_the_purpose_hashed_and_not_critical_the_time_and_the_issuer() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let signature = signed(&claim(&key, None));
    assert!(
        signature
            .armored()
            .starts_with("-----BEGIN PGP SIGNATURE-----")
    );
    let (parsed, _) =
        DetachedSignature::from_armor_single(Cursor::new(signature.armored())).unwrap();
    let packet = &parsed.signature;
    assert_eq!(packet.version(), SignatureVersion::V4);
    assert_eq!(packet.typ(), Some(SignatureType::Binary));
    assert_eq!(
        packet.created().map(pgp::types::Timestamp::as_secs),
        Some(*NOW)
    );
    let subkey = key.secret_subkeys[0].key.fingerprint();
    assert_eq!(packet.issuer_fingerprint(), vec![&subkey]);
    let config = packet.config().unwrap();
    let notations: Vec<_> = config
        .hashed_subpackets
        .iter()
        .filter_map(|p| match &p.data {
            SubpacketData::Notation(n) => Some((p.is_critical, n)),
            _ => None,
        })
        .collect();
    assert_eq!(notations.len(), 1);
    let (critical, notation) = notations[0];
    assert!(!critical, "the purpose notation must not be critical");
    assert!(notation.readable);
    let shown = format!(
        "{}={}",
        String::from_utf8_lossy(&notation.name),
        String::from_utf8_lossy(&notation.value)
    );
    assert_eq!(shown, format!("{PURPOSE_NOTATION}=package"));
    let unhashed_notation = config
        .unhashed_subpackets
        .iter()
        .any(|p| matches!(p.data, SubpacketData::Notation(_)));
    assert!(
        !unhashed_notation,
        "nothing is written into the unhashed area but the key id"
    );
}

#[test]
fn signing_twice_gives_identical_bytes() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    assert_eq!(signed(&claim(&key, None)), signed(&claim(&key, None)));
    let mut later = claim(&key, None);
    later.at += 1;
    assert_ne!(
        signed(&later),
        signed(&claim(&key, None)),
        "the time is the claim's"
    );
}

#[test]
fn an_rsa_3072_key_signs_deterministically_and_verifies() {
    let key = rsa(3072, *NOW - DAY);
    let signature = signed(&claim(&key, None));
    assert_eq!(signature, signed(&claim(&key, None)));
    let Outcome::Yes(found) = verified(&key, DATA, &signature, "package") else {
        panic!("the verify operator refused")
    };
    assert_eq!(found.0, fingerprint(&key));
}
