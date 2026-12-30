//! Pattern: Arrange-Act-Assert (the operator `openpgp-detached`: the fingerprint of the signer on a yes, a stable code on every no).

use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_openpgp::testkeys::{key, public, sign};
use fs_operator_signature_openpgp::{Code, KeyExpiry, NAME, OpenPgpSignature, SignatureClaim};

const DATA: &[u8] = b"the bytes of a package";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claim(key_text: &str, signature: Option<Vec<u8>>, purpose: Option<&str>) -> SignatureClaim {
    SignatureClaim {
        data: DATA.to_vec(),
        signature,
        keys: vec![key_text.to_owned()],
        at: now(),
        purpose: purpose.map(str::to_owned),
        key_expiry: KeyExpiry::AtSigning,
    }
}

fn code(outcome: &Outcome<fs_operator_signature_openpgp::Fingerprint>) -> String {
    match outcome {
        Outcome::No(refusal) => {
            assert_eq!(refusal.by, NAME);
            refusal.code.clone()
        }
        other => panic!("not a no: {other:?}"),
    }
}

#[test]
fn a_good_signature_gives_the_fingerprint_of_the_signer() {
    let k = key("signer");
    let c = claim(&public(&k), Some(sign(&k, DATA, &[])), None);
    let Outcome::Yes(fingerprint) = OpenPgpSignature.decide(&c) else {
        panic!("not a yes")
    };
    assert_eq!(
        fingerprint.0.len(),
        64,
        "a V6 fingerprint: {}",
        fingerprint.0
    );
    assert_eq!(fingerprint.0, fingerprint.0.to_uppercase());
}

#[test]
fn no_signature_is_signature_missing() {
    let k = key("signer");
    assert_eq!(
        code(&OpenPgpSignature.decide(&claim(&public(&k), None, None))),
        Code::SignatureMissing.as_str()
    );
}

#[test]
fn other_bytes_are_signature_invalid_and_another_key_is_key_unknown() {
    let (a, b) = (key("a"), key("b"));
    let signature = sign(&a, DATA, &[]);
    let mut changed = claim(&public(&a), Some(signature.clone()), None);
    changed.data = b"other bytes".to_vec();
    assert_eq!(
        code(&OpenPgpSignature.decide(&changed)),
        Code::SignatureInvalid.as_str()
    );
    let wrong_key = claim(&public(&b), Some(signature), None);
    assert_eq!(
        code(&OpenPgpSignature.decide(&wrong_key)),
        Code::KeyUnknown.as_str()
    );
}

#[test]
fn an_unreadable_key_set_is_key_unknown() {
    let k = key("signer");
    let c = claim("not a key", Some(sign(&k, DATA, &[])), None);
    assert_eq!(
        code(&OpenPgpSignature.decide(&c)),
        Code::KeyUnknown.as_str()
    );
}

#[test]
fn the_purpose_must_be_named_exactly_once_and_equal() {
    let k = key("signer");
    let ok = claim(
        &public(&k),
        Some(sign(&k, DATA, &["catalog"])),
        Some("catalog"),
    );
    assert!(matches!(OpenPgpSignature.decide(&ok), Outcome::Yes(_)));
    for (purposes, asked) in [
        (&["package"][..], "catalog"),
        (&[][..], "catalog"),
        (&["catalog", "package"][..], "catalog"),
    ] {
        let c = claim(&public(&k), Some(sign(&k, DATA, purposes)), Some(asked));
        assert_eq!(
            code(&OpenPgpSignature.decide(&c)),
            Code::PurposeMismatch.as_str(),
            "{purposes:?}"
        );
    }
}

#[test]
fn the_codes_are_the_closed_stable_set() {
    let all = [
        Code::SignatureMissing,
        Code::SignatureInvalid,
        Code::KeyUnknown,
        Code::NotASigningKey,
        Code::KeyRevoked,
        Code::KeyExpired,
        Code::SignatureExpired,
        Code::WeakAlgorithm,
        Code::WrongSignatureType,
        Code::BadTime,
        Code::PurposeMismatch,
        Code::ClaimTooLarge,
    ];
    let texts: Vec<&str> = all.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        texts,
        [
            "signature-missing",
            "signature-invalid",
            "key-unknown",
            "not-a-signing-key",
            "key-revoked",
            "key-expired",
            "signature-expired",
            "weak-algorithm",
            "wrong-signature-type",
            "bad-time",
            "purpose-mismatch",
            "claim-too-large"
        ]
    );
}

#[test]
fn an_oversize_claim_is_refused_before_anything_is_parsed() {
    use fs_operator_signature_openpgp::{MAX_ARMORED_KEY_BYTES, MAX_KEYS, MAX_SIGNATURE_BYTES};
    let k = key("signer");
    let fine = || claim(&public(&k), Some(sign(&k, DATA, &[])), None);
    let mut long_signature = fine();
    long_signature.signature = Some(vec![b'A'; MAX_SIGNATURE_BYTES + 1]);
    let mut many_keys = fine();
    many_keys.keys = vec![public(&k); MAX_KEYS + 1];
    let mut long_key = fine();
    long_key.keys = vec!["A".repeat(MAX_ARMORED_KEY_BYTES + 1)];
    for c in [long_signature, many_keys, long_key] {
        assert_eq!(
            code(&OpenPgpSignature.decide(&c)),
            Code::ClaimTooLarge.as_str()
        );
    }
}

#[test]
fn a_time_that_does_not_fit_the_clock_is_bad_time_not_a_panic() {
    let k = key("signer");
    let mut c = claim(&public(&k), Some(sign(&k, DATA, &[])), None);
    // times above the signed range of the clock never fit: bad-time, no panic
    for at in [u64::MAX, i64::MAX as u64 + 1] {
        c.at = at;
        let answer = std::panic::catch_unwind(|| OpenPgpSignature.decide(&c.clone()))
            .expect("decide must not panic");
        assert!(matches!(answer, Outcome::No(_)), "{at}");
    }
}
