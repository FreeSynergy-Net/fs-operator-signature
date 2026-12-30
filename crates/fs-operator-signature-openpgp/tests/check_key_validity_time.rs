//! Pattern: Specification – one hostile test per rule. Rule 4: key and signature validity at the time of signing.
//! Every key is generated here; no real private key is used or stored.

mod support;

use support::helpers::*;

#[test]
fn rule4_signature_made_after_the_subkey_expired_is_refused() {
    let mut key = key_with_subkey(NOW - 10 * DAY);
    rebind(
        &mut key,
        &sign_flag(),
        Some(DAY),
        true,
        HashAlgorithm::Sha512,
        NOW - 10 * DAY,
    );
    let v = loaded(&key).unwrap();
    let late = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - 5 * DAY, b"p")),
        at(NOW),
    );
    assert_eq!(late, refused(&key, Refusal::KeyExpired));
    // judged at the time of SIGNING: made while the key was valid, it still counts after the key expired
    let early = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - 10 * DAY + 3600, b"p")),
        at(NOW),
    );
    assert_eq!(
        early,
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule4_signature_made_before_the_key_existed_is_refused() {
    let key = key_with_subkey(NOW - DAY);
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW - 3 * DAY, b"p")),
        at(NOW),
    );
    assert_eq!(out, refused(&key, Refusal::BadTime));
}

#[test]
fn rule4_signature_more_than_24_hours_in_the_future_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let far = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW + DAY + 60, b"p")),
        at(NOW),
    );
    assert_eq!(far, refused(&key, Refusal::BadTime));
    let near = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW + DAY - 60, b"p")),
        at(NOW),
    );
    assert_eq!(
        near,
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule4_expired_signature_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let sig = sign(
        &key.primary_key,
        SignatureType::Binary,
        HashAlgorithm::Sha512,
        NOW - 2 * DAY,
        Some(DAY),
        b"p",
    );
    assert_eq!(
        v.verify_at(b"p", Some(&sig), at(NOW)),
        refused(&key, Refusal::SignatureExpired)
    );
    assert_eq!(
        v.verify_at(b"p", Some(&sig), at(NOW - 2 * DAY + 60)),
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule4_signature_without_creation_time_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let mut config = SignatureConfig::v6(
        rand::thread_rng(),
        SignatureType::Binary,
        key.primary_key.algorithm(),
        HashAlgorithm::Sha512,
    )
    .unwrap();
    config.hashed_subpackets = vec![sp(SubpacketData::IssuerFingerprint(
        key.primary_key.fingerprint(),
    ))];
    let sig = config
        .sign(&key.primary_key, &Password::empty(), &b"p"[..])
        .unwrap();
    let armored = DetachedSignature::new(sig)
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    assert_eq!(
        v.verify_at(b"p", Some(&armored), at(NOW)),
        refused(&key, Refusal::BadTime)
    );
}

/// A key that expired AFTER it signed: `AtSigning` counts the signature, `AtNow` refuses it (an install judges the key at its own time).
#[test]
fn key_expiry_at_now_refuses_what_at_signing_accepts() {
    use fs_operator_signature_openpgp::KeyExpiry;
    let mut key = key_with_subkey(NOW - 10 * DAY);
    rebind(
        &mut key,
        &sign_flag(),
        Some(DAY),
        true,
        HashAlgorithm::Sha512,
        NOW - 10 * DAY,
    );
    let data = sign_binary(sub_signer(&key), NOW - 10 * DAY + 3600, b"p");
    let signing = loaded(&key).unwrap().with_key_expiry(KeyExpiry::AtSigning);
    let valid = SignatureOutcome::Valid {
        fingerprint: hex_fp(&key),
    };
    assert_eq!(signing.verify_at(b"p", Some(&data), at(NOW)), valid);
    let now = loaded(&key).unwrap().with_key_expiry(KeyExpiry::AtNow);
    assert_eq!(
        now.verify_at(b"p", Some(&data), at(NOW)),
        refused(&key, Refusal::KeyExpired)
    );
    // inside the key's lifetime both agree
    assert_eq!(
        now.verify_at(b"p", Some(&data), at(NOW - 10 * DAY + 7200)),
        valid
    );
}
