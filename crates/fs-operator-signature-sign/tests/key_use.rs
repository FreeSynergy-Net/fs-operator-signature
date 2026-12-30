//! Pattern: Arrange-Act-Assert (which key may sign at the claim's time: expired, revoked, not yet valid, locked, v6 and short RSA keys
//! are refused with their codes).

mod support;

use fs_operator_signature_sign::Code;
use fs_operator_signature_sign::testkeys::{
    ed25519_primary, ed25519_with_subkey, expire, revoke, rsa, v6,
};
use support::{DAY, NOW, claim, code, signed};

#[test]
fn a_key_expired_at_the_time_of_signing_is_unusable() {
    let mut key = ed25519_primary(*NOW - 10 * DAY);
    expire(&mut key, 5 * DAY);
    assert_eq!(code(&claim(&key, None)), Code::KeyUnusable.as_str());
    let mut before = claim(&key, None);
    before.at = u64::from(*NOW - 6 * DAY);
    signed(&before);
}

#[test]
fn a_revoked_key_is_unusable() {
    let mut key = ed25519_primary(*NOW - DAY);
    revoke(&mut key);
    assert_eq!(code(&claim(&key, None)), Code::KeyUnusable.as_str());
}

#[test]
fn a_key_made_after_the_time_of_signing_is_unusable() {
    let key = ed25519_with_subkey(*NOW + DAY, None);
    assert_eq!(code(&claim(&key, None)), Code::KeyUnusable.as_str());
}

#[test]
fn a_locked_key_signs_with_its_passphrase_only() {
    let key = ed25519_with_subkey(*NOW - DAY, Some("right horse"));
    signed(&claim(&key, Some("right horse")));
    assert_eq!(
        code(&claim(&key, Some("wrong horse"))),
        Code::KeyLocked.as_str()
    );
    assert_eq!(code(&claim(&key, None)), Code::KeyLocked.as_str());
}

#[test]
fn a_v6_key_is_refused() {
    assert_eq!(
        code(&claim(&v6(*NOW - DAY), None)),
        Code::KeyVersionUnsupported.as_str()
    );
}

#[test]
fn an_rsa_2048_key_is_weak() {
    assert_eq!(
        code(&claim(&rsa(2048, *NOW - DAY), None)),
        Code::WeakAlgorithm.as_str()
    );
}
