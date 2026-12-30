//! Pattern: Arrange-Act-Assert (the claim checks that need no key: bounds, purpose, notation, time; the closed code set; no secret in
//! any `Debug`).

mod support;

use fs_core_operators::Operator;
use fs_operator_signature_sign::testkeys::{ed25519_with_subkey, secret};
use fs_operator_signature_sign::{
    Code, MAX_PURPOSES, MAX_SECRET_KEY_BYTES, OpenPgpSign, SigningKey,
};
use support::{DATA, DAY, NOW, claim, code, signed};

#[test]
fn a_purpose_outside_the_list_or_of_another_shape_is_unknown() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let ask = |purpose: &str, purposes: Vec<String>| {
        let mut c = claim(&key, None);
        c.purpose = purpose.to_owned();
        c.purposes = purposes;
        code(&c)
    };
    let listed = || vec!["catalog".to_owned(), "package".to_owned()];
    for (purpose, purposes) in [
        ("release", listed()),
        ("package", Vec::new()),
        ("Package", vec!["Package".to_owned()]),
        ("", vec![String::new()]),
        ("package", vec!["package".to_owned(); MAX_PURPOSES + 1]),
    ] {
        assert_eq!(
            ask(purpose, purposes),
            Code::PurposeUnknown.as_str(),
            "{purpose}"
        );
    }
}

#[test]
fn a_notation_name_must_be_name_at_domain() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    for name in [
        "purpose",
        "!purpose@freesynergy.net",
        "purpose@net",
        "",
        "a b@c.net",
    ] {
        let mut c = claim(&key, None);
        c.notation_name = name.to_owned();
        assert_eq!(code(&c), Code::BadNotation.as_str(), "{name}");
    }
}

#[test]
fn data_over_the_claims_bound_is_too_large() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let mut exact = claim(&key, None);
    exact.max_data = DATA.len() as u64;
    signed(&exact);
    let mut over = claim(&key, None);
    over.max_data = DATA.len() as u64 - 1;
    assert_eq!(code(&over), Code::DataTooLarge.as_str());
}

#[test]
fn a_key_text_over_the_bound_is_too_large_and_an_unreadable_one_unusable() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let mut long = claim(&key, None);
    long.key = SigningKey::from_armored("A".repeat(MAX_SECRET_KEY_BYTES + 1), None);
    assert_eq!(code(&long), Code::KeyTooLarge.as_str());
    let mut garbage = claim(&key, None);
    garbage.key = SigningKey::from_armored("not a key".to_owned(), None);
    assert_eq!(code(&garbage), Code::KeyUnusable.as_str());
}

#[test]
fn a_time_beyond_an_openpgp_timestamp_is_bad_time_not_a_panic() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    for at in [u64::from(u32::MAX) + 1, u64::MAX] {
        let mut c = claim(&key, None);
        c.at = at;
        assert_eq!(code(&c), Code::BadTime.as_str(), "{at}");
    }
}

#[test]
fn the_codes_are_the_closed_stable_set() {
    let all = [
        Code::KeyUnusable,
        Code::KeyLocked,
        Code::KeyVersionUnsupported,
        Code::WeakAlgorithm,
        Code::PurposeUnknown,
        Code::BadNotation,
        Code::DataTooLarge,
        Code::KeyTooLarge,
        Code::BadTime,
        Code::SignFailed,
    ];
    let texts: Vec<&str> = all.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        texts,
        [
            "key-unusable",
            "key-locked",
            "key-version-unsupported",
            "weak-algorithm",
            "purpose-unknown",
            "bad-notation",
            "data-too-large",
            "key-too-large",
            "bad-time",
            "sign-failed",
        ]
    );
}

#[test]
fn no_secret_appears_in_the_debug_of_a_public_type() {
    let passphrase = "a very secret passphrase";
    let key = ed25519_with_subkey(*NOW - DAY, Some(passphrase));
    let armored = secret(&key);
    let c = claim(&key, Some(passphrase));
    let answer = OpenPgpSign.decide(&c);
    let mut wrong = claim(&key, Some("wrong"));
    wrong.data = b"other".to_vec();
    let shown = [
        format!("{c:?}"),
        format!("{answer:?}"),
        format!("{:?}", OpenPgpSign.decide(&wrong)),
        format!("{OpenPgpSign:?}"),
    ]
    .concat();
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains(passphrase));
    let body_lines = armored
        .lines()
        .filter(|l| l.len() > 16 && !l.starts_with("-----"));
    for line in body_lines {
        assert!(!shown.contains(line), "a line of the secret key is shown");
    }
}
