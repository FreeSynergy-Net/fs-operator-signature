//! Pattern: Arrange-Act-Assert (the operator `openpgp-text-sign`: the same claim as `openpgp-detached-sign`, a canonical-text
//! signature that rPGP verifies over LF and CR LF lines alike; a changed text fails; a refusal names this operator; the verify
//! operator `openpgp-detached` keeps refusing a text signature, as its gate says).

mod support;

use std::io::Cursor;

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_openpgp::Code as VerifyCode;
use fs_operator_signature_sign::testkeys::{ed25519_with_subkey, fingerprint, public};
use fs_operator_signature_sign::{OpenPgpSign, OpenPgpSignText, TEXT_NAME};
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::packet::SignatureType;
use support::{DAY, NOW, claim, verified};

const LF: &[u8] = b"Origin: FreeSynergy\nSuite: stable\nSHA256:";
const CRLF: &[u8] = b"Origin: FreeSynergy\r\nSuite: stable\r\nSHA256:";

#[test]
fn a_text_signature_verifies_over_lf_and_cr_lf_lines_and_fails_on_a_changed_text() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let mut asked = claim(&key, None);
    asked.data = CRLF.to_vec();
    let Outcome::Yes(made) = OpenPgpSignText.decide(&asked) else {
        panic!("the text operator refused")
    };
    assert_eq!(made.fingerprint(), fingerprint(&key));
    let (packet, _) = DetachedSignature::from_armor_single(Cursor::new(made.armored())).unwrap();
    assert_eq!(packet.signature.typ(), Some(SignatureType::Text));
    let (public, _) = SignedPublicKey::from_string(&public(&key)).unwrap();
    let verifies = |data: &[u8]| {
        public
            .public_subkeys
            .iter()
            .any(|sub| packet.verify(&sub.key, data).is_ok())
    };
    assert!(verifies(CRLF));
    assert!(verifies(LF), "line endings are not signed in text mode");
    assert!(!verifies(b"Origin: FreeSynergy\nSuite: stablE\nSHA256:"));

    let Outcome::Yes(binary) = OpenPgpSign.decide(&asked) else {
        panic!("the binary operator refused")
    };
    assert_ne!(binary.armored(), made.armored(), "another document type");
}

#[test]
fn a_refusal_names_the_text_operator_and_the_verify_gate_stays_binary_only() {
    let key = ed25519_with_subkey(*NOW - DAY, None);
    let mut asked = claim(&key, None);
    asked.purpose = "no-such-purpose".to_owned();
    let Outcome::No(refusal) = OpenPgpSignText.decide(&asked) else {
        panic!("not a no")
    };
    assert_eq!(refusal.by, TEXT_NAME);
    assert_eq!(refusal.code, "purpose-unknown");
    assert_eq!(OpenPgpSignText.name(), "openpgp-text-sign");

    let good = claim(&key, None);
    let Outcome::Yes(made) = OpenPgpSignText.decide(&good) else {
        panic!("the text operator refused")
    };
    let Outcome::No(gate) = verified(&key, &good.data, &made, "package") else {
        panic!("the verify operator took a text signature")
    };
    assert_eq!(gate.code, VerifyCode::WrongSignatureType.as_str());
}
