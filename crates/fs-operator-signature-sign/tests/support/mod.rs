//! Pattern: Test support – claims around a generated key and the answers of both operators.
#![allow(dead_code)] // each test file uses only a part of the shared helpers

use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_openpgp::{Fingerprint, KeyExpiry, OpenPgpSignature, SignatureClaim};
use fs_operator_signature_sign::testkeys::{PURPOSE_NOTATION, SignedSecretKey, public, secret};
use fs_operator_signature_sign::{DetachedSignature, NAME, OpenPgpSign, SignClaim, SigningKey};

/// The time of all rows: ten minutes after the start of the test process. rPGP stamps the self-signatures of a generated key with the
/// clock, so a row must sign after them (a slow RSA key takes seconds); one value per process, so two claims of one row carry the same
/// time.
pub static NOW: LazyLock<u32> = LazyLock::new(|| now() + 600);

/// The clock, unix seconds (only the rows read it; the operators never do).
pub fn now() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    u32::try_from(secs).unwrap()
}
pub const DAY: u32 = 86_400;
pub const DATA: &[u8] = b"the bytes of a package";

/// A claim to sign `DATA` with `key` for `package` at `*NOW`.
pub fn claim(key: &SignedSecretKey, passphrase: Option<&str>) -> SignClaim {
    SignClaim {
        data: DATA.to_vec(),
        key: SigningKey::from_armored(secret(key), passphrase.map(str::to_owned)),
        purpose: "package".to_owned(),
        purposes: vec!["catalog".to_owned(), "package".to_owned()],
        notation_name: PURPOSE_NOTATION.to_owned(),
        at: u64::from(*NOW),
        max_data: 1024,
    }
}

/// The signature of a yes; a test failure otherwise.
pub fn signed(claim: &SignClaim) -> DetachedSignature {
    match OpenPgpSign.decide(claim) {
        Outcome::Yes(signature) => signature,
        other => panic!("not a yes: {other:?}"),
    }
}

/// The code of a no from this operator; a test failure otherwise.
pub fn code(claim: &SignClaim) -> String {
    match OpenPgpSign.decide(claim) {
        Outcome::No(refusal) => {
            assert_eq!(refusal.by, NAME);
            refusal.code
        }
        other => panic!("not a no: {other:?}"),
    }
}

/// The answer of the verify operator for `data` and `signature` with the public half of `key`, for `purpose`.
pub fn verified(
    key: &SignedSecretKey,
    data: &[u8],
    signature: &DetachedSignature,
    purpose: &str,
) -> Outcome<Fingerprint> {
    OpenPgpSignature.decide(&SignatureClaim {
        data: data.to_vec(),
        signature: Some(signature.armored().as_bytes().to_vec()),
        keys: vec![public(key)],
        at: u64::from(*NOW),
        purpose: Some(purpose.to_owned()),
        key_expiry: KeyExpiry::AtSigning,
    })
}
