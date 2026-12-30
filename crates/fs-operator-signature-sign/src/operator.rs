//! Pattern: Operator (the root of the family; here an operator that makes a signature) – a claim of data, secret key, purpose and time
//! goes in, an armored detached signature or a coded no comes out.
//!
//! # Guarantees
//! 1. Pure and deterministic: no clock (the creation time is the claim's `at`), no randomness, no file, no key ring, no network; the
//!    same claim gives the same bytes.
//! 2. The bounds are checked before the key is parsed: key text, data (the claim's own bound), the purpose list.
//! 3. Only OpenPGP v4 keys sign, only with Ed25519 (legacy `EdDSA`) or RSA of at least 3072 bits, only with a component that may sign and
//!    is valid (not revoked, not expired, already created) at `at`.
//! 4. The purpose is written as a HASHED, NON-critical notation, so tools that do not know it (rpm, dnf, apt, gpg) still verify.

use fs_core_operators::{Operator, Outcome};
use pgp::packet::SignatureType;
use pgp::types::Password;

use crate::claim::{DetachedSignature, SignClaim};
use crate::{key, shape, signature};

/// The stable kind name of this operator.
pub const NAME: &str = "openpgp-detached-sign";
/// The stable kind name of the text-signature operator [`OpenPgpSignText`].
pub const TEXT_NAME: &str = "openpgp-text-sign";

/// The longest armored secret key the operator reads (bytes); a longer one is refused before it is parsed.
pub const MAX_SECRET_KEY_BYTES: usize = 256 * 1024;
/// The most purposes a claim may allow.
pub const MAX_PURPOSES: usize = 64;
/// The longest purpose (bytes).
pub const MAX_PURPOSE_BYTES: usize = 64;
/// The longest notation name (bytes).
pub const MAX_NOTATION_NAME_BYTES: usize = 255;

/// Why the answer is no: a closed set, the strings are stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Code {
    /// The key cannot sign at `at`: unreadable, revoked, expired, not yet valid, or no component may sign.
    KeyUnusable,
    /// The key is locked and the passphrase is missing or wrong.
    KeyLocked,
    /// Not an OpenPGP v4 key, or a v4 key with an algorithm of a later key version (Ed25519, Ed448 of RFC 9580).
    KeyVersionUnsupported,
    /// An algorithm that is not allowed: anything but Ed25519 (legacy `EdDSA`) and RSA of at least 3072 bits.
    WeakAlgorithm,
    /// The purpose is not one of the allowed purposes, is no lower-case word, or the list is over [`MAX_PURPOSES`].
    PurposeUnknown,
    /// The notation name is not of the shape `name@domain`.
    BadNotation,
    /// The data is larger than the claim's `max_data`.
    DataTooLarge,
    /// The key text is larger than [`MAX_SECRET_KEY_BYTES`].
    KeyTooLarge,
    /// The time does not fit an OpenPGP timestamp.
    BadTime,
    /// The signature could not be made or written.
    SignFailed,
}

impl Code {
    /// The stable string of the code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyUnusable => "key-unusable",
            Self::KeyLocked => "key-locked",
            Self::KeyVersionUnsupported => "key-version-unsupported",
            Self::WeakAlgorithm => "weak-algorithm",
            Self::PurposeUnknown => "purpose-unknown",
            Self::BadNotation => "bad-notation",
            Self::DataTooLarge => "data-too-large",
            Self::KeyTooLarge => "key-too-large",
            Self::BadTime => "bad-time",
            Self::SignFailed => "sign-failed",
        }
    }
}

/// The OpenPGP signing operator.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenPgpSign;

/// The checks on the claim that need no key: bounds, purpose, notation, time. `Ok` carries the time as an OpenPGP timestamp.
fn admitted(claim: &SignClaim) -> Result<u32, Code> {
    if claim.key.armored().len() > MAX_SECRET_KEY_BYTES {
        return Err(Code::KeyTooLarge);
    }
    let too_large = u64::try_from(claim.data.len()).map_or(true, |len| len > claim.max_data);
    if too_large {
        return Err(Code::DataTooLarge);
    }
    let allowed = claim.purposes.len() <= MAX_PURPOSES
        && shape::is_word(&claim.purpose, MAX_PURPOSE_BYTES)
        && claim.purposes.contains(&claim.purpose);
    if !allowed {
        return Err(Code::PurposeUnknown);
    }
    if !shape::is_notation_name(&claim.notation_name, MAX_NOTATION_NAME_BYTES) {
        return Err(Code::BadNotation);
    }
    u32::try_from(claim.at).map_err(|_| Code::BadTime)
}

fn signed(claim: &SignClaim, document: SignatureType) -> Result<DetachedSignature, Code> {
    let at = admitted(claim)?;
    let secret = key::read(claim.key.armored())?;
    let signer = key::signer_at(&secret, at)?;
    let password = Password::from(claim.key.passphrase());
    if !signer.unlocks(&password) {
        return Err(Code::KeyLocked);
    }
    let made = signature::Made {
        data: &claim.data,
        document,
        at,
        notation_name: &claim.notation_name,
        purpose: &claim.purpose,
    };
    let armored = signer
        .sign(&password, &made)
        .map_err(|_| Code::SignFailed)?;
    Ok(DetachedSignature::new(
        armored,
        key::hex_fingerprint(&secret),
    ))
}

impl Operator for OpenPgpSign {
    type Input = SignClaim;
    type Yes = DetachedSignature;

    fn name(&self) -> &str {
        NAME
    }

    fn version(&self) -> u32 {
        1
    }

    fn decide(&self, claim: &SignClaim) -> Outcome<DetachedSignature> {
        match signed(claim, SignatureType::Binary) {
            Ok(signature) => Outcome::Yes(signature),
            Err(code) => Outcome::no(NAME, code.as_str()),
        }
    }
}

/// The OpenPGP signing operator for TEXT: the same claim, checks and packet as [`OpenPgpSign`], but a canonical-text signature
/// (type 0x01): the data is hashed with CR LF line endings, as the cleartext signature framework needs it (apt's `InRelease`; `sqv`
/// and Sequoia hash a cleartext message in text mode only for a text signature). The claim's data is the text; the CSF rules
/// beyond line endings (dash-escaping, trailing whitespace) are the caller's.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenPgpSignText;

impl Operator for OpenPgpSignText {
    type Input = SignClaim;
    type Yes = DetachedSignature;

    fn name(&self) -> &str {
        TEXT_NAME
    }

    fn version(&self) -> u32 {
        1
    }

    fn decide(&self, claim: &SignClaim) -> Outcome<DetachedSignature> {
        match signed(claim, SignatureType::Text) {
            Ok(signature) => Outcome::Yes(signature),
            Err(code) => Outcome::no(TEXT_NAME, code.as_str()),
        }
    }
}
