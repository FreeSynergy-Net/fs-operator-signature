//! Pattern: Operator (the root of the family; here an operator that carries the signer) – a claim of data, signature and keys goes in, the
//! fingerprint of the signer or a coded no comes out. Pure: the clock is the caller's `at`, nothing is read or written.

use std::time::{Duration, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};

use crate::check::{KeyExpiry, PgpVerifier, Refusal, SignatureOutcome};
use crate::purpose;

/// The stable kind name of this operator (the kind key the catalogs already use for a detached OpenPGP signature).
pub const NAME: &str = "openpgp-detached";

/// The longest signature the operator reads (armored bytes); a longer one is refused before it is parsed.
pub const MAX_SIGNATURE_BYTES: usize = 64 * 1024;
/// The most keys a claim may carry.
pub const MAX_KEYS: usize = 16;
/// The longest armored key the operator reads (bytes).
pub const MAX_ARMORED_KEY_BYTES: usize = 256 * 1024;

/// The fingerprint of the PRIMARY key of the signer (upper-case hex), also when a subkey signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint(pub String);

/// What is asked: is `signature` a good signature of `data` by one of `keys`, at the time `at`, for `purpose`? Owned, no lifetimes.
#[derive(Debug, Clone)]
pub struct SignatureClaim {
    /// The signed bytes.
    pub data: Vec<u8>,
    /// The armored detached signature; `None` = none was delivered.
    pub signature: Option<Vec<u8>>,
    /// The trusted keys, each one armored public key (the caller names them; nothing is built in).
    pub keys: Vec<String>,
    /// The caller's time, unix seconds.
    pub at: u64,
    /// The purpose the signature must name (the hashed notation); `None` = not asked.
    pub purpose: Option<String>,
    /// How the expiry of the keys is judged. No default: every caller names it (an install names `AtNow`).
    pub key_expiry: KeyExpiry,
}

/// Why the answer is no: a closed set, the strings are stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Code {
    /// No signature was delivered.
    SignatureMissing,
    /// The signature does not match the data, or cannot be read.
    SignatureInvalid,
    /// The issuer is none of the given keys, or the key set is unreadable or empty.
    KeyUnknown,
    /// The key may not sign data.
    NotASigningKey,
    /// The signing key is revoked.
    KeyRevoked,
    /// The key was expired when the signature was made.
    KeyExpired,
    /// The signature carries an expiry that has passed.
    SignatureExpired,
    /// A weak algorithm.
    WeakAlgorithm,
    /// Not a document signature in binary mode.
    WrongSignatureType,
    /// No creation time, before the key existed, or too far in the future.
    BadTime,
    /// The signature names no purpose, several, or another one than asked.
    PurposeMismatch,
    /// The claim is larger than the limits: a signature over [`MAX_SIGNATURE_BYTES`], more than [`MAX_KEYS`] keys, or a key over [`MAX_ARMORED_KEY_BYTES`].
    ClaimTooLarge,
}

impl Code {
    /// The stable string of the code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignatureMissing => "signature-missing",
            Self::SignatureInvalid => "signature-invalid",
            Self::KeyUnknown => "key-unknown",
            Self::NotASigningKey => "not-a-signing-key",
            Self::KeyRevoked => "key-revoked",
            Self::KeyExpired => "key-expired",
            Self::SignatureExpired => "signature-expired",
            Self::WeakAlgorithm => "weak-algorithm",
            Self::WrongSignatureType => "wrong-signature-type",
            Self::BadTime => "bad-time",
            Self::PurposeMismatch => "purpose-mismatch",
            Self::ClaimTooLarge => "claim-too-large",
        }
    }

    fn of_refusal(reason: Refusal) -> Self {
        match reason {
            Refusal::NotASigningKey => Self::NotASigningKey,
            Refusal::Revoked => Self::KeyRevoked,
            Refusal::KeyExpired => Self::KeyExpired,
            Refusal::SignatureExpired => Self::SignatureExpired,
            Refusal::WeakAlgorithm => Self::WeakAlgorithm,
            Refusal::WrongSignatureType => Self::WrongSignatureType,
            Refusal::BadTime => Self::BadTime,
        }
    }
}

/// The OpenPGP signature operator.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenPgpSignature;

fn purpose_ok(signature: &[u8], asked: Option<&str>) -> bool {
    let Some(asked) = asked else { return true };
    matches!(purpose::named(signature), Ok(found) if found.len() == 1 && found[0] == asked)
}

impl Operator for OpenPgpSignature {
    type Input = SignatureClaim;
    type Yes = Fingerprint;

    fn name(&self) -> &str {
        NAME
    }

    fn version(&self) -> u32 {
        1
    }

    fn decide(&self, claim: &SignatureClaim) -> Outcome<Fingerprint> {
        let no = |code: Code| Outcome::no(NAME, code.as_str());
        let Some(signature) = claim.signature.as_deref() else {
            return no(Code::SignatureMissing);
        };
        let too_large = signature.len() > MAX_SIGNATURE_BYTES
            || claim.keys.len() > MAX_KEYS
            || claim.keys.iter().any(|k| k.len() > MAX_ARMORED_KEY_BYTES);
        if too_large {
            return no(Code::ClaimTooLarge);
        }
        let keys: Vec<&str> = claim.keys.iter().map(String::as_str).collect();
        let Ok(verifier) = PgpVerifier::from_armored(&keys) else {
            return no(Code::KeyUnknown);
        };
        let verifier = verifier.with_key_expiry(claim.key_expiry);
        // a time that does not fit the clock type is a bad time, never a panic (the claim is the caller's input)
        let Some(at) = UNIX_EPOCH.checked_add(Duration::from_secs(claim.at)) else {
            return no(Code::BadTime);
        };
        match verifier.verify_at(&claim.data, Some(signature), at) {
            SignatureOutcome::Valid { fingerprint } => {
                if purpose_ok(signature, claim.purpose.as_deref()) {
                    Outcome::Yes(Fingerprint(fingerprint))
                } else {
                    no(Code::PurposeMismatch)
                }
            }
            SignatureOutcome::Missing => no(Code::SignatureMissing),
            SignatureOutcome::Invalid => no(Code::SignatureInvalid),
            SignatureOutcome::UnknownKey { .. } => no(Code::KeyUnknown),
            SignatureOutcome::Refused { reason, .. } => no(Code::of_refusal(reason)),
        }
    }
}
