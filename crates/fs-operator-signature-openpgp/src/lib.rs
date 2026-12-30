//! Pattern: Operator – the OpenPGP signature operator of FreeSynergy: [`OpenPgpSignature`] takes a [`SignatureClaim`] (the signed bytes, the armored
//! detached signature, the trusted armored keys, the caller's time and the asked purpose) and answers with the [`Fingerprint`] of the signer or a coded
//! no ([`Code`]). Every cryptographic and key validity decision (expiry, revocation, key flags, algorithms, signature type, time) is the check
//! of the module `check`; the operator only maps its outcome to codes. The kind name is [`NAME`].
//!
//! No clock, no file and no network is read: the caller's `at` is the time. Which keys count is the caller's decision (the claim carries them).

#![deny(missing_docs)]

mod check;
mod operator;
mod purpose;
#[cfg(all(feature = "testkeys", not(debug_assertions)))]
compile_error!(
    "the feature `testkeys` makes throwaway signing keys and is for test builds only: it is refused in a build without debug assertions (a release build)"
);

#[cfg(feature = "testkeys")]
pub mod testkeys;

pub use check::{KeyError, KeyExpiry, PgpVerifier, Refusal, SignatureOutcome, SignaturePolicy};
pub use operator::{
    Code, Fingerprint, MAX_ARMORED_KEY_BYTES, MAX_KEYS, MAX_SIGNATURE_BYTES, NAME,
    OpenPgpSignature, SignatureClaim,
};
pub use purpose::PURPOSE_NOTATION;
