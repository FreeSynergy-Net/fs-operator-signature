//! Pattern: Operator – the OpenPGP signing operator of FreeSynergy: [`OpenPgpSign`] takes a [`SignClaim`] (the bytes, the opaque
//! [`SigningKey`], the purpose and the allowed purposes, the notation name, the time and the size bound) and answers with a
//! [`DetachedSignature`] (armored) or a coded no ([`Code`]). The kind name is [`NAME`]; the counterpart that verifies is the operator
//! `openpgp-detached` of the crate `fs-operator-signature-openpgp`. [`OpenPgpSignText`] (kind [`TEXT_NAME`]) takes the same claim and
//! makes a canonical-text signature (type 0x01) for the cleartext signature framework.
//!
//! # Guarantees
//! 1. Pure and deterministic: no clock, no randomness, no file, no key ring, no `gpg` binary, no network; the same claim gives the same bytes.
//! 2. Only OpenPGP v4 keys with Ed25519 (legacy `EdDSA`) or RSA of at least 3072 bits sign, only with a component valid at the claim's time.
//! 3. The purpose is a HASHED, NON-critical notation; the creation time is the claim's `at`; the issuer is the fingerprint of the signing
//!    component.
//! 4. The secret key and its passphrase are opaque and wiped on drop; no public type prints them.
//!
//! The vault calls this crate; no workflow holds a raw secret.

#![deny(missing_docs)]

mod claim;
mod key;
mod operator;
mod shape;
mod signature;
#[cfg(all(feature = "testkeys", not(debug_assertions)))]
compile_error!(
    "the feature `testkeys` makes throwaway signing keys and is for test builds only: it is refused in a build without debug assertions (a release build)"
);

#[cfg(feature = "testkeys")]
pub mod testkeys;

pub use claim::{DetachedSignature, SignClaim, SigningKey};
pub use operator::{
    Code, MAX_NOTATION_NAME_BYTES, MAX_PURPOSE_BYTES, MAX_PURPOSES, MAX_SECRET_KEY_BYTES, NAME,
    OpenPgpSign, OpenPgpSignText, TEXT_NAME,
};
