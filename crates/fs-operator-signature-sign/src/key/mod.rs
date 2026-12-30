//! Pattern: Adapter – the secret key of a claim read with rPGP (crate `pgp`, unchanged) and the one component of it that signs.
//!
//! # Guarantees
//! 1. Only a v4 key passes ([`Code::KeyVersionUnsupported`] otherwise); its bindings must verify.
//! 2. The signer is a signing subkey valid at `at` (the newest one); only when there is none, the primary key, if its flags allow signing.
//! 3. The primary key and the signer pass the algorithm rule (`algorithm`).
//! 4. rPGP's secret key packets wipe their secret parameters on drop (`ZeroizeOnDrop`); nothing here copies a secret out of them.

mod algorithm;
mod validity;

use std::fmt::Write;

use pgp::composed::{Deserializable, SignedSecretKey};
use pgp::errors::Result;
use pgp::packet::{SecretKey, SecretSubkey};
use pgp::types::{KeyDetails, KeyVersion, Password};

use crate::operator::Code;
use crate::signature::{self, Made};

/// The key component that signs.
pub(crate) enum Signer<'a> {
    /// The primary key.
    Primary(&'a SecretKey),
    /// One subkey.
    Subkey(&'a SecretSubkey),
}

impl Signer<'_> {
    /// `true` when `password` opens the secret parameters (always for a key that is not locked).
    pub(crate) fn unlocks(&self, password: &Password) -> bool {
        let open = |_: &_, _: &_| Ok(());
        match self {
            Self::Primary(k) => k.unlock(password, open).is_ok(),
            Self::Subkey(k) => k.unlock(password, open).is_ok(),
        }
    }

    /// The armored detached signature made by this component.
    ///
    /// # Errors
    /// An rPGP error when signing or writing fails.
    pub(crate) fn sign(&self, password: &Password, made: &Made<'_>) -> Result<String> {
        match self {
            Self::Primary(k) => signature::detached(*k, password, made),
            Self::Subkey(k) => signature::detached(*k, password, made),
        }
    }
}

/// The secret key read from its armored text: a v4 key whose bindings verify.
///
/// # Errors
/// [`Code::KeyUnusable`] for a text that is no readable secret key or whose bindings fail, [`Code::KeyVersionUnsupported`] for another
/// version than 4.
pub(crate) fn read(armored: &str) -> std::result::Result<SignedSecretKey, Code> {
    let (key, _) = SignedSecretKey::from_string(armored).map_err(|_| Code::KeyUnusable)?;
    let all_v4 = key.primary_key.version() == KeyVersion::V4
        && key
            .secret_subkeys
            .iter()
            .all(|s| s.key.version() == KeyVersion::V4);
    if !all_v4 {
        return Err(Code::KeyVersionUnsupported);
    }
    key.verify_bindings().map_err(|_| Code::KeyUnusable)?;
    Ok(key)
}

/// The component that signs at `at` (unix seconds).
///
/// # Errors
/// [`Code::WeakAlgorithm`] or [`Code::KeyVersionUnsupported`] for an algorithm that is not allowed, [`Code::KeyUnusable`] when the key is
/// revoked, expired or not yet valid at `at`, or no component may sign.
pub(crate) fn signer_at(key: &SignedSecretKey, at: u32) -> std::result::Result<Signer<'_>, Code> {
    algorithm::allowed(&key.primary_key)?;
    validity::primary_valid_at(key, at)?;
    let newest_subkey = key
        .secret_subkeys
        .iter()
        .filter(|s| validity::subkey_signs_at(key, s, at))
        .max_by_key(|s| (s.key.created_at(), s.key.fingerprint().as_bytes().to_vec()));
    let signer = match newest_subkey {
        Some(sub) => {
            algorithm::allowed(&sub.key)?;
            Signer::Subkey(&sub.key)
        }
        None if validity::primary_signs_at(key, at) => Signer::Primary(&key.primary_key),
        None => return Err(Code::KeyUnusable),
    };
    Ok(signer)
}

/// The fingerprint of the primary key, upper-case hex.
pub(crate) fn hex_fingerprint(key: &SignedSecretKey) -> String {
    key.fingerprint()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02X}");
            text
        })
}
