//! Pattern: Builder – the one detached signature this crate makes: a v4 signature of the claim's document type (binary or canonical
//! text), SHA-512, with the creation time,
//! the issuer fingerprint and the purpose notation in the HASHED area, the issuer key id in the unhashed area (older verifiers look there).
//!
//! # Guarantees
//! 1. Deterministic: a v4 signature has no salt, Ed25519 and RSA PKCS #1 v1.5 signing take no randomness, the time is the caller's.
//! 2. The purpose notation is NOT critical (`Subpacket::regular`): a verifier that does not know it still accepts the signature.

use pgp::composed::{ArmorOptions, DetachedSignature};
use pgp::crypto::hash::HashAlgorithm;
use pgp::errors::Result;
use pgp::packet::{Notation, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{Password, SigningKey, Timestamp};

/// What one signature is made of, apart from the key.
pub(crate) struct Made<'a> {
    /// The signed bytes.
    pub data: &'a [u8],
    /// The document type: `Binary` (the bytes as they are) or `Text` (rPGP hashes the bytes with CR LF line endings).
    pub document: SignatureType,
    /// The creation time, unix seconds.
    pub at: u32,
    /// The notation name (`name@domain`).
    pub notation_name: &'a str,
    /// The notation value: the purpose.
    pub purpose: &'a str,
}

/// The armored detached signature of `made.data` by `signer`.
///
/// # Errors
/// An rPGP error when the key cannot sign or the packet cannot be written.
pub(crate) fn detached(
    signer: &impl SigningKey,
    password: &Password,
    made: &Made<'_>,
) -> Result<String> {
    let mut config = SignatureConfig::v4(made.document, signer.algorithm(), HashAlgorithm::Sha512);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            made.at,
        )))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
        Subpacket::regular(SubpacketData::Notation(Notation {
            readable: true,
            name: made.notation_name.as_bytes().to_vec().into(),
            value: made.purpose.as_bytes().to_vec().into(),
        }))?,
    ];
    config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
        signer.legacy_key_id(),
    ))?];
    let signature = config.sign(signer, password, made.data)?;
    DetachedSignature::new(signature).to_armored_string(ArmorOptions::default())
}
