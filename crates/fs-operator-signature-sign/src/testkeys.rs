//! Pattern: Factory – test keys made here and thrown away; no real private key is used or stored.
//! Only with the feature `testkeys` (dev-dependencies only; a release build refuses it at compile time).
#![allow(clippy::missing_panics_doc)] // test support: a failure to make a key ends the test

use std::fmt::Write;

/// The key type these helpers hand around.
pub use pgp::composed::SignedSecretKey;
use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{KeyFlags, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{Duration, KeyDetails, KeyVersion, Password, Timestamp};

/// The notation name the FreeSynergy release tools use for the purpose.
pub const PURPOSE_NOTATION: &str = "purpose@freesynergy.net";

fn primary(version: KeyVersion, key_type: KeyType, created: u32) -> SecretKeyParamsBuilder {
    let mut builder = SecretKeyParamsBuilder::default();
    builder
        .version(version)
        .key_type(key_type)
        .can_certify(true)
        .created_at(Timestamp::from_secs(created))
        .primary_user_id("<signer@test>".into());
    builder
}

/// A v4 key: an Ed25519 (legacy `EdDSA`) primary that only certifies and one Ed25519 signing subkey, both created at `created` and
/// both locked with `passphrase` when one is given.
#[must_use]
pub fn ed25519_with_subkey(created: u32, passphrase: Option<&str>) -> SignedSecretKey {
    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Ed25519Legacy)
        .can_sign(true)
        .created_at(Timestamp::from_secs(created))
        .passphrase(passphrase.map(str::to_owned))
        .build()
        .unwrap();
    primary(KeyVersion::V4, KeyType::Ed25519Legacy, created)
        .passphrase(passphrase.map(str::to_owned))
        .subkeys(vec![subkey])
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}

/// A v4 Ed25519 (legacy `EdDSA`) key without subkeys whose primary may certify and sign.
#[must_use]
pub fn ed25519_primary(created: u32) -> SignedSecretKey {
    signing_primary(KeyVersion::V4, KeyType::Ed25519Legacy, created)
}

/// A v4 RSA key of `bits` bits without subkeys whose primary may certify and sign.
#[must_use]
pub fn rsa(bits: u32, created: u32) -> SignedSecretKey {
    signing_primary(KeyVersion::V4, KeyType::Rsa(bits), created)
}

/// A v6 Ed25519 key without subkeys whose primary may certify and sign.
#[must_use]
pub fn v6(created: u32) -> SignedSecretKey {
    signing_primary(KeyVersion::V6, KeyType::Ed25519, created)
}

fn signing_primary(version: KeyVersion, key_type: KeyType, created: u32) -> SignedSecretKey {
    primary(version, key_type, created)
        .can_sign(true)
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}

fn sp(data: SubpacketData) -> Subpacket {
    Subpacket::regular(data).unwrap()
}

/// Gives the primary key (not locked) a new self-signature of its first user id: it may certify and sign and expires `after` seconds
/// after its creation.
pub fn expire(key: &mut SignedSecretKey, after: u32) {
    let public = key.primary_key.public_key().clone();
    let id = key.details.users[0].id.clone();
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    let mut config = SignatureConfig::v4(
        SignatureType::CertPositive,
        public.algorithm(),
        HashAlgorithm::Sha512,
    );
    config.hashed_subpackets = vec![
        sp(SubpacketData::SignatureCreationTime(public.created_at())),
        sp(SubpacketData::IssuerFingerprint(public.fingerprint())),
        sp(SubpacketData::KeyFlags(flags)),
        sp(SubpacketData::KeyExpirationTime(Duration::from_secs(after))),
    ];
    let signature = config
        .sign_certification(
            &key.primary_key,
            &public,
            &Password::empty(),
            pgp::types::Tag::UserId,
            &id,
        )
        .unwrap();
    key.details.users[0].signatures = vec![signature];
}

/// Adds a revocation of the whole key (made by the primary key, not locked).
pub fn revoke(key: &mut SignedSecretKey) {
    let public = key.primary_key.public_key().clone();
    let mut config = SignatureConfig::v4(
        SignatureType::KeyRevocation,
        public.algorithm(),
        HashAlgorithm::Sha512,
    );
    config.hashed_subpackets = vec![
        sp(SubpacketData::SignatureCreationTime(public.created_at())),
        sp(SubpacketData::IssuerFingerprint(public.fingerprint())),
    ];
    let signature = config
        .sign_key(&key.primary_key, &Password::empty(), &public)
        .unwrap();
    key.details.revocation_signatures.push(signature);
}

/// The armored secret key.
#[must_use]
pub fn secret(key: &SignedSecretKey) -> String {
    key.to_armored_string(ArmorOptions::default()).unwrap()
}

/// The armored public key.
#[must_use]
pub fn public(key: &SignedSecretKey) -> String {
    key.to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap()
}

/// The fingerprint of the primary key, upper-case hex.
#[must_use]
pub fn fingerprint(key: &SignedSecretKey) -> String {
    key.fingerprint()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02X}");
            text
        })
}
