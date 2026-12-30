//! Pattern: Specification – is a key component valid and allowed to sign at the time `at`?
//!
//! Judged at `at` (the time of signing, the claim's): a self-signature or binding counts only when it verifies and was made at or before
//! `at`; of those the newest one carries the key flags and the expiry.
//!
//! # Guarantees
//! 1. A key with any revocation signature never signs (fail closed: a revocation can only make a key LESS usable).
//! 2. A component created after `at`, or expired at `at`, never signs.
//! 3. A subkey signs only with the sign flag in its binding AND a valid back signature (primary key binding).

use pgp::composed::{SignedSecretKey, SignedSecretSubKey};
use pgp::packet::{Signature, SignatureType};
use pgp::types::{KeyDetails, Tag};

use crate::operator::Code;

fn made_by(signature: &Signature, at: u32) -> bool {
    signature.created().is_some_and(|t| t.as_secs() <= at)
}

/// The newest valid direct-key signature or user-id self-certification of the primary key made at or before `at`.
fn newest_self_signature(key: &SignedSecretKey, at: u32) -> Option<&Signature> {
    let primary = key.primary_key.public_key();
    let direct = key.details.direct_signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::Key) && made_by(s, at) && s.verify_key(primary).is_ok()
    });
    let users = key.details.users.iter().flat_map(|u| {
        u.signatures.iter().filter(move |s| {
            s.is_certification()
                && s.typ() != Some(SignatureType::CertRevocation)
                && made_by(s, at)
                && s.verify_certification(primary, Tag::UserId, &u.id).is_ok()
        })
    });
    direct.chain(users).max_by_key(|s| s.created())
}

/// The newest valid binding of `sub` made at or before `at`.
fn newest_binding<'a>(
    key: &SignedSecretKey,
    sub: &'a SignedSecretSubKey,
    at: u32,
) -> Option<&'a Signature> {
    let (primary, public) = (key.primary_key.public_key(), sub.key.public_key());
    sub.signatures
        .iter()
        .filter(|s| {
            s.typ() == Some(SignatureType::SubkeyBinding)
                && made_by(s, at)
                && s.verify_subkey_binding(primary, public).is_ok()
        })
        .max_by_key(|s| s.created())
}

/// `true` when a component created at `created` with the expiry of `binding` is valid at `at`.
fn alive(created: u32, binding: &Signature, at: u32) -> bool {
    let lifetime = binding
        .key_expiration_time()
        .map_or(0, pgp::types::Duration::as_secs);
    alive_for(created, lifetime, at)
}

/// `true` when a component created at `created` with `lifetime` seconds (0 = no expiry) is valid at `at`.
fn alive_for(created: u32, lifetime: u32, at: u32) -> bool {
    created <= at && (lifetime == 0 || u64::from(created) + u64::from(lifetime) > u64::from(at))
}

/// The primary key is not revoked, has a valid self-signature and is alive at `at`.
///
/// # Errors
/// [`Code::KeyUnusable`] otherwise.
pub(super) fn primary_valid_at(key: &SignedSecretKey, at: u32) -> Result<(), Code> {
    if !key.details.revocation_signatures.is_empty() {
        return Err(Code::KeyUnusable);
    }
    let created = key.primary_key.created_at().as_secs();
    match newest_self_signature(key, at) {
        Some(binding) if alive(created, binding, at) => Ok(()),
        _ => Err(Code::KeyUnusable),
    }
}

/// The primary key's own flags allow signing at `at`.
pub(super) fn primary_signs_at(key: &SignedSecretKey, at: u32) -> bool {
    newest_self_signature(key, at).is_some_and(|s| s.key_flags().sign())
}

/// The subkey is not revoked, alive at `at`, flagged for signing and backed by a valid primary key binding.
pub(super) fn subkey_signs_at(key: &SignedSecretKey, sub: &SignedSecretSubKey, at: u32) -> bool {
    let revoked = sub
        .signatures
        .iter()
        .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation));
    let Some(binding) = newest_binding(key, sub, at) else {
        return false;
    };
    let backed = binding.embedded_signature().is_some_and(|back| {
        back.verify_primary_key_binding(sub.key.public_key(), key.primary_key.public_key())
            .is_ok()
    });
    !revoked
        && binding.key_flags().sign()
        && backed
        && alive(sub.key.created_at().as_secs(), binding, at)
}

#[cfg(test)]
mod tests {
    use super::alive_for;

    #[test]
    fn the_expiry_counts_from_the_key_creation_and_ends_before_its_last_second() {
        assert!(
            alive_for(10, 0, 10),
            "no expiry, created at the very second"
        );
        assert!(!alive_for(11, 0, 10), "not yet created");
        assert!(alive_for(10, 5, 14));
        assert!(
            !alive_for(10, 5, 15),
            "created + lifetime is already expired"
        );
        assert!(alive_for(u32::MAX - 1, u32::MAX, u32::MAX), "no overflow");
    }
}
