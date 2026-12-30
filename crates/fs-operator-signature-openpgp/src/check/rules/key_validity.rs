//! Pattern: Specification – key and subkey were valid at the time of SIGNING (rule 4, key side).
//!
//! Judged at the signature's creation time `t`, not at `now`: an expired key must not brick a self-update
//! of something signed while the key was valid; a leaked key is handled by revocation and catalog freshness.

use ::pgp::packet::Signature;

use super::candidate::{component_created, created_secs};
use super::{Candidate, KeyRule, newest_self_signature};
use crate::check::signature::Refusal;
use ::pgp::types::KeyDetails;

/// How the expiry of the key is judged.
///
/// The caller names one, always: there is no default, so a new caller never gets the weaker rule by silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExpiry {
    /// At the signature's creation time: a key that expired LATER still verifies what it signed while valid (a self-update, a
    /// published file that must stay verifiable). A leaked key is handled by revocation and catalog freshness.
    AtSigning,
    /// Also at the caller's `now`: a key (primary and signing subkey) that is expired now is refused although the signature was made
    /// while it was valid. For an install that runs the package's code with the person's rights.
    AtNow,
}

/// Refuses a signature made before the key existed or after the key (or its primary) expired.
pub(super) struct KeyValidAtSigning;

/// Refuses a key (and its signing subkey) that is expired at the caller's `now` (only with [`KeyExpiry::AtNow`]).
pub(super) struct KeyValidAtNow;

/// `Ok` when a key created at `created` with the expiry of `binding` is valid at `t`.
fn valid_at(created: u64, binding: Option<&Signature>, t: u64) -> Result<(), Refusal> {
    if created > t {
        return Err(Refusal::BadTime);
    }
    let lifetime = binding
        .and_then(Signature::key_expiration_time)
        .map_or(0, |d| u64::from(d.as_secs()));
    if lifetime > 0 && created.saturating_add(lifetime) <= t {
        return Err(Refusal::KeyExpired);
    }
    Ok(())
}

impl KeyRule for KeyValidAtSigning {
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        let t = c.signed_at().ok_or(Refusal::BadTime)?;
        valid_at(
            created_secs(c.primary.created_at()),
            newest_self_signature(c.primary),
            t,
        )?;
        if c.sub.is_some() {
            valid_at(component_created(c), c.binding(), t)?;
        }
        Ok(())
    }
}

impl KeyRule for KeyValidAtNow {
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        valid_at(
            created_secs(c.primary.created_at()),
            newest_self_signature(c.primary),
            c.now,
        )?;
        if c.sub.is_some() {
            valid_at(component_created(c), c.binding(), c.now)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_without_binding_never_expires_but_must_exist_before_t() {
        assert_eq!(valid_at(10, None, 10), Ok(()));
        assert_eq!(valid_at(11, None, 10), Err(Refusal::BadTime));
    }
}
