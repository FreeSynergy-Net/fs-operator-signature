//! Pattern: Specification – the algorithms a key of this signer may have: Ed25519 in the legacy `EdDSA` form of v4 keys, and RSA of at
//! least [`MIN_RSA_BITS`] bits. Nothing else signs.
//!
//! # Guarantees
//! 1. The RFC 9580 algorithms Ed25519 and Ed448 (ids 27, 28) are [`Code::KeyVersionUnsupported`]: they come with v6 keys, later.
//! 2. Every other algorithm (DSA, ECDSA, `ElGamal`, short RSA, unknown) is [`Code::WeakAlgorithm`].

use pgp::ser::Serialize;
use pgp::types::{EddsaLegacyPublicParams, KeyDetails, PublicParams};

use crate::operator::Code;

/// The shortest RSA modulus that signs.
pub(crate) const MIN_RSA_BITS: u16 = 3072;

/// Bit length of an RSA modulus from the first two bytes of its serialised parameters (the MPI header).
fn rsa_bits(serialised: &[u8]) -> u16 {
    serialised
        .first_chunk::<2>()
        .map_or(0, |b| u16::from_be_bytes(*b))
}

/// `Ok` when the algorithm of `key` may sign.
///
/// # Errors
/// [`Code::KeyVersionUnsupported`] or [`Code::WeakAlgorithm`], see the module.
pub(super) fn allowed(key: &impl KeyDetails) -> Result<(), Code> {
    match key.public_params() {
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { .. }) => Ok(()),
        PublicParams::RSA(params) => match params.to_bytes() {
            Ok(bytes) if rsa_bits(&bytes) >= MIN_RSA_BITS => Ok(()),
            _ => Err(Code::WeakAlgorithm),
        },
        PublicParams::Ed25519(_) | PublicParams::Ed448(_) => Err(Code::KeyVersionUnsupported),
        _ => Err(Code::WeakAlgorithm),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rsa_length_is_read_from_the_mpi_header() {
        assert_eq!(rsa_bits(&[0x0C, 0x00, 0xFF]), 3072);
        assert!(rsa_bits(&[0x08, 0x00]) < MIN_RSA_BITS);
        assert!(rsa_bits(&[0x10, 0x00]) >= MIN_RSA_BITS);
        assert_eq!(rsa_bits(&[0x0C]), 0);
    }
}
