//! Pattern: Adapter (`PgpVerifier`, rPGP behind it) and Specification (`SignaturePolicy`).
//!
//! Checks detached `OpenPGP` signatures (RFC 9580, RFC 4880). Trusts only the keys it is given (nothing is built in, no clock is read: the time is the caller's). Every cryptographic and key validity decision (expiry, revocation, key flags, algorithms) is made here.

mod components;
pub mod pgp;
mod rules;
pub mod signature;

pub use pgp::{KeyError, PgpVerifier};
pub use rules::KeyExpiry;
pub use signature::{Refusal, SignatureOutcome, SignaturePolicy};
