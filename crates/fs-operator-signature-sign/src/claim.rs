//! Pattern: Value Object – what goes into the signing operator ([`SignClaim`], with the opaque [`SigningKey`]) and what comes out of it
//! ([`DetachedSignature`]).
//!
//! # Guarantees
//! 1. The secret key text and the passphrase are held in zeroizing wrappers: their bytes are overwritten when the key is dropped.
//! 2. [`SigningKey`] has no `Debug`, `Display`, `Clone` or serde: a secret cannot be printed, copied or written out by accident.
//! 3. The `Debug` of [`SignClaim`] names the key as redacted and shows only the length of the data.

use std::fmt;

use zeroize::Zeroizing;

/// The secret key that signs: an armored OpenPGP secret key and, when it is locked, its passphrase. Opaque: it can only be built and
/// handed to the operator. The text is moved in, never copied.
pub struct SigningKey {
    armored: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
}

impl SigningKey {
    /// A signing key from the armored secret key and its passphrase (`None` = the key is not locked).
    #[must_use]
    pub fn from_armored(secret_armored: String, passphrase: Option<String>) -> Self {
        Self {
            armored: Zeroizing::new(secret_armored),
            passphrase: passphrase.map(Zeroizing::new),
        }
    }

    /// The armored secret key text.
    pub(crate) fn armored(&self) -> &str {
        &self.armored
    }

    /// The passphrase bytes; empty when none was given.
    pub(crate) fn passphrase(&self) -> &[u8] {
        self.passphrase.as_ref().map_or(&[], |p| p.as_bytes())
    }
}

/// What is asked: sign `data` with `key` for `purpose` at the time `at`. Owned, no lifetimes. Every rule the caller sets is DATA here
/// (the allowed purposes, the notation name, the size bound); the operator refuses what breaks them.
pub struct SignClaim {
    /// The bytes to sign.
    pub data: Vec<u8>,
    /// The secret key that signs.
    pub key: SigningKey,
    /// What the signature is made FOR; it must be one of `purposes`.
    pub purpose: String,
    /// The purposes the caller allows (its list, for example the signing purposes of the release tool).
    pub purposes: Vec<String>,
    /// The name of the notation that carries the purpose, in the shape `name@domain` (for example `purpose@freesynergy.net`).
    pub notation_name: String,
    /// The time of signing, unix seconds; it is the creation time of the signature (no clock is read).
    pub at: u64,
    /// The largest `data` this caller signs, in bytes.
    pub max_data: u64,
}

impl fmt::Debug for SignClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignClaim")
            .field("data_len", &self.data.len())
            .field("key", &"<redacted>")
            .field("purpose", &self.purpose)
            .field("purposes", &self.purposes)
            .field("notation_name", &self.notation_name)
            .field("at", &self.at)
            .field("max_data", &self.max_data)
            .finish()
    }
}

/// The answer of a yes: the armored detached signature and the fingerprint of the PRIMARY key of the signer (upper-case hex, the
/// same value the verify operator of this family answers with, also when a subkey signed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignature {
    armored: String,
    fingerprint: String,
}

impl DetachedSignature {
    pub(crate) fn new(armored: String, fingerprint: String) -> Self {
        Self {
            armored,
            fingerprint,
        }
    }

    /// The armored detached signature (`-----BEGIN PGP SIGNATURE-----`).
    #[must_use]
    pub fn armored(&self) -> &str {
        &self.armored
    }

    /// The fingerprint of the primary key of the signer, upper-case hex.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The armored text, owned.
    #[must_use]
    pub fn into_armored(self) -> String {
        self.armored
    }
}
