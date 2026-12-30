# fs-operator-signature-sign

The OpenPGP signing operator of FreeSynergy (kind `openpgp-detached-sign`). `OpenPgpSign` takes a `SignClaim` (the bytes, the opaque `SigningKey`, the purpose and the list of allowed purposes, the notation name, the time and the size bound) and answers `Yes(DetachedSignature)` (the armored detached signature and the fingerprint of the primary key of the signer) or `No` with a stable code. Its counterpart is the verify operator `openpgp-detached` in `fs-operator-signature-openpgp`: what this crate signs, that one accepts with the same fingerprint.

The vault calls this crate; no workflow holds a raw secret.

## Hard rules

1. OpenPGP v4 keys only (a v6 key is `key-version-unsupported`); algorithms Ed25519 (legacy EdDSA) and RSA of at least 3072 bits only (anything else is `weak-algorithm`; the RFC 9580 Ed25519 and Ed448 ids come with v6 keys, later).
2. The signing subkey that is valid at the claim's time signs (the newest one), else the primary key when its own flags allow signing. A key that is revoked, expired or not yet valid at that time is `key-unusable`; a wrong or missing passphrase is `key-locked`.
3. Pure and deterministic: no clock (the creation time is the claim's `at`), no randomness, no file, no key ring, no `gpg` binary, no network. The same claim gives the same bytes.
4. The purpose is written as a HASHED, NON-critical notation (`purpose@freesynergy.net=<purpose>` with the usual notation name), so rpm, dnf, apt and gpg still verify the same `.asc`. The issuer is the fingerprint of the signing component.
5. The allowed purposes, the notation name and the size bound are DATA of the claim; the operator refuses what breaks them (`purpose-unknown`, `bad-notation`, `data-too-large`). The key text (`key-too-large`) and the purpose list are bounded by constants.
6. The secret key text and the passphrase are moved into zeroizing wrappers and wiped on drop; `SigningKey` has no `Debug`, `Display`, `Clone` or serde. The secret key packets of rPGP wipe their secret parameters on drop as well.

## Codes

`key-unusable`, `key-locked`, `key-version-unsupported`, `weak-algorithm`, `purpose-unknown`, `bad-notation`, `data-too-large`, `key-too-large`, `bad-time`, `sign-failed`.

## Tests

The throwaway test keys sit behind the feature `testkeys`: only `[dev-dependencies]` switch it on, and a build without debug assertions (a release build) refuses it at compile time. The interop row signs and runs `gpg --verify` with the public key; without `gpg` on PATH it prints SKIPPED with the reason. `gpg` is a test tool only.

Licence: MIT OR Apache-2.0. Written with the help of an AI assistant (Claude).
