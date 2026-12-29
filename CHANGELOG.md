# Changelog

Version = tag.

## 0.1.0

- The operator `openpgp-detached` (crate `fs-operator-signature-openpgp`; AI-assisted by Claude Sonnet 5.5; Added, security class: a gate): `OpenPgpSignature` takes an owned `SignatureClaim` (the signed bytes, the armored detached signature, the trusted armored keys, the caller's time in unix seconds, the asked purpose) and answers `Yes(Fingerprint)` of the primary key of the signer or `No` with one of twelve stable codes (`signature-missing`, `signature-invalid`, `key-unknown`, `not-a-signing-key`, `key-revoked`, `key-expired`, `signature-expired`, `weak-algorithm`, `wrong-signature-type`, `bad-time`, `purpose-mismatch`, `claim-too-large`). Pure: no clock, file or network; nothing is built in (no release key, no default trust): the keys are the claim's. A signature over 64 KiB, more than 16 keys or a key over 256 KiB is refused before anything is parsed. Every match on the check's outcome is exhaustive (a new rule cannot hide under another code). The OpenPGP check (key flags, revocation, expiry, algorithms, signature type, time) moved in from the former `fs-signing-openpgp` without a change of its rules; the old kernel objects and their tests are not part of it.
Working version, only lightly tested, may change.

- First version of this repository (written with AI help: Claude Sonnet 5.5): the operator `tuf` of the signature family: the object `Tuf` (key `tuf`, `SourceTrust` of the contract `catalogs`) vouches for a catalog file through a TUF chain with a trusted root, kept rollback state (`TufState`, `MemoryState`) and root rotation with fast-forward recovery (TUF 5.3.11). Split from the former `fs-signing-tuf` 0.2.0 (the lineage of `fs-lib-tuf`); the files are read by `fs-format-tuf`.
