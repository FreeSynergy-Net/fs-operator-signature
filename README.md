# fs-operator-signature

The operators of the signature family: `openpgp-detached` (crate `fs-operator-signature-openpgp`) says whether a detached OpenPGP signature over given bytes holds for a set of public keys; `openpgp-detached-sign` and `openpgp-text-sign` (crate `fs-operator-signature-sign`) make such signatures with a key the caller passes in; `fs-verify-detached` is the command that runs the verify operator over files. All of them are operators of the contract `fs-core-operators`.

The TUF operator of the family (`tuf`, `SourceTrust`) is not in this repository: its contract still comes from frozen kernel crates, which the gates refuse.

Licence: MIT OR Apache-2.0. Written with the help of an AI assistant (Claude).
