# fs-verify-detached

The command that verifies one detached OpenPGP signature of one file, for a release or an installer step that holds a file, its `.asc` and the public key:

```
fs-verify-detached <data-file> <signature.asc> <public-key.asc> <purpose>
```

1. Every decision is the operator `openpgp-detached` of `fs-operator-signature-openpgp`; the command reads the three files and the clock (the one place of this family that reads a clock) and hands the operator one claim with the one key and the asked purpose.
2. Yes: prints `verified <data-file> fingerprint <FINGERPRINT> purpose <purpose>` and exits 0. No: prints `refused <code>` with a code of the operator's closed set and exits 1. A wrong call or a file that cannot be read exits 2 with the reason on stderr.
3. Bounded reads: the signature (64 KiB) and the key (256 KiB) by the operator's limits, the data by 1 GiB; over a limit is `refused claim-too-large`.
4. No `gpg`, no key ring, no network; pure Rust, the same on Linux and Windows.

Not published (`publish = false`); written with AI help (Claude Opus 5.5).
