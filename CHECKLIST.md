# Checklist fs-operator-signature-tuf

- [ ] 28.12. Push to the repo `fs-operator-signature` once fs-format-tuf is in the index (or by path patch), CI, rows A3 + A4 on the renamed sha, stock entry for sealed-constructor (needs the repository_id).
- [ ] The rollback state (`TufState`, `TufRecord`) becomes an object of its own, the catalog consumers switch in the same wave.
- [ ] Replacing a root out of band, typed scratch place, built-in root as data, Display for the errors (old cards of the lineage).
- [ ] 28.12. Trust policy as a settings object (A1 + A2 joint, user items 15-16, text: `.scratch/ideas/PAPER-operators-a3-2026-12-24.md` last section): the catalog's trust policy (the release key record, the accepted algorithms) is an object that extends `Settings` and `OperatorSettings` and is handed to this operator as an input; the operator never reads a file or calls the settings module. Floors are code floors a setting may only tighten (a looser value is refused); every value read is COPIED into the verdict record, so a replay reads the recorded value. Waits for the parent kind `operator-settings` (home of the operator trait, open with S).
- [ ] 29.12. `fs-operator-signature-openpgp`: the claim takes the signature and the keys as armored text; a thin adapter to the objects `fs-object-signature` and `fs-object-public-key` follows when the gates use them.
- [ ] 29.12. `fs-operator-signature-openpgp`: the release key is DATA of the tool or the core (a public-key record the caller passes in the claim); the crate has none built in (the fixtures of the tests hold a copy).
- [ ] 29.12. `fs-operator-signature-openpgp`: a code `key-set-unreadable` (today one unreadable key fails the whole set as `key-unknown`, closed on purpose).
- [ ] 29.12. Land head of this repository: no `.fs/ci-patch.toml` (fs-core-operators and fs-format-tuf by commit), a tracked Cargo.lock on the sparse Repository index, green at that sha: needs fs-core-operators and fs-format-tuf in the Repository first.
- [ ] 29.12. `fs-operator-signature-openpgp`: the data is hashed once per key component; filter by the issuer the signature names first (a speed card).
- [ ] 29.12. `fs-operator-signature-openpgp`: key expiry is judged at the creation time the signer wrote, so a leaked expired key can backdate a signature; bound it by the claim's `at` or by the key's revocation (a design card, security).
