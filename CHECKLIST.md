# Checklist fs-operator-signature-tuf

- [ ] 28.12. Push to the repo `fs-operator-signature` once fs-format-tuf is in the index (or by path patch), CI, rows A3 + A4 on the renamed sha, stock entry for sealed-constructor (needs the repository_id).
- [ ] The rollback state (`TufState`, `TufRecord`) becomes an object of its own, the catalog consumers switch in the same wave.
- [ ] Replacing a root out of band, typed scratch place, built-in root as data, Display for the errors (old cards of the lineage).
- [ ] 28.12. Trust policy as a settings object (A1 + A2 joint, user items 15-16, text: `.scratch/ideas/PAPER-operators-a3-2026-12-24.md` last section): the catalog's trust policy (the release key record, the accepted algorithms) is an object that extends `Settings` and `OperatorSettings` and is handed to this operator as an input; the operator never reads a file or calls the settings module. Floors are code floors a setting may only tighten (a looser value is refused); every value read is COPIED into the verdict record, so a replay reads the recorded value. Waits for the parent kind `operator-settings` (home of the operator trait, open with S).
