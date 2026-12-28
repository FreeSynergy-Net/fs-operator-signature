# Changelog

Version = tag.

## 0.1.0

Working version, only lightly tested, may change.

- First version of this repository (written with AI help: Claude Sonnet 5.5): the operator `tuf` of the signature family: the object `Tuf` (key `tuf`, `SourceTrust` of the contract `catalogs`) vouches for a catalog file through a TUF chain with a trusted root, kept rollback state (`TufState`, `MemoryState`) and root rotation with fast-forward recovery (TUF 5.3.11). Split from the former `fs-signing-tuf` 0.2.0 (the lineage of `fs-lib-tuf`); the files are read by `fs-format-tuf`.
