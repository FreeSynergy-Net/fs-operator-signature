# fs-operator-signature-tuf

The operator `tuf` of the signature family: `Tuf` (key `tuf`, `SourceTrust`) says whether a catalog file may be believed because a signed TUF chain (root steps, timestamp, snapshot, targets) lists exactly its bytes. The files are read by `fs-format-tuf` (it wraps `tough`, unchanged). It fetches nothing and stores nothing by itself: the rollback state sits behind `TufState` (an object of its own is a card).

Licence: MIT OR Apache-2.0. Written with the help of an AI assistant (Claude).
