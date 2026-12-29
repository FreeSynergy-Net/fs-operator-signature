//! Pattern: Reader – what a detached signature says it was made FOR: the hashed notation `purpose@freesynergy.net` of the signature.
//! It reads, it never decides trust; the operator compares what it read with what the caller asked for.

use std::io::Cursor;

use pgp::composed::{Deserializable, DetachedSignature};

/// The name of the notation that carries the purpose.
pub const PURPOSE_NOTATION: &str = "purpose@freesynergy.net";

/// The purposes named in the HASHED area of the signature (the unhashed area is never looked at: anyone can write there).
///
/// # Errors
/// `()` when the signature cannot be read or a notation value is no text.
pub(crate) fn named(signature: &[u8]) -> Result<Vec<String>, ()> {
    let (parsed, _) =
        DetachedSignature::from_armor_single(Cursor::new(signature)).map_err(|_| ())?;
    let mut found = Vec::new();
    for notation in parsed.signature.notations() {
        if notation.name.as_ref() == PURPOSE_NOTATION.as_bytes() {
            let text = std::str::from_utf8(notation.value.as_ref()).map_err(|_| ())?;
            found.push(text.to_owned());
        }
    }
    Ok(found)
}
