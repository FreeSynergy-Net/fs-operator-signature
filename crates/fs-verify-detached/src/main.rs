//! Pattern: Command (a thin shell around the operator `openpgp-detached`) – verifies one detached signature of one file.
//!
//! `fs-verify-detached <data-file> <signature.asc> <public-key.asc> <purpose>`
//!
//! # Guarantees
//! 1. Every decision is the operator's: this command reads the three files, reads the clock (the one place of the family that does)
//!    and hands the operator one `SignatureClaim` with the one key and the asked purpose.
//! 2. A yes prints `verified <data-file> fingerprint <FINGERPRINT> purpose <purpose>` and exits 0; a no prints `refused <code>` with a
//!    code of the closed set of the operator and exits 1; a wrong call or a file that cannot be read exits 2. Nothing else exits 0.
//! 3. The reads are bounded: the signature and the key by the operator's limits (one byte more is read, so the operator itself refuses
//!    `claim-too-large`), the data by [`MAX_DATA_BYTES`]. No `gpg`, no key ring, no network; pure Rust, the same on Linux and Windows.

use std::fs::File;
use std::io::{self, Read};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_openpgp::{
    Code, KeyExpiry, MAX_ARMORED_KEY_BYTES, MAX_SIGNATURE_BYTES, OpenPgpSignature, SignatureClaim,
};

/// The largest data file this command verifies, in bytes; a larger one is refused as `claim-too-large`.
const MAX_DATA_BYTES: u64 = 1024 * 1024 * 1024;

const USAGE: &str =
    "usage: fs-verify-detached <data-file> <signature.asc> <public-key.asc> <purpose>";

/// Why the command ends before or instead of a decision.
enum Stop {
    /// A wrong call or a file that cannot be read: exit 2.
    Usage(String),
    /// A no with a code of the operator's closed set: exit 1.
    Refused(String),
}

/// At most `limit + 1` bytes of the file at `path`: one byte more than allowed tells the caller that the file is too large.
fn read_bounded(path: &str, limit: u64) -> Result<Vec<u8>, Stop> {
    let cannot = |error: io::Error| Stop::Usage(format!("cannot read {path}: {error}"));
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(cannot)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    Ok(bytes)
}

fn limit(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn now() -> Result<u64, Stop> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .map_err(|_| Stop::Refused(Code::BadTime.as_str().to_owned()))
}

fn run(arguments: &[String]) -> Result<String, Stop> {
    let [data_path, signature_path, key_path, purpose] = arguments else {
        return Err(Stop::Usage(USAGE.to_owned()));
    };
    if purpose.is_empty() {
        return Err(Stop::Usage(format!("{USAGE}\nthe purpose is empty")));
    }
    let data = read_bounded(data_path, MAX_DATA_BYTES)?;
    let signature = read_bounded(signature_path, limit(MAX_SIGNATURE_BYTES))?;
    let key = read_bounded(key_path, limit(MAX_ARMORED_KEY_BYTES))?;
    if limit(data.len()) > MAX_DATA_BYTES {
        return Err(Stop::Refused(Code::ClaimTooLarge.as_str().to_owned()));
    }
    // an armored key is text; bytes that are no text are an unreadable key set, the operator's `key-unknown`
    let key =
        String::from_utf8(key).map_err(|_| Stop::Refused(Code::KeyUnknown.as_str().to_owned()))?;
    let claim = SignatureClaim {
        data,
        signature: Some(signature),
        keys: vec![key],
        at: now()?,
        purpose: Some(purpose.clone()),
        // a published file stays verifiable after the later expiry of its key (the install judges the key at its own `now`)
        key_expiry: KeyExpiry::AtSigning,
    };
    match OpenPgpSignature.decide(&claim) {
        Outcome::Yes(fingerprint) => Ok(format!(
            "verified {data_path} fingerprint {} purpose {purpose}",
            fingerprint.0
        )),
        Outcome::No(refusal) => Err(Stop::Refused(refusal.code)),
        // the operator always decides; an answer without a decision fails closed
        Outcome::Nothing | Outcome::NotYet(_) => Err(Stop::Refused("not-decided".to_owned())),
    }
}

fn main() -> ExitCode {
    let arguments: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string().ok())
        .collect();
    let answer = arguments.map_or_else(
        || {
            Err(Stop::Usage(format!(
                "{USAGE}\nan argument is not valid text"
            )))
        },
        |arguments| run(&arguments),
    );
    match answer {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(Stop::Refused(code)) => {
            println!("refused {code}");
            ExitCode::from(1)
        }
        Err(Stop::Usage(text)) => {
            eprintln!("{text}");
            ExitCode::from(2)
        }
    }
}
