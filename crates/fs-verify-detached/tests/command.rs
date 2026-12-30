//! Pattern: Arrange-Act-Assert (the built command) – a file signed by the operator `openpgp-detached-sign` with a throwaway key, then
//! `fs-verify-detached` run as a process: the line it prints and its exit code.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_sign::testkeys::{
    PURPOSE_NOTATION, ed25519_with_subkey, fingerprint, public, secret,
};
use fs_operator_signature_sign::{OpenPgpSign, SignClaim, SigningKey};

const DATA: &[u8] = b"the bytes of SHA256SUMS.txt\n";
const DAY: u32 = 86_400;

fn now() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    u32::try_from(secs).unwrap()
}

/// A fresh folder below the test temp folder of cargo with `data`, its signature for `package` and the public key; and the
/// fingerprint of the signer.
fn signed_folder(row: &str) -> (PathBuf, String) {
    let at = now();
    let key = ed25519_with_subkey(at - DAY, None);
    let claim = SignClaim {
        data: DATA.to_vec(),
        key: SigningKey::from_armored(secret(&key), None),
        purpose: "package".to_owned(),
        purposes: vec!["catalog".to_owned(), "package".to_owned()],
        notation_name: PURPOSE_NOTATION.to_owned(),
        // ten minutes ahead: rPGP stamps the self-signatures of a generated key with the clock, so the signature must come after
        // them; the verify operator allows a creation time up to a day ahead of the command's clock
        at: u64::from(at + 600),
        max_data: 1024,
    };
    let Outcome::Yes(signature) = OpenPgpSign.decide(&claim) else {
        panic!("the signing operator refused")
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fs-verify-detached-{row}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("data"), DATA).unwrap();
    fs::write(dir.join("data.asc"), signature.armored()).unwrap();
    fs::write(dir.join("key.asc"), public(&key)).unwrap();
    (dir, fingerprint(&key))
}

fn run(dir: &Path, data: &str, purpose: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fs-verify-detached"))
        .arg(dir.join(data))
        .arg(dir.join("data.asc"))
        .arg(dir.join("key.asc"))
        .arg(purpose)
        .output()
        .unwrap()
}

fn said(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn a_good_signature_prints_the_fingerprint_and_exits_0() {
    let (dir, fingerprint) = signed_folder("good");
    let output = run(&dir, "data", "package");
    let data = dir.join("data");
    assert_eq!(
        said(&output),
        format!(
            "verified {} fingerprint {fingerprint} purpose package\n",
            data.display()
        )
    );
    assert_eq!(output.status.code(), Some(0));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn another_purpose_is_refused_with_purpose_mismatch_and_exits_1() {
    let (dir, _) = signed_folder("purpose");
    let output = run(&dir, "data", "catalog");
    assert_eq!(said(&output), "refused purpose-mismatch\n");
    assert_eq!(output.status.code(), Some(1));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn tampered_data_is_refused_with_signature_invalid_and_exits_1() {
    let (dir, _) = signed_folder("tampered");
    fs::write(dir.join("data"), b"other bytes\n").unwrap();
    let output = run(&dir, "data", "package");
    assert_eq!(said(&output), "refused signature-invalid\n");
    assert_eq!(output.status.code(), Some(1));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_missing_file_exits_2_and_says_which() {
    let (dir, _) = signed_folder("missing");
    let output = run(&dir, "no-such-file", "package");
    assert_eq!(said(&output), "");
    assert!(String::from_utf8_lossy(&output.stderr).contains("no-such-file"));
    assert_eq!(output.status.code(), Some(2));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_wrong_call_exits_2_with_the_usage() {
    let output = Command::new(env!("CARGO_BIN_EXE_fs-verify-detached"))
        .args(["only", "two"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("usage: fs-verify-detached"));
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_signature_over_the_limit_is_refused_by_the_operator() {
    let (dir, _) = signed_folder("large");
    fs::write(dir.join("data.asc"), vec![b'A'; 64 * 1024 + 1]).unwrap();
    let output = run(&dir, "data", "package");
    assert_eq!(said(&output), "refused claim-too-large\n");
    assert_eq!(output.status.code(), Some(1));
    fs::remove_dir_all(dir).unwrap();
}
