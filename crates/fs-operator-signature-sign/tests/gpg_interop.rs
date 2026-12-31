//! Pattern: Arrange-Act-Assert (interoperability: a signature of `openpgp-detached-sign` passes `gpg --verify` with the public key, and
//! gpg shows the purpose notation). `gpg` is a TEST tool here only; the crate never calls it. Without `gpg` on PATH the row says
//! SKIPPED with the reason, it never passes silently. The gpg home is a private folder below the target's temp folder.

#![cfg(unix)]

mod support;

use std::fmt::Write;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fs_operator_signature_sign::testkeys::{
    PURPOSE_NOTATION, ed25519_with_subkey, fingerprint, public,
};
use pgp::types::KeyDetails;
use support::{DATA, DAY, NOW, claim, now, signed};

fn gpg_on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("gpg"))
        .find(|candidate| candidate.is_file())
}

fn private_home() -> PathBuf {
    let home =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("gpg-interop-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    home
}

fn gpg(gpg: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(gpg)
        .arg("--homedir")
        .arg(home)
        .args(["--batch", "--no-tty", "--no-auto-key-retrieve"])
        .args(args)
        .output()
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, b| {
        let _ = write!(text, "{b:02X}");
        text
    })
}

#[test]
fn gpg_verifies_the_detached_signature_and_shows_the_purpose_notation() {
    let Some(gpg_binary) = gpg_on_path() else {
        println!(
            "SKIPPED gpg_verifies_the_detached_signature_and_shows_the_purpose_notation: no `gpg` on PATH (install gnupg2 to run this row)"
        );
        return;
    };
    let key = ed25519_with_subkey(*NOW - DAY, None);
    // gpg refuses a signature from the future: this row signs at the clock, after the key's self-signatures
    let mut at_the_clock = claim(&key, None);
    at_the_clock.at = u64::from(now());
    let signature = signed(&at_the_clock);
    let home = private_home();
    let (key_file, data_file, signature_file) = (
        home.join("key.asc"),
        home.join("data"),
        home.join("data.asc"),
    );
    fs::write(&key_file, public(&key)).unwrap();
    fs::write(&data_file, DATA).unwrap();
    fs::write(&signature_file, signature.armored()).unwrap();

    let imported = gpg(
        &gpg_binary,
        &home,
        &["--import", key_file.to_str().unwrap()],
    );
    assert!(
        imported.status.success(),
        "import: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let verify = gpg(
        &gpg_binary,
        &home,
        &[
            "--status-fd",
            "1",
            "--verify-options",
            "show-notations",
            "--verify",
            signature_file.to_str().unwrap(),
            data_file.to_str().unwrap(),
        ],
    );
    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(&home)
        .args(["--kill", "all"])
        .output();
    let (status, shown) = (
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr),
    );
    assert!(
        verify.status.success(),
        "gpg --verify failed:\n{status}\n{shown}"
    );
    let subkey = hex(key.secret_subkeys[0].key.fingerprint().as_bytes());
    let valid = status
        .lines()
        .find(|l| l.starts_with("[GNUPG:] VALIDSIG "))
        .unwrap_or_default();
    assert!(valid.contains(&subkey), "signed by the subkey: {valid}");
    assert!(
        valid.ends_with(&fingerprint(&key)),
        "primary key fingerprint last: {valid}"
    );
    assert!(
        shown.contains(&format!("{PURPOSE_NOTATION}=package")),
        "gpg shows the notation:\n{shown}"
    );
    assert!(
        !shown.contains("critical"),
        "the notation is not critical:\n{shown}"
    );
    fs::remove_dir_all(&home).unwrap();
}
