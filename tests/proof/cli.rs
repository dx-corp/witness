use super::proof_support::census;
use crate::support;
use std::fs;
use witness::{
    output,
    signer::{self, Key},
};

#[test]
fn seed_is_private_and_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    let public = signer::keygen(&path).unwrap();
    assert_eq!(
        hex::decode(&public).unwrap().len(),
        ed25519_dalek::PUBLIC_KEY_LENGTH
    );
    assert_eq!(
        fs::read(&path).unwrap().len(),
        ed25519_dalek::SECRET_KEY_LENGTH
    );
    assert!(signer::keygen(&path).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[tokio::test]
async fn cli_exit_codes_and_offline_demo() {
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("demo.key");
    let generated = support::witness()
        .args(["keygen", "ed25519", "--out"])
        .arg(&seed)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let public = String::from_utf8(generated.stdout).unwrap();
    let signer = Key::load(&format!("ed25519:{}", seed.display()), None)
        .await
        .unwrap();
    let path = output::write(
        census(&["example/a", "example/b"], true, "2026-01-01T00:00:00Z"),
        dir.path(),
        &signer,
    )
    .await
    .unwrap();
    let verified = support::witness()
        .arg("verify")
        .arg(&path)
        .args(["--public-key", public.trim()])
        .output()
        .unwrap();
    assert!(verified.status.success());
    // A folder stands for its newest census list, so nobody types a filename.
    let by_folder = support::witness()
        .arg("verify")
        .arg(dir.path())
        .args(["--public-key", public.trim()])
        .output()
        .unwrap();
    assert!(by_folder.status.success());
    assert!(
        String::from_utf8(by_folder.stderr)
            .unwrap()
            .contains(path.file_name().unwrap().to_str().unwrap())
    );
    let empty = tempfile::tempdir().unwrap();
    assert!(
        !support::witness()
            .arg("verify")
            .arg(empty.path())
            .args(["--public-key", public.trim()])
            .output()
            .unwrap()
            .status
            .success()
    );
    let pop = dir.path().join("population.txt");
    fs::write(&pop, "example/a\n").unwrap();
    let result = support::witness()
        .args(["reconcile", "--census"])
        .arg(&path)
        .arg("--population")
        .arg(&pop)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("example/b")
    );
    fs::write(&pop, "example/a\nexample/b\n").unwrap();
    assert!(
        support::witness()
            .args(["reconcile", "--census"])
            .arg(dir.path())
            .arg("--population")
            .arg(&pop)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(
        support::witness()
            .args([
                "reconcile",
                "--census",
                "missing",
                "--population",
                "missing"
            ])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}
