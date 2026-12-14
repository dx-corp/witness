mod support;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
use witness::{
    chain, digest,
    dsse::{self, Envelope},
    output, reconcile,
    signer::{self, Key},
    statement::{Collected, Statement},
};
fn key() -> Key {
    Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[7; 32]))
}
fn census(ids: &[&str], complete: bool, time: &str) -> Collected {
    let mut data = Collected::new("github", "org:example".into(), "repositories", "mock").unwrap();
    data.ids = ids.iter().map(|s| (*s).to_owned()).collect();
    data.predicate.complete = complete;
    data.predicate.traversal_complete = complete;
    data.predicate.observed_at = time.into();
    data
}
#[test]
fn fixed_digest_vectors() {
    // The format document is the single source for fixed, independently checkable vectors.
    let documented = include_str!("../docs/format.md");
    let vector = |input: &str| {
        documented
            .lines()
            .find(|line| line.starts_with(&format!("| {input} |")))
            .unwrap()
            .split('`')
            .nth_back(1)
            .unwrap()
    };
    assert_eq!(
        digest::sha256(&digest::members(vec![], false).unwrap()),
        vector("empty")
    );
    let ids = vec!["b".into(), "a".into(), "b".into()];
    assert_eq!(digest::members(ids, false).unwrap(), b"a\nb\n");
    assert_eq!(digest::sha256(b"a\nb\n"), vector("b,a,b"));
    assert_eq!(
        digest::members(
            vec!["Acme/Z".into(), "acme/z".into(), "ACME/A".into()],
            true
        )
        .unwrap(),
        b"acme/a\nacme/z\n"
    );
    assert!(digest::members(vec!["a\nb".into()], false).is_err());
}
#[test]
fn pae_spec_and_utf8_lengths() {
    assert_eq!(dsse::pae("", b""), b"DSSEv1 0  0 ");
    assert_eq!(
        dsse::pae("http://example.com/HelloWorld", b"hello world"),
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    );
    assert_eq!(dsse::pae("x", "é".as_bytes()), "DSSEv1 1 x 2 é".as_bytes());
}
#[tokio::test]
async fn ed25519_round_trip_payload_and_type_tamper() {
    let data = census(&[], true, "2026-01-01T00:00:00Z");
    let statement = Statement::new(data.predicate);
    let mut envelope = Envelope::sign(&statement, &key()).await.unwrap();
    let public = key().public_key(false).unwrap();
    envelope.verify(&public).unwrap();
    let original = envelope.payload.clone();
    let mut bytes = STANDARD.decode(&original).unwrap();
    let at = bytes.iter().position(|b| *b == b'g').unwrap();
    bytes[at] = b'h';
    envelope.payload = STANDARD.encode(bytes);
    assert!(envelope.verify(&public).is_err());
    envelope.payload = original;
    envelope.payload_type.push('x');
    assert!(envelope.verify(&public).is_err());
}
#[test]
fn kms_digest_mode_der_signature_offline() {
    use p256::{
        ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
        pkcs8::EncodePublicKey,
    };
    let key = SigningKey::from_slice(&[9; 32]).unwrap();
    let pae = dsse::pae(dsse::PAYLOAD_TYPE, b"synthetic statement");
    let sig: Signature = key.sign_prehash(&Sha256::digest(&pae)).unwrap();
    let public = key
        .verifying_key()
        .to_public_key_pem(Default::default())
        .unwrap();
    signer::verify(&public, &pae, sig.to_der().as_bytes()).unwrap();
    assert!(signer::verify(&public, b"changed", sig.to_der().as_bytes()).is_err());
}
#[tokio::test]
async fn reconcile_equal_missing_incomplete_and_real_export_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let population = dir.path().join("population.txt");
    let path = output::write(
        census(&["example/a", "example/b"], true, "2026-01-01T00:00:00Z"),
        dir.path(),
        &key(),
    )
    .await
    .unwrap();
    fs::write(&population, "EXAMPLE/B\nexample/a\n").unwrap();
    assert!(
        reconcile::compare(&path, &population, None, None)
            .unwrap()
            .equal()
    );
    fs::write(&population, "example/a\nexample/c\n").unwrap();
    let result = reconcile::compare(&path, &population, None, None).unwrap();
    assert_eq!(result.missing, ["example/b"]);
    assert_eq!(result.extra, ["example/c"]);
    assert!(!result.equal());
    let incomplete = output::write(
        census(&["example/a", "example/c"], false, "2026-01-01T01:00:00Z"),
        dir.path(),
        &key(),
    )
    .await
    .unwrap();
    assert!(
        !reconcile::compare(&incomplete, &population, None, None)
            .unwrap()
            .equal()
    );
    let real = output::write(
        census(&["dx-corp/eval2otel"], true, "2026-01-01T02:00:00Z"),
        dir.path(),
        &key(),
    )
    .await
    .unwrap();
    assert!(
        reconcile::compare(
            &real,
            Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/auditor-records.csv"
            )),
            None,
            None
        )
        .unwrap()
        .equal()
    );
}
#[tokio::test]
async fn chain_missing_tampered_gap_and_members_path_safety() {
    let dir = tempfile::tempdir().unwrap();
    let first = output::write(
        census(&[], true, "2026-01-01T00:00:00Z"),
        dir.path(),
        &key(),
    )
    .await
    .unwrap();
    let middle = output::write(
        census(&[], true, "2026-01-01T01:00:00Z"),
        dir.path(),
        &key(),
    )
    .await
    .unwrap();
    output::write(
        census(&[], true, "2026-01-03T00:00:00Z"),
        dir.path(),
        &key(),
    )
    .await
    .unwrap();
    chain::verify(dir.path(), None).unwrap();
    assert!(chain::verify(dir.path(), Some(std::time::Duration::from_secs(26 * 3600))).is_err());
    let bytes = fs::read(&middle).unwrap();
    fs::remove_file(&middle).unwrap();
    assert!(chain::verify(dir.path(), None).is_err());
    fs::write(&middle, bytes).unwrap();
    let mut bytes = fs::read(&first).unwrap();
    bytes.push(b' ');
    fs::write(&first, bytes).unwrap();
    assert!(chain::verify(dir.path(), None).is_err());
    for unsafe_name in ["../secret", "/secret", "a/b", "a\\b", ".", ""] {
        assert!(output::local_member(&first, unsafe_name).is_err());
    }
    #[cfg(unix)]
    {
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        assert!(output::local_member(&first, "escape").is_err());
    }
}
#[cfg(unix)]
#[test]
fn chain_rejects_symlinks_before_parsing_an_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("entry.dsse.json")).unwrap();
    let error = chain::entries(dir.path()).err().expect("symlink rejected");
    assert_eq!(error.to_string(), "chain envelope must be a regular file");
}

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

#[tokio::test]
async fn dsse_accepts_url_safe_unpadded_base64() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let statement = Statement::new(census(&[], true, "2026-01-01T00:00:00Z").predicate);
    let mut envelope = Envelope::sign(&statement, &key()).await.unwrap();
    envelope.payload = URL_SAFE_NO_PAD.encode(STANDARD.decode(&envelope.payload).unwrap());
    envelope.signatures[0].sig =
        URL_SAFE_NO_PAD.encode(STANDARD.decode(&envelope.signatures[0].sig).unwrap());
    envelope.verify(&key().public_key(false).unwrap()).unwrap();
}
