#[path = "workpaper/platform.rs"]
mod platform;
mod support;

use ed25519_dalek::pkcs8::EncodePublicKey;
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::PathBuf, process::Command};
use witness::{
    digest::sha256,
    output,
    signer::{Key, Signer},
    statement::Collected,
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const MEMBERS: &str = "example/alpha\nexample/bravo\n";
const DIFFERENT: &str = "example/alpha\nexample/charlie\n";
const OBSERVED: &str = "2026-12-14T03:07:39.425939349Z";
const INDEX: &str = r#"{"auditId":"audit-a","controlId":"EX-03","documents":[]}"#;

// Same columns, two-test layout and comparison labels as a downloaded control
// workpaper. The original census, public key and ZIP are built locally per test.
struct Example {
    dir: tempfile::TempDir,
    census: PathBuf,
    manifest: &'static str,
    rows: String,
    list: String,
}

async fn example(
    key: &impl Signer,
    pem: &str,
    visibility: &str,
    finished: bool,
    different: bool,
) -> Example {
    requested_example(key, pem, visibility, finished, different, None).await
}

async fn requested_example(
    key: &impl Signer,
    pem: &str,
    visibility: &str,
    finished: bool,
    different: bool,
    challenge: Option<String>,
) -> Example {
    let dir = tempfile::tempdir().unwrap();
    let mut data = Collected::new("github", "org:example".into(), "repositories", "mock").unwrap();
    data.ids = MEMBERS.lines().map(String::from).collect();
    data.predicate.observed_at = OBSERVED.into();
    data.predicate.challenge = challenge;
    data.predicate.traversal_complete = finished;
    data.predicate.complete = finished && visibility != "Shortfall";
    data.predicate.coverage = match visibility {
        "Unknown" => "unknown",
        "Shortfall" => "shortfall",
        _ => "known_total",
    }
    .into();
    let census = output::write(data, &dir.path().join("evidence"), key)
        .await
        .unwrap();
    fs::write(dir.path().join("public-key.txt"), pem).unwrap();
    let spki = pem
        .lines()
        .filter(|s| !s.starts_with('-'))
        .collect::<String>();
    use base64::{Engine, engine::general_purpose::STANDARD};
    let key_hash = sha256(&STANDARD.decode(spki).unwrap());
    let list = if different { DIFFERENT } else { MEMBERS };
    let mut rows = String::from(
        "Test ID,Section,Record,Field,Value,Recorded by\r\n\
         repo-other,Test,other/v1,Test object,repo-other,Source\r\n\
         repo-review,Engagement,audit-a,Audit ID,audit-a,Source\r\n\
         repo-review,Engagement,audit-a,Evidence window start (UTC),2026-01-01T00:00:00.000Z,Source\r\n\
         repo-review,Engagement,audit-a,Evidence window end (UTC),2026-12-20T00:00:00.000Z,Source\r\n\
         repo-review,Control,EX-03,Control,\"Change review, GitHub\",Catalog\r\n\
         repo-review,Test,review/v1,Test object,repo-review,Source\r\n\
         repo-review,Population,Repositories,Source families,github.repository,Source\r\n\
         repo-review,Population,Repositories,Record kind,github.code.repository,Source\r\n",
    );
    let mut add = |field: &str, value: &str| {
        rows.push_str(&format!("repo-review,Witness comparison,repo-review,{field},{value},\"Local comparison, signature verified with the supplied key\"\r\n"));
    };
    add("GitHub organization", "example");
    add("Reported observation (UTC)", OBSERVED);
    add("Test records as of (UTC)", "2026-12-14T03:07:39.000Z");
    add("Public key SHA-256 (SPKI)", &key_hash);
    add("Signed file SHA-256", &sha256(&fs::read(&census).unwrap()));
    add("Members SHA-256", &sha256(MEMBERS.as_bytes()));
    add("Test repositories SHA-256", &sha256(list.as_bytes()));
    add("Listing finished", if finished { "Yes" } else { "No" });
    add("Visibility", visibility);
    add("Witness repositories", "2");
    add("Test repositories", "2");
    add("Matched by owner/name", if different { "1" } else { "2" });
    add("Scope", "Point in time");
    if different {
        add("Only in Witness", "example/bravo");
        add("Only in the test", "example/charlie");
    }
    Example {
        dir,
        census,
        manifest: r#"{"auditId":"audit-a","files":[]}"#,
        rows,
        list: list.into(),
    }
}

fn key() -> Key {
    Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[5; 32]))
}

impl Example {
    fn zip(&self, method: CompressionMethod, edit: impl FnOnce(&mut String)) {
        self.write_zip(method, edit, INDEX, None);
    }

    fn write_zip(
        &self,
        method: CompressionMethod,
        edit: impl FnOnce(&mut String),
        index: &str,
        proof: Option<&str>,
    ) {
        let mut file =
            ZipWriter::new(fs::File::create(self.dir.path().join("control.zip")).unwrap());
        let options = SimpleFileOptions::default().compression_method(method);
        file.add_directory("evidence/", options).unwrap();
        let mut sums = String::new();
        for (name, contents) in [
            ("evidence/note.txt", "private attachment"),
            ("manifest.json", self.manifest),
            ("control-index.json", index),
            ("workpaper.csv", self.rows.as_str()),
            ("test-repositories.txt", self.list.as_str()),
        ]
        .into_iter()
        .chain(proof.map(|receipt| ("test-repositories.assurance.json", receipt)))
        {
            file.start_file(name, options).unwrap();
            file.write_all(contents.as_bytes()).unwrap();
            sums.push_str(&format!("{}  {name}\n", sha256(contents.as_bytes())));
        }
        edit(&mut sums);
        file.start_file("WORKPAPER-SHA256SUMS", options).unwrap();
        file.write_all(sums.as_bytes()).unwrap();
        file.finish().unwrap();
    }

    fn run(&self) -> Command {
        let mut cmd = support::witness();
        cmd.current_dir(self.dir.path()).args([
            "reconcile",
            "--census",
            "evidence",
            "--workpaper",
            "control.zip",
        ]);
        cmd
    }

    fn replay(&self, code: i32) -> String {
        let out = self
            .run()
            .args(["--public-key", "public-key.txt"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        if code == 2 {
            assert!(out.stdout.is_empty(), "{out:?}");
            String::from_utf8(out.stderr).unwrap()
        } else {
            String::from_utf8(out.stdout).unwrap()
        }
    }
}

#[tokio::test]
async fn replay_matches_and_differences_using_the_original_files() {
    let pem = key().public_key(true).unwrap();
    let same = example(&key(), &pem, "Total supplied", true, false).await;
    same.zip(CompressionMethod::Stored, |_| {});
    let report = same.replay(0);
    assert!(report.contains("Audit audit-a · Control EX-03 · Test repo-review"));
    assert!(report.contains("Census signature and members verified"));
    assert!(report.contains("2 in Witness, 2 in the test, 2 matched"));
    assert!(report.contains("Repository names match."));
    assert!(!report.contains("private attachment"));
    assert!(!same.dir.path().join("evidence/note.txt").exists());

    let diff = example(&key(), &pem, "Total supplied", true, true).await;
    diff.zip(CompressionMethod::Deflated, |_| {});
    fs::write(
        diff.dir.path().join("public-key.txt"),
        key().public_key(false).unwrap(),
    )
    .unwrap();
    let report = diff.replay(1);
    assert!(report.contains("Repository comparison reproduced"));
    assert!(report.contains("2 in Witness, 2 in the test, 1 matched"));
    assert!(report.contains("Only in Witness\nexample/bravo\n"));
    assert!(report.contains("Only in the test\nexample/charlie\n"));
}

#[tokio::test]
async fn matching_names_do_not_imply_traversal_or_visibility() {
    let pem = key().public_key(true).unwrap();
    for (visibility, finished, code, expected) in [
        ("Unknown", true, 0, "GitHub total unknown"),
        ("Shortfall", true, 1, "visibility shortfall"),
        ("Unknown", false, 1, "Listing finished No"),
    ] {
        let sample = example(&key(), &pem, visibility, finished, false).await;
        sample.zip(CompressionMethod::Stored, |_| {});
        assert!(sample.replay(code).contains(expected));
    }
}

#[tokio::test]
async fn replay_requires_the_trusted_key_and_exact_census_pair() {
    let sample = example(
        &key(),
        &key().public_key(true).unwrap(),
        "Total supplied",
        true,
        false,
    )
    .await;
    sample.zip(CompressionMethod::Stored, |_| {});
    assert_eq!(sample.run().output().unwrap().status.code(), Some(2));
    let wrong = sample
        .run()
        .args(["--public-key", &"00".repeat(32)])
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(2));
    assert!(wrong.stdout.is_empty());
    // A file with the same name as an inline trusted key cannot replace it.
    let hex_key = key().public_key(false).unwrap();
    fs::write(sample.dir.path().join(&hex_key), "wrong key").unwrap();
    assert!(
        sample
            .run()
            .args(["--public-key", &hex_key])
            .output()
            .unwrap()
            .status
            .success()
    );
    for flag in ["--population", "--format", "--id-column"] {
        let out = sample
            .run()
            .args(["--public-key", "public-key.txt", flag, "raw"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
    let raw = support::witness()
        .current_dir(sample.dir.path())
        .args([
            "reconcile",
            "--census",
            "evidence",
            "--population",
            "public-key.txt",
            "--public-key",
            "public-key.txt",
        ])
        .output()
        .unwrap();
    assert_eq!(raw.status.code(), Some(2));
    assert!(raw.stdout.is_empty());
    fs::write(sample.dir.path().join("workpaper.csv"), &sample.rows).unwrap();
    for input in ["workpaper.csv", "control.zip"] {
        let out = support::witness()
            .current_dir(sample.dir.path())
            .args(["reconcile", "--census", "evidence", "--population", input])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--workpaper"));
    }
    let original = fs::read(&sample.census).unwrap();
    let statement = output::read(&sample.census).unwrap().statement().unwrap();
    fs::write(&sample.census, [original.as_slice(), b" "].concat()).unwrap();
    sample.replay(2); // Same signed payload, different original file.
    fs::write(&sample.census, original).unwrap();
    let members = sample
        .census
        .with_file_name(statement.predicate.members_ref);
    fs::write(&members, DIFFERENT).unwrap();
    assert!(sample.replay(2).contains("members digest mismatch"));
    fs::remove_file(&members).unwrap();
    sample.replay(2);
}

#[tokio::test]
async fn unsigned_checksums_cannot_substitute_for_replaying_the_recorded_comparison() {
    let mut sample = example(
        &key(),
        &key().public_key(true).unwrap(),
        "Total supplied",
        true,
        true,
    )
    .await;
    let original = sample.rows.clone();
    for (before, after) in [
        (
            "Only in Witness,example/bravo",
            "Only in Witness,example/other",
        ),
        (
            "Only in the test,example/charlie",
            "Only in Witness,example/charlie",
        ),
        ("Matched by owner/name,1", "Matched by owner/name,2"),
        ("Visibility,Total supplied", "Visibility,Unknown"),
        ("03:07:39.000Z", "03:07:40.000Z"),
        ("2026-12-20T00:00:00.000Z", OBSERVED),
        ("Test object,repo-review", "Test object,repo-other"),
        ("Control,EX-03", "Control,EX-04"),
        ("github.repository", "aws.account"),
        ("github.code.repository", "github.user"),
        ("GitHub organization,example", "GitHub organization,other"),
        ("Public key SHA-256 (SPKI),", "Public key SHA-256 (SPKI),f"),
        ("Members SHA-256,", "Members SHA-256,f"),
        ("Test repositories SHA-256,", "Test repositories SHA-256,f"),
    ] {
        sample.rows = original.replace(before, after);
        assert_ne!(sample.rows, original);
        sample.zip(CompressionMethod::Stored, |_| {});
        sample.replay(2);
    }
    sample.rows.clone_from(&original);
    sample.rows.push_str(original.lines().last().unwrap());
    sample.zip(CompressionMethod::Stored, |_| {});
    sample.replay(2);
    sample.rows = original;
    sample.list = MEMBERS.into();
    sample.zip(CompressionMethod::Stored, |_| {});
    sample.replay(2);
}

#[tokio::test]
async fn rejects_mixed_audits_and_invalid_repository_lists_even_with_new_checksums() {
    let mut sample = example(
        &key(),
        &key().public_key(true).unwrap(),
        "Total supplied",
        true,
        false,
    )
    .await;
    let original = sample.manifest;
    sample.manifest = r#"{"auditId":"another-audit","files":[]}"#;
    sample.zip(CompressionMethod::Stored, |_| {});
    assert!(sample.replay(2).contains("different audits"));
    sample.manifest = original;
    for list in [
        "",
        "example/alpha",
        "EXAMPLE/alpha\n",
        "example/alpha\nexample/alpha\n",
        "example/bravo\nexample/alpha\n",
    ] {
        sample.list = list.into();
        sample.zip(CompressionMethod::Stored, |_| {});
        assert!(sample.replay(2).contains("test list"));
    }
    sample.list = "another/alpha\n".into();
    sample.zip(CompressionMethod::Stored, |_| {});
    assert!(sample.replay(2).contains("different GitHub organization"));
}

#[tokio::test]
async fn checks_every_zip_entry_without_extracting() {
    let sample = example(
        &key(),
        &key().public_key(true).unwrap(),
        "Total supplied",
        true,
        false,
    )
    .await;
    sample.zip(CompressionMethod::Stored, |s| {
        *s = s.lines().skip(1).collect::<Vec<_>>().join("\n")
    });
    assert!(sample.replay(2).contains("missing from checksums"));
    sample.zip(CompressionMethod::Stored, |s| s.push_str(&s.clone()));
    assert!(sample.replay(2).contains("duplicate"));
    sample.zip(CompressionMethod::Stored, |s| s.insert(0, '0'));
    assert!(sample.replay(2).contains("checksum mismatch"));
    let path = sample.dir.path().join("control.zip");
    let mut archive = ZipWriter::new(fs::File::create(&path).unwrap());
    archive
        .add_symlink("linked.txt", "note.txt", SimpleFileOptions::default())
        .unwrap();
    archive.finish().unwrap();
    assert!(sample.replay(2).contains("unsafe workpaper entry"));
    fs::File::create(path)
        .unwrap()
        .set_len(256 * 1024 * 1024 + 1)
        .unwrap();
    assert!(sample.replay(2).contains("256 MiB"));
}

struct LocalP256(SigningKey);
impl Signer for LocalP256 {
    fn keyid(&self) -> String {
        "test-key".into()
    }
    async fn sign(&self, input: &[u8]) -> anyhow::Result<Vec<u8>> {
        let signature: Signature = self.0.sign_prehash(&Sha256::digest(input))?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

#[tokio::test]
async fn accepts_the_p256_spki_fingerprint_and_der_signature() {
    let key = LocalP256(SigningKey::from_slice(&[9; 32]).unwrap());
    let pem = key
        .0
        .verifying_key()
        .to_public_key_pem(Default::default())
        .unwrap();
    let sample = example(&key, &pem, "Total supplied", true, false).await;
    sample.zip(CompressionMethod::Stored, |_| {});
    sample.replay(0);
}
