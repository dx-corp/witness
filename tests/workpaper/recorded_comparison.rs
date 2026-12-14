use super::workpaper_support::{DIFFERENT, MEMBERS, OBSERVED, example, key};
use crate::support;
use std::fs;
use witness::output;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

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
