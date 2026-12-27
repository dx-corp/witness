use super::workpaper_support::{example, key};
use std::fs;
use zip::CompressionMethod;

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
async fn replay_rejects_crlf_and_preserves_invalid_id_errors_after_duplicates() {
    let pem = key().public_key(true).unwrap();
    let mut sample = example(&key(), &pem, "Total supplied", true, false).await;
    for (list, error) in [
        ("example/alpha\r\nexample/bravo\n", "test list"),
        (
            "example/alpha\nexample/alpha\nexample/\tbravo\n",
            "empty or control-containing member ID",
        ),
    ] {
        sample.list = list.into();
        sample.zip(CompressionMethod::Deflated, |_| {});
        assert!(sample.replay(2).contains(error));
    }
}
