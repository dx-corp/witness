use super::proof_support::{census, key};
use std::fs;
use witness::{chain, output};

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
