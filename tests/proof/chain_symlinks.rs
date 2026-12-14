use witness::chain;

#[cfg(unix)]
#[test]
fn chain_rejects_symlinks_before_parsing_an_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("entry.dsse.json")).unwrap();
    let error = chain::entries(dir.path()).err().expect("symlink rejected");
    assert_eq!(error.to_string(), "chain envelope must be a regular file");
}
