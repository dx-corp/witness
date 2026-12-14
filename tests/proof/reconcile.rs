use super::proof_support::{census, key};
use std::{fs, path::Path};
use witness::{output, reconcile};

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
