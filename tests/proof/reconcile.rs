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

// Synthetic auditRecordExportColumns data. No customer inventories or keys.
#[tokio::test]
async fn audit_csv_qualifications_survive_name_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let path = output::write(
        census(&["example/a", "example/b"], true, "2026-01-01T00:00:00Z"),
        dir.path(),
        &key(),
    )
    .await
    .unwrap();
    let csv = dir.path().join("synthetic.csv");
    let run = |data: &str, code| {
        fs::write(&csv, data).unwrap();
        let output = crate::support::witness()
            .args(["reconcile", "--census"])
            .arg(&path)
            .arg("--population")
            .arg(&csv)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let header = "\u{feff}Record,Result,Reason,Values evaluated,Source record,Source data read,Last synced,Evaluated,Result since,Results as of,Result view,Source read partial,Results truncated,Population membership\r\n";
    let row = |name: &str, flags: &str| {
        format!(
            "example/{name},Pass,\"Synthetic, test only\",,github.repository {name},,,,,2026-01-01T00:00:00Z,{flags}\r\n"
        )
    };
    let a = row("a", "Historical,No,No,Known");
    let b = row("b", "Historical,No,No,Known");
    let good = format!("{header}{a}{b}");
    assert!(run(&good, 0).contains("Historical"));
    assert!(run(&good.replace("Historical", "Current"), 0).contains("Current"));
    for (flags, message) in [
        ("Historical,Yes,No,Known", "Source read partial"),
        ("Historical,No,Yes,Known", "Results truncated"),
        ("Historical,No,No,Unknown", "Population membership unknown"),
        ("Historical,No,No,", "Population membership unknown"),
        ("Unresolved,No,No,Known", "Result view unresolved"),
        ("Current,No,No,Known", "Multiple result times or views"),
    ] {
        let report = run(&format!("{header}{a}{}", row("b", flags)), 1);
        assert!(
            report.contains(message) && report.contains("matched 2"),
            "{report}"
        );
    }
    assert!(
        run(&format!("{header}{a}{}", b.replace("00Z", "01Z")), 1)
            .contains("Multiple result times")
    );
    assert!(run(&format!("{good}{a}"), 1).contains("Repeated record names"));
    assert!(run(header, 1).contains("No rows"));
    let diff = run(
        &format!("{header}{a}{}", row("c", "Historical,Yes,No,Known")),
        1,
    );
    assert!(diff.contains("example/b") && diff.contains("example/c"));
    run(&good.replace("Population membership", "Other"), 2);
    run(&good.replace("Reason", "Population membership"), 2);
    run(&good.replace("Reason", "Record"), 2);
}
