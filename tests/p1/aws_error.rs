use super::p1_support::{Reply, cli, envelope, server, simulation};
use witness::{access::Observation, output};

#[test]
fn aws_page_error_is_signed_incomplete_and_sink_collision_fails() {
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    witness::signer::keygen(&seed).unwrap();
    let (endpoint, _, thread) = server(vec![
        simulation("iam:ListUsers", "explicitDeny", true),
        Reply {
            status: 403,
            body: "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>".into(),
            headers: String::new(),
        },
    ]);
    let out = temp.path().join("partial");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "iam:ListUsers,s3:ListAllMyBuckets",
            "--signer",
        ])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    thread.join().unwrap();
    let Observation::Access(s) = output::read(&envelope(&out))
        .unwrap()
        .observation()
        .unwrap()
    else {
        panic!()
    };
    assert!(!s.predicate.complete);
    assert!(
        s.predicate
            .incomplete_reason
            .unwrap()
            .contains("no access decision inferred")
    );
    assert!(matches!(
        s.predicate.checks[0].decision,
        witness::access::Decision::ExplicitDeny
    ));
    let (endpoint, requests, thread) = server(vec![
        simulation("iam:ListUsers", "allowed", false),
        Reply {
            status: 403,
            body: String::new(),
            headers: String::new(),
        },
        Reply {
            status: 412,
            body: String::new(),
            headers: String::new(),
        },
    ]);
    let out = temp.path().join("collision");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "iam:ListUsers",
            "--signer",
        ])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .args(["--s3", "s3://example-output/auditor"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    thread.join().unwrap();
    assert!(envelope(&out).is_file());
    assert!(
        requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .to_lowercase()
            .contains("if-none-match: *")
    );
}
