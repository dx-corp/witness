use super::p1_support::{Reply, cli, envelope, server, simulation};
use witness::{access::Observation, output};

#[test]
fn aws_access_and_s3_through_actual_cli() {
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    let public = witness::signer::keygen(&seed).unwrap();
    let replies = vec![
        simulation("s3:ListAllMyBuckets", "allowed", true),
        simulation("iam:ListUsers", "implicitDeny", false),
        Reply::xml(
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
        ),
        Reply::xml(""),
    ];
    let (endpoint, requests, thread) = server(replies);
    let out = temp.path().join("out");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "s3:ListAllMyBuckets,iam:ListUsers",
            "--signer",
        ])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .args(["--s3", "s3://example-output/auditor"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    thread.join().unwrap();
    let path = envelope(&out);
    let Observation::Access(s) = output::read(&path)
        .unwrap()
        .verify_observation(&public)
        .unwrap()
    else {
        panic!("wrong predicate")
    };
    assert!(s.predicate.complete);
    assert!(
        s.predicate
            .checks
            .iter()
            .all(|c| c.missing_context == ["aws:SourceIp"])
    );
    assert!(
        s.predicate
            .limitations
            .contains("supplied principal is only simulated")
    );
    let requests = requests.lock().unwrap();
    assert!(requests[0].contains("Action=SimulatePrincipalPolicy"));
    assert!(requests[1].contains("Marker=next"));
    assert!(requests[2].starts_with("GET ") && requests[2].contains("object-lock"));
    assert!(requests[3].starts_with("PUT ") && requests[3].contains("/example-output/auditor/"));
    assert!(requests[3].to_lowercase().contains("if-none-match: *"));
    assert!(String::from_utf8_lossy(&result.stdout).contains("Object Lock default retention"));
    let verify = cli(&endpoint, temp.path())
        .arg("verify")
        .arg(&path)
        .args(["--public-key", &public])
        .output()
        .unwrap();
    assert!(verify.status.success());
    println!(
        "Synthetic CLI: access aws + explicit S3 sink exit=0; offline verify exit=0; two simulation pages; mock-only output PUT with If-None-Match=*; no live permissions exercised."
    );
}
