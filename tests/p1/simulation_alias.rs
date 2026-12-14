use super::p1_support::{cli, envelope, server, simulation};
use witness::{access::Observation, output};

#[test]
fn simulation_case_alias_cannot_hide_an_omitted_action() {
    assert!(
        witness::access::actions("s3:GetObject,ec2:DescribeInstances,route53:ListHostedZones")
            .is_ok()
    );
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    witness::signer::keygen(&seed).unwrap();
    let (endpoint, _, thread) = server(vec![
        simulation("s3:GetObject", "allowed", true),
        simulation("s3:getobject", "allowed", false),
    ]);
    let out = temp.path().join("out");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "s3:GetObject,s3:PutObject",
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
    assert!(s.predicate.incomplete_reason.unwrap().contains("duplicate"));
}
