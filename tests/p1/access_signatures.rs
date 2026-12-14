use witness::{access::Access, dsse::Envelope, output, signer::Key, statement::Statement};

#[tokio::test]
async fn access_signatures_chains_and_destination_validation() {
    let temp = tempfile::tempdir().unwrap();
    let key = Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[9; 32]));
    let mut data = Access::new(
        "aws",
        "account:123456789012".into(),
        "arn:aws:iam::123456789012:role/auditor".into(),
        "mock",
        "simulation only",
    )
    .unwrap();
    data.observed_at = "2026-01-01T00:00:00Z".into();
    let first = output::write_access(data.clone(), temp.path(), &key)
        .await
        .unwrap();
    data.observed_at = "2026-01-02T00:00:00Z".into();
    let second = output::write_access(data, temp.path(), &key).await.unwrap();
    witness::chain::verify(temp.path(), None).unwrap();
    let public = key.public_key(false).unwrap();
    output::read(&second)
        .unwrap()
        .verify_observation(&public)
        .unwrap();
    std::fs::remove_file(first).unwrap();
    assert!(witness::chain::verify(temp.path(), None).is_err());
    let mut envelope = output::read(&second).unwrap();
    envelope.payload_type.push('x');
    assert!(envelope.verify_observation(&public).is_err());
    for bad in [
        "https://example/a",
        "s3://example-output",
        "s3://example-output/../a",
        "s3://example-output/a?token=x",
        "s3://example-output/a//b",
        "s3://user@example-output/a",
        "s3://example-zone--x-s3/a",
        "s3://example-zone--xa-s3/a",
    ] {
        assert!(witness::sink::Destination::parse(bad).is_err());
    }
    for bad in ["s3:*", "*", "iam:ListUsers,invalid"] {
        assert!(witness::access::actions(bad).is_err());
    }
    assert!(witness::access::role_account("arn:aws:sts::123456789012:assumed-role/a/b").is_err());
    let env = Envelope::sign(
        &Statement::access(
            Access::new(
                "github",
                "org:example".into(),
                "github:installation/1".into(),
                "mock",
                "metadata only",
            )
            .unwrap(),
        ),
        &key,
    )
    .await
    .unwrap();
    assert!(env.statement().is_err());
}
