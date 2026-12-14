use super::*;
use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rand::SystemRandom,
    rsa::{KeyPair as RsaKeyPair, KeySize},
    signature::{KeyPair, RSA_PKCS1_SHA256},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use witness::assurance::{ALGORITHM, SIGNATURE_BYTES, assurance_commitment};

const CUTOFF: &str = "2026-12-14T03:07:39Z";

fn record(list: &str) -> Value {
    json!({
        "schema":"deixic-assurance-record/v1", "auditId":"audit-a", "auditRevision":"4", "scopeRevision":"2",
        "periodStart":"2026-01-01T00:00:00Z", "periodEnd":"2026-12-20T00:00:00Z", "through":CUTOFF,
        "baselineSha256":sha256(b"test baseline"),
        "tests":[{"testObjectId":"repo-review","controlIds":["EX-03"],"testKey":"review/v1","runs":[{
            "generationId":"generation-1", "sourceFamily":"resource_family:github.repository", "resourceKind":"github.code.repository",
            "evaluatedAt":CUTOFF, "observedAt":CUTOFF, "collectionReceiptSha256":[sha256(b"receipt")], "collectionIssue":"none",
            "complete":true,"selectionComplete":true
        }]}],
        "witnessMembersSha256":sha256(list.as_bytes()), "witnessMembersTestObjectId":"repo-review",
        "witnessMembersAsOf":CUTOFF, "witnessMembersCount":2, "witnessGithubOrganization":"example", "witnessRosterCount":3
    })
}

fn sign(example: &Example, keys: &RsaKeyPair, record: &Value) -> (String, String) {
    let der: PublicKeyX509Der<'static> = keys.public_key().as_der().unwrap();
    fs::write(example.dir.path().join("audit.der"), der.as_ref()).unwrap();
    let bytes = serde_jcs::to_vec(record).unwrap();
    let record_id = format!("sha256:{}", sha256(&bytes));
    let statement = format!(
        r#"{{"schema":"deixic.audit-observation-signature/v1","organization_id":"org","workspace_id":"workspace","signing_key_version":"version","observation":{}}}"#,
        String::from_utf8(assurance_commitment(&bytes)).unwrap()
    );
    let mut signature = [0_u8; SIGNATURE_BYTES];
    keys.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        statement.as_bytes(),
        &mut signature,
    )
    .unwrap();
    let receipt = format!(
        r#"{{"algorithm":"{ALGORITHM}","signature":"{}","statement":{statement}}}"#,
        STANDARD.encode(signature)
    );
    // Embed the exact receipt; a second JSON serialization may reorder the signed statement.
    let proof = format!(
        r#"{{"schema":"deixic-audit-population-sidecar/v1","recordId":"{record_id}","recordJson":{},"witnessMembersSha256":{},"signatureJson":{receipt}}}"#,
        serde_json::to_string(&String::from_utf8(bytes).unwrap()).unwrap(),
        record["witnessMembersSha256"]
    );
    let index = json!({
        "auditId":"audit-a","controlId":"EX-03","auditRevision":"4","scopeRevision":"2",
        "witness":{"testObjectId":"repo-review","testKey":"review/v1","members":"test-repositories.txt",
            "assurance":"test-repositories.assurance.json","recordId":record_id}
    });
    (index.to_string(), proof)
}

fn verify(sample: &Example, code: i32, change: Option<(&str, &str)>) -> String {
    let mut cmd = sample.run();
    for (flag, value) in [
        ("--public-key", "public-key.txt"),
        ("--platform-key", "audit.der"),
        ("--key-version", "version"),
        ("--organization-id", "org"),
        ("--workspace-id", "workspace"),
        ("--audit-id", "audit-a"),
        ("--control-id", "EX-03"),
        ("--test-id", "repo-review"),
        ("--audit-revision", "4"),
        ("--scope-revision", "2"),
    ] {
        cmd.arg(flag)
            .arg(change.filter(|(f, _)| *f == flag).map_or(value, |(_, v)| v));
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    if code == 2 {
        assert!(out.stdout.is_empty());
        String::from_utf8(out.stderr).unwrap()
    } else {
        String::from_utf8(out.stdout).unwrap()
    }
}

#[tokio::test]
async fn two_independent_signatures_and_a_complete_engagement_are_required_in_strict_mode() {
    let keys = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    let pem = key().public_key(true).unwrap();
    for different in [true, false] {
        let sample = example(&key(), &pem, "Unknown", true, different).await;
        let (index, proof) = sign(&sample, &keys, &record(&sample.list));
        sample.write_zip(CompressionMethod::Deflated, |_| {}, &index, Some(&proof));
        let code = i32::from(different);
        let output = verify(&sample, code, None);
        assert!(output.contains("Platform signature, test list and engagement verified"));
        assert!(output.contains("GitHub total unknown"));
        assert!(output.contains("2 selected from 3 test records"));
        assert!(sample.replay(code).contains("Platform signature unchecked"));
        for field in [
            "--key-version",
            "--organization-id",
            "--workspace-id",
            "--audit-id",
            "--control-id",
            "--test-id",
            "--audit-revision",
            "--scope-revision",
        ] {
            verify(&sample, 2, Some((field, "11")));
        }
        sample.zip(CompressionMethod::Stored, |_| {});
        assert!(verify(&sample, 2, None).contains("missing signed platform"));
        for flag in ["--platform-key", "--workspace-id", "--audit-id"] {
            let out = sample
                .run()
                .args(["--public-key", "public-key.txt", flag, "x"])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
        }
    }
}

#[tokio::test]
async fn edited_zip_checksums_cannot_replace_a_signed_roster_or_change_the_cutoff() {
    let keys = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    let sample = example(
        &key(),
        &key().public_key(true).unwrap(),
        "Total supplied",
        true,
        false,
    )
    .await;
    let mut other_test = record(MEMBERS);
    other_test["tests"][0]["testKey"] = json!("other/v1");
    let mut partial = record(MEMBERS);
    partial["tests"][0]["runs"][0]["selectionComplete"] = json!(false);
    let mut invalid = vec![other_test, partial, record(DIFFERENT)];
    for (name, value) in [
        ("witnessMembersAsOf", json!(OBSERVED)),
        ("through", json!(OBSERVED)),
        ("witnessMembersCount", json!(1)),
        ("witnessGithubOrganization", json!("other")),
        ("auditRevision", json!("5")),
        ("periodStart", json!(CUTOFF)),
    ] {
        let mut changed = record(MEMBERS);
        changed[name] = value;
        invalid.push(changed);
    }
    for record in invalid {
        let (index, proof) = sign(&sample, &keys, &record);
        sample.write_zip(CompressionMethod::Stored, |_| {}, &index, Some(&proof));
        verify(&sample, 2, None);
    }
    let (index, proof) = sign(&sample, &keys, &record(MEMBERS));
    let changed = proof.replace("org\",", "wrong\",");
    assert_ne!(changed, proof);
    sample.write_zip(CompressionMethod::Deflated, |_| {}, &index, Some(&changed));
    verify(&sample, 2, None);
    let bad_index = index.replace("review/v1", "other/v1");
    sample.write_zip(
        CompressionMethod::Deflated,
        |_| {},
        &bad_index,
        Some(&proof),
    );
    verify(&sample, 2, None);
}
