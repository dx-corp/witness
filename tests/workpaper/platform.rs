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
    verify_command(sample, code, change, &[])
}

fn verify_command(
    sample: &Example,
    code: i32,
    change: Option<(&str, &str)>,
    pins: &[&str],
) -> String {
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
    let out = cmd.args(pins).output().unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    if code == 2 {
        assert!(out.stdout.is_empty());
        String::from_utf8(out.stderr).unwrap()
    } else {
        String::from_utf8(out.stdout).unwrap()
    }
}

#[tokio::test]
async fn independently_kept_fingerprints_reject_another_validly_signed_snapshot() {
    let keys = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    let sample = example(
        &key(),
        &key().public_key(true).unwrap(),
        "Total supplied",
        true,
        false,
    )
    .await;
    let census = sha256(&fs::read(&sample.census).unwrap());
    let mut signed = record(&sample.list);
    let (index, proof) = sign(&sample, &keys, &signed);
    sample.write_zip(CompressionMethod::Stored, |_| {}, &index, Some(&proof));
    let id = format!("sha256:{}", sha256(&serde_jcs::to_vec(&signed).unwrap()));
    let pins = ["--census-sha256", &census, "--record-id", &id];
    assert!(verify_command(&sample, 0, None, &pins).contains("Both signed records match"));
    verify_command(&sample, 2, None, &pins[..2]);
    verify_command(&sample, 2, None, &pins[2..]);
    assert!(
        verify_command(
            &sample,
            2,
            None,
            &["--census-sha256", &"0".repeat(64), "--record-id", &id]
        )
        .contains("census file differs")
    );
    signed["tests"][0]["runs"][0]["generationId"] = json!("another-run");
    let (index, replacement) = sign(&sample, &keys, &signed);
    sample.write_zip(
        CompressionMethod::Stored,
        |_| {},
        &index,
        Some(&replacement),
    );
    verify(&sample, 0, None);
    assert!(verify_command(&sample, 2, None, &pins).contains("platform record differs"));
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

#[tokio::test]
async fn original_auditor_request_code_is_compared_with_the_signed_census() {
    let code = sha256(b"original request");
    let different_code = sha256(b"another request");
    let pem = key().public_key(true).unwrap();
    let sample = requested_example(&key(), &pem, "Unknown", true, false, Some(code.clone())).await;
    sample.zip(CompressionMethod::Stored, |_| {});
    let run = |sample: &Example, supplied: &str, verify_status: i32, replay_status: i32| {
        let mut verify = support::witness();
        verify
            .current_dir(sample.dir.path())
            .args(["verify", "evidence"]);
        for (mut command, status) in [(verify, verify_status), (sample.run(), replay_status)] {
            let out = command
                .args(["--public-key", "public-key.txt", "--challenge", supplied])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(status), "{out:?}");
            if status == 0 {
                assert!(
                    String::from_utf8(out.stdout)
                        .unwrap()
                        .contains("Signed request code matches")
                );
            } else {
                assert!(out.stdout.is_empty());
            }
        }
    };
    run(&sample, &code, 0, 0);
    // A well-formed mismatch is a verification failure, or an input error for replay.
    run(&sample, &different_code, 1, 2);
    run(&sample, "not-a-code", 2, 2);
    assert!(sample.replay(0).contains("Signed request code unchecked"));
    let historical = example(&key(), &pem, "Unknown", true, false).await;
    historical.zip(CompressionMethod::Stored, |_| {});
    run(&historical, &code, 1, 2);
    let invalid = support::witness()
        .args([
            "census",
            "github",
            "--challenge",
            "not-a-code",
            "--org",
            "example",
            "--out",
            ".",
            "--signer",
            "ed25519:unused",
        ])
        .env_remove("GITHUB_TOKEN")
        .current_dir(sample.dir.path())
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(
        String::from_utf8(invalid.stderr)
            .unwrap()
            .contains("64 lowercase hexadecimal")
    );
}

// Synthetic signed selection. The audit extends beyond the exported workpaper window.
#[tokio::test]
async fn standalone_and_workpaper_checks_keep_the_signed_snapshot_in_scope() {
    let keys = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    let sample = example(
        &key(),
        &key().public_key(true).unwrap(),
        "Unknown",
        false,
        false,
    )
    .await;
    let mut signed = record(&sample.list);
    signed["periodEnd"] = json!("2027-01-01T00:00:00Z");
    let (index, proof) = sign(&sample, &keys, &signed);
    sample.write_zip(CompressionMethod::Stored, |_| {}, &index, Some(&proof));
    let dir = sample.dir.path();
    fs::write(dir.join("synthetic.json"), proof).unwrap();
    fs::write(dir.join("synthetic.txt"), &sample.list).unwrap();
    let standalone = || {
        support::witness()
            .current_dir(dir)
            .args([
                "verify-assurance",
                "synthetic.json",
                "--members",
                "synthetic.txt",
                "--public-key",
                "audit.der",
                "--key-version",
                "version",
                "--organization-id",
                "org",
                "--workspace-id",
                "workspace",
            ])
            .output()
            .unwrap()
    };
    let result = standalone();
    assert!(result.status.success(), "{result:?}");
    let scope = String::from_utf8(result.stdout).unwrap();
    assert!(scope.contains("Company census and request code not checked"));
    assert!(scope.contains("audit-a") && scope.contains("EX-03") && scope.contains("repo-review"));
    let replay = verify(&sample, 1, None);
    assert!(replay.contains("signer marked the census incomplete"));
    for report in [scope, replay] {
        for field in [
            "2 selected from 3 test records",
            "GitHub organization example",
            CUTOFF,
            "2026-01-01T00:00:00Z",
            "2027-01-01T00:00:00Z",
            "full audit period or other organizations",
        ] {
            assert!(report.contains(field), "{report}");
        }
    }
    signed["periodEnd"] = json!(CUTOFF);
    let (_, invalid) = sign(&sample, &keys, &signed);
    fs::write(dir.join("synthetic.json"), invalid).unwrap();
    let rejected = standalone();
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
}
