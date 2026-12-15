mod support;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer as _},
    pkcs8::EncodePublicKey,
};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Output};

const ACCOUNT: &str = "111111111111";
const FUNCTION: &str = "arn:aws:lambda:us-east-1:111111111111:function:example:1";
const KEY: &str = "arn:aws:kms:us-east-1:111111111111:key/example";
const CHALLENGE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SOURCE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const WINDOW_FROM: &str = "2026-01-01T00:00:00+00:00";
const START: &str = "2026-01-01T12:00:00+00:00";
const END: &str = "2026-01-01T12:01:00+00:00";
const WINDOW_UNTIL: &str = "2026-01-02T00:00:00+00:00";

struct Fixture {
    _dir: tempfile::TempDir,
    receipt: std::path::PathBuf,
    policy: std::path::PathBuf,
    public_key: std::path::PathBuf,
    signing_key: SigningKey,
    body: Value,
    page_hashes: [String; 3],
}

fn make_fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let receipt = dir.path().join("managed.json");
    let policy = dir.path().join("policy.json");
    let public_key = dir.path().join("kms-public-key.der");
    let signing_key = SigningKey::from_bytes((&[9; 32]).into()).unwrap();
    let public_key_der = signing_key.verifying_key().to_public_key_der().unwrap();
    fs::write(&public_key, public_key_der.as_bytes()).unwrap();

    let members = json!([
        {"id": ACCOUNT, "name": "Management", "status": "ACTIVE"},
        {"id": "222222222222", "name": "Production", "status": "ACTIVE"}
    ]);
    let page_hashes = ["d".repeat(64), "e".repeat(64), "f".repeat(64)];
    let body = json!({
        "procedure": "aws.organizations.accounts/v1",
        "source": SOURCE,
        "nonce": CHALLENGE,
        "function": FUNCTION,
        "account": ACCOUNT,
        "request": "lambda-request-001",
        "invoked_function_arn": FUNCTION,
        "aws_request_id": "lambda-request-001",
        "start": START,
        "end": END,
        "key": KEY,
        "organization": {
            "id": "o-example",
            "management_account": ACCOUNT,
            "caller_role": "management"
        },
        "pages": [
            {
                "request": "request-001",
                "response_body_sha256": page_hashes[0],
                "accounts": [members[0].clone()],
                "next_token": true
            },
            {
                "request": "request-002",
                "response_body_sha256": page_hashes[1],
                "accounts": [],
                "next_token": true
            },
            {
                "request": "request-003",
                "response_body_sha256": page_hashes[2],
                "accounts": [members[1].clone()],
                "next_token": false
            }
        ],
        "census": {"complete": true, "members": members},
        "gaps": [],
        "test": {"id": "all_accounts_active", "result": "PASS", "failing": []}
    });
    let policy_value = json!({
        "account": ACCOUNT,
        "function": FUNCTION,
        "key": KEY,
        "organization_id": "o-example",
        "trail_logging_since": "2025-12-31T00:00:00+00:00",
        "slots": [{
            "procedure": "organizations_accounts",
            "from": WINDOW_FROM,
            "until": WINDOW_UNTIL,
            "nonce": CHALLENGE,
            "scope": [ACCOUNT, "222222222222"]
        }]
    });
    fs::write(&policy, serde_json::to_vec(&policy_value).unwrap()).unwrap();
    write_receipt(&receipt, &signing_key, &body);
    Fixture {
        _dir: dir,
        receipt,
        policy,
        public_key,
        signing_key,
        body,
        page_hashes,
    }
}

fn write_receipt(path: &Path, key: &SigningKey, body: &Value) {
    let bytes = serde_json::to_vec(body).unwrap();
    let signature: Signature = key.sign(&bytes);
    let receipt = json!({
        "body": body,
        "signature": STANDARD.encode(signature.to_der().as_bytes())
    });
    fs::write(path, serde_json::to_vec(&receipt).unwrap()).unwrap();
}

fn run_with(fixture: &Fixture, challenge: &str, source: &str, extra: &[&str]) -> Output {
    support::witness()
        .arg("verify-managed-bundle")
        .arg(&fixture.receipt)
        .args(["--policy"])
        .arg(&fixture.policy)
        .args(["--public-key"])
        .arg(&fixture.public_key)
        .args(["--challenge", challenge, "--source-sha256", source])
        .args(extra)
        .output()
        .unwrap()
}

fn run(fixture: &Fixture, extra: &[&str]) -> Output {
    run_with(fixture, CHALLENGE, SOURCE, extra)
}

#[test]
fn verifies_the_organizations_receipt_contract_offline() {
    let fixture = make_fixture();
    let output = run(&fixture, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("SIGNATURE VALID aws.organizations.accounts/v1"));
    assert!(
        stdout
            .contains("TEST all_accounts_active PASS - 2 accounts, 0 not ACTIVE, census complete")
    );
    assert!(stdout.contains("ACCOUNT Management 111111111111 ACTIVE"));
    assert!(stdout.contains("ACCOUNT Production 222222222222 ACTIVE"));
    assert!(stdout.contains("STATES enumeration=COMPLETE reconciliation=VERIFIED control=PASS population_assurance=ESTABLISHED"));
    assert!(stdout.contains("hashes cannot be recomputed offline"));
    assert!(!stdout.contains(SOURCE));
    assert!(!stdout.contains(&fixture.page_hashes[0]));
    assert!(!stdout.contains("request-001"));
}

#[test]
fn accepts_kms_public_keys_in_der_and_pem() {
    let fixture = make_fixture();
    assert!(run(&fixture, &[]).status.success());

    let public_key = fixture
        .signing_key
        .verifying_key()
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .unwrap();
    fs::write(&fixture.public_key, public_key).unwrap();
    assert!(run(&fixture, &[]).status.success());
}

#[test]
fn ignores_unsigned_metadata_outside_the_signed_body() {
    let fixture = make_fixture();
    let mut receipt: Value = serde_json::from_slice(&fs::read(&fixture.receipt).unwrap()).unwrap();
    receipt["comment"] = Value::String("not part of the signed body".to_owned());
    fs::write(&fixture.receipt, serde_json::to_vec(&receipt).unwrap()).unwrap();
    assert!(run(&fixture, &[]).status.success());
}

#[test]
fn verbose_output_shows_page_hashes_but_never_claims_member_hashes() {
    let fixture = make_fixture();
    let output = run(&fixture, &["--verbose"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(SOURCE));
    assert!(stdout.contains(CHALLENGE));
    assert!(stdout.contains("request-001"));
    assert!(stdout.contains("request-003"));
    assert!(stdout.contains(&fixture.page_hashes[0]));
    assert!(stdout.contains(&fixture.page_hashes[2]));
    assert!(!stdout.contains("Member SHA-256"));
}

#[test]
fn rejects_a_page_hash_tampered_without_the_kms_signature() {
    let fixture = make_fixture();
    let mut receipt = fs::read_to_string(&fixture.receipt).unwrap();
    receipt = receipt.replacen(&fixture.page_hashes[0], &"0".repeat(64), 1);
    fs::write(&fixture.receipt, receipt).unwrap();
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid signature"));
}

#[test]
fn rejects_a_signed_page_hash_with_invalid_form() {
    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["pages"][0]["response_body_sha256"] = Value::String("D".repeat(64));
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("lowercase SHA-256 digest"));
}

#[test]
fn checks_challenge_and_independently_pinned_collector_digest() {
    let fixture = make_fixture();
    let challenge = run_with(
        &fixture,
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        SOURCE,
        &[],
    );
    assert_eq!(challenge.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&challenge.stderr).contains("challenge"));

    let source = run_with(
        &fixture,
        CHALLENGE,
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        &[],
    );
    assert_eq!(source.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&source.stderr).contains("collector source digest"));
}

#[test]
fn page_members_must_reconcile_with_the_census() {
    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["census"]["members"][0]["name"] = Value::String("George".to_owned());
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GAP page members differ from the census"));
    assert!(stdout.contains("STATES enumeration=INCOMPLETE reconciliation=VERIFIED control=NOT_EVALUATED population_assurance=NOT_ESTABLISHED"));
}

#[test]
fn recomputes_a_failing_account_test_from_the_census() {
    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["census"]["members"][1]["status"] = Value::String("SUSPENDED".to_owned());
    body["pages"][2]["accounts"][0]["status"] = Value::String("SUSPENDED".to_owned());
    body["test"]["result"] = Value::String("FAIL".to_owned());
    body["test"]["failing"] = json!([body["census"]["members"][1].clone()]);
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("TEST all_accounts_active FAIL"));
    assert!(stdout.contains("STATES enumeration=COMPLETE reconciliation=VERIFIED control=FAIL population_assurance=ESTABLISHED"));
    assert!(stdout.contains("EXCEPTION Production 222222222222 SUSPENDED"));
}

#[test]
fn incomplete_census_and_independent_scope_differences_are_gaps() {
    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["pages"][2]["next_token"] = Value::Bool(true);
    body["census"]["complete"] = Value::Bool(false);
    body["census"]["error"] = Value::String("repeated cursor".to_owned());
    body["gaps"] = json!(["census incomplete: repeated cursor"]);
    body["test"]["result"] = Value::String("INCOMPLETE".to_owned());
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let incomplete = run(&fixture, &[]);
    assert_eq!(incomplete.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&incomplete.stdout)
            .contains("GAP census incomplete: repeated cursor")
    );

    let scope_fixture = make_fixture();
    let mut policy: Value =
        serde_json::from_slice(&fs::read(&scope_fixture.policy).unwrap()).unwrap();
    policy["slots"][0]["scope"] = json!([ACCOUNT, "222222222222", "333333333333"]);
    fs::write(&scope_fixture.policy, serde_json::to_vec(&policy).unwrap()).unwrap();
    let scope = run(&scope_fixture, &[]);
    assert_eq!(scope.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&scope.stdout)
            .contains("GAP in independent inventory, not in census: 333333333333")
    );
    assert!(String::from_utf8_lossy(&scope.stdout).contains("STATES enumeration=COMPLETE reconciliation=DIFFERS control=PASS population_assurance=NOT_ESTABLISHED"));
}

#[test]
fn rejects_duplicate_json_fields_and_receipts_outside_the_policy_window() {
    let fixture = make_fixture();
    let mut receipt = fs::read_to_string(&fixture.receipt).unwrap();
    let nonce = format!("\"nonce\":\"{CHALLENGE}\"");
    receipt = receipt.replacen(&nonce, &format!("{nonce},\"nonce\":\"{CHALLENGE}\""), 1);
    fs::write(&fixture.receipt, receipt).unwrap();
    let duplicate = run(&fixture, &[]);
    assert_eq!(duplicate.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("duplicate JSON field"));

    let window_fixture = make_fixture();
    let mut body = window_fixture.body.clone();
    body["start"] = Value::String("2026-01-03T00:00:00+00:00".to_owned());
    write_receipt(&window_fixture.receipt, &window_fixture.signing_key, &body);
    let outside_window = run(&window_fixture, &[]);
    assert_eq!(outside_window.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&outside_window.stderr).contains("outside expected window"));
}

#[test]
fn independent_scope_is_required_and_page_hashes_are_only_format_checked() {
    let fixture = make_fixture();
    let mut policy: Value = serde_json::from_slice(&fs::read(&fixture.policy).unwrap()).unwrap();
    policy["slots"][0].as_object_mut().unwrap().remove("scope");
    fs::write(&fixture.policy, serde_json::to_vec(&policy).unwrap()).unwrap();
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("GAP no independent inventory supplied"));
    assert!(
        stdout.contains("STATES enumeration=COMPLETE reconciliation=UNRECONCILED control=PASS population_assurance=NOT_ESTABLISHED")
    );

    let hash_fixture = make_fixture();
    let mut body = hash_fixture.body.clone();
    body["pages"][0]["response_body_sha256"] = Value::String("f".repeat(64));
    write_receipt(&hash_fixture.receipt, &hash_fixture.signing_key, &body);
    let output = run(&hash_fixture, &[]);
    assert!(
        output.status.success(),
        "page hash is signed but cannot be recomputed without raw response: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn policy_pins_organization_and_management_label_may_be_null() {
    let fixture = make_fixture();
    let mut policy: Value = serde_json::from_slice(&fs::read(&fixture.policy).unwrap()).unwrap();
    policy["organization_id"] = Value::String("o-other".to_owned());
    fs::write(&fixture.policy, serde_json::to_vec(&policy).unwrap()).unwrap();
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected organization"));

    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["organization"]["id"] = Value::Null;
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected organization"));

    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["organization"]["management_account"] = Value::Null;
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("ORGANIZATION o-example management None")
    );

    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["organization"]["caller_role"] = Value::String("unknown_role".to_owned());
    body["test"]["result"] = Value::String("INCOMPLETE".to_owned());
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains(
        "GAP caller is not the organization management account or a delegated administrator"
    ));
}

#[test]
fn requires_invocation_identity_to_match_signed_receipt_identity() {
    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["invoked_function_arn"] =
        Value::String("arn:aws:lambda:us-east-1:111111111111:function:example:2".to_owned());
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invocation fields differ"));

    let fixture = make_fixture();
    let mut body = fixture.body.clone();
    body["aws_request_id"] = Value::String("wrong-request".to_owned());
    write_receipt(&fixture.receipt, &fixture.signing_key, &body);
    let output = run(&fixture, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invocation fields differ"));
}

#[test]
fn cloudtrail_start_and_retained_s3_version_affect_review_status() {
    let trail_fixture = make_fixture();
    let mut policy: Value =
        serde_json::from_slice(&fs::read(&trail_fixture.policy).unwrap()).unwrap();
    policy["trail_logging_since"] = Value::String(WINDOW_FROM.to_owned());
    fs::write(&trail_fixture.policy, serde_json::to_vec(&policy).unwrap()).unwrap();
    let trail = run(&trail_fixture, &[]);
    assert_eq!(trail.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&trail.stdout)
            .contains("GAP CloudTrail logging began 2026-01-01T00:00:00+00:00")
    );

    let storage_fixture = make_fixture();
    let mut body = storage_fixture.body.clone();
    let key = format!("receipts/organizations_accounts/{CHALLENGE}.json");
    body["output"] = Value::String(format!("s3://example-receipts/{key}"));
    write_receipt(
        &storage_fixture.receipt,
        &storage_fixture.signing_key,
        &body,
    );
    let missing = run(&storage_fixture, &[]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&missing.stdout)
            .contains("GAP receipt bucket object version not recorded")
    );

    let sidecar = storage_fixture
        .receipt
        .parent()
        .unwrap()
        .join(format!("{CHALLENGE}.s3.json"));
    fs::write(
        &sidecar,
        serde_json::to_vec(&json!({
            "bucket": "example-receipts",
            "key": key,
            "version_id": "version-123"
        }))
        .unwrap(),
    )
    .unwrap();
    let retained = run(&storage_fixture, &[]);
    assert!(retained.status.success());
    assert!(
        String::from_utf8_lossy(&retained.stdout).contains("RETAINED S3 receipt version recorded")
    );

    let mut invalid_sidecar: Value = serde_json::from_slice(&fs::read(&sidecar).unwrap()).unwrap();
    invalid_sidecar["key"] = Value::String("different-key".to_owned());
    fs::write(&sidecar, serde_json::to_vec(&invalid_sidecar).unwrap()).unwrap();
    let mismatch = run(&storage_fixture, &[]);
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&mismatch.stderr)
            .contains("sidecar differs from the signed output location")
    );
}

#[test]
fn reports_log_validation_as_auditor_supplied_and_not_reexecuted() {
    let fixture = make_fixture();
    let mut policy: Value = serde_json::from_slice(&fs::read(&fixture.policy).unwrap()).unwrap();
    policy["log_validation"] = json!({"result": "valid", "through": END});
    fs::write(&fixture.policy, serde_json::to_vec(&policy).unwrap()).unwrap();
    let output = run(&fixture, &[]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains(
        "log integrity: validate-logs recorded valid through 2026-01-01T12:01:00+00:00 (auditor-supplied; not rerun by this tool)"
    ));
}
