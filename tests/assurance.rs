mod support;

use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rand::SystemRandom,
    rsa::{KeyPair as RsaKeyPair, KeySize},
    signature::{KeyPair, RSA_PKCS1_SHA256},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
use witness::assurance::{ALGORITHM, SIGNATURE_BYTES};

const KEY_VERSION: &str =
    "projects/test/locations/global/keyRings/test/cryptoKeys/audit/cryptoKeyVersions/1";
const ORGANIZATION: &str = "test-org";
const WORKSPACE: &str = "test-space";
const SIDE_CAR_SCHEMA: &str = "deixic-audit-population-sidecar/v1";
const RECORD_SCHEMA: &str = "deixic-assurance-record/v1";

fn fixture(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let members = b"example/a\nexample/b\n";
    let members_digest = hex::encode(Sha256::digest(members));
    let record = serde_jcs::to_vec(&json!({
        "schema": RECORD_SCHEMA,
        "auditId": "audit-123",
        "setDigest": "existing-set-digest",
        "witnessMembersSha256": members_digest,
        "witnessMembersTestObjectId": "test-object-123",
        "witnessMembersCount": 2,
        "witnessMembersAsOf": "2026-12-13T00:00:00Z",
    }))
    .unwrap();
    let record_json = String::from_utf8(record.clone()).unwrap();
    let record_id = format!("sha256:{}", hex::encode(Sha256::digest(&record)));
    let commitment = format!(
        r#"{{"schema":"deixic-assurance-digest/v1","sha256":"{:x}"}}"#,
        Sha256::digest(&record)
    );
    let statement = format!(
        r#"{{ "schema" : "deixic.audit-observation-signature/v1", "organization_id" : "{ORGANIZATION}", "workspace_id" : "{WORKSPACE}", "signing_key_version" : "{KEY_VERSION}", "observation" : {commitment} }}"#
    );
    let keys = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    let mut signature = [0_u8; SIGNATURE_BYTES];
    keys.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        statement.as_bytes(),
        &mut signature,
    )
    .unwrap();
    let signature_json = format!(
        r#"{{"algorithm":"{ALGORITHM}","signature":"{}","statement":{statement}}}"#,
        STANDARD.encode(signature)
    );
    let public_key: PublicKeyX509Der<'static> = keys.public_key().as_der().unwrap();
    let public_key = public_key.as_ref();
    let sidecar = format!(
        r#"{{"schema":"{SIDE_CAR_SCHEMA}","recordId":"{record_id}","witnessMembersSha256":"{members_digest}","recordJson":{},"signatureJson":{signature_json}}}"#,
        serde_json::to_string(&record_json).unwrap()
    );

    let sidecar_path = dir.join("population.assurance.json");
    let members_path = dir.join("population.members.txt");
    let public_key_path = dir.join("public-key.der");
    fs::write(&sidecar_path, sidecar).unwrap();
    fs::write(&members_path, members).unwrap();
    fs::write(&public_key_path, public_key).unwrap();
    (sidecar_path, members_path, public_key_path)
}

fn run(
    sidecar: &Path,
    members: &Path,
    key: &Path,
    key_version: &str,
    organization_id: &str,
    workspace_id: &str,
) -> std::process::Output {
    support::witness()
        .arg("verify-assurance")
        .arg(sidecar)
        .args(["--members"])
        .arg(members)
        .args(["--public-key"])
        .arg(key)
        .args([
            "--key-version",
            key_version,
            "--organization-id",
            organization_id,
        ])
        .args(["--workspace-id", workspace_id])
        .output()
        .unwrap()
}

#[test]
fn cli_verifies_signed_assurance_offline_and_rejects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let (sidecar, members, public_key) = fixture(dir.path());

    let verified = run(
        &sidecar,
        &members,
        &public_key,
        KEY_VERSION,
        ORGANIZATION,
        WORKSPACE,
    );
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let stdout = String::from_utf8(verified.stdout).unwrap();
    assert!(stdout.contains("Verified signed assurance record sha256:"));
    assert!(stdout.contains("Witness members digest matches "));
    assert!(stdout.contains("Repository scope and period coverage are unconfirmed"));
    assert!(stdout.contains("Company census and request code not checked"));
    assert!(stdout.contains("Cloud Audit Logs request reason: Deixic audit observation "));

    let original_sidecar = fs::read_to_string(&sidecar).unwrap();
    let mut tampered_signature = original_sidecar.clone();
    let signature_start = tampered_signature.find("\"signature\":\"").unwrap() + 13;
    let replacement = if tampered_signature.as_bytes()[signature_start] == b'A' {
        "B"
    } else {
        "A"
    };
    tampered_signature.replace_range(signature_start..signature_start + 1, replacement);
    fs::write(&sidecar, tampered_signature).unwrap();
    let invalid_signature = run(
        &sidecar,
        &members,
        &public_key,
        KEY_VERSION,
        ORGANIZATION,
        WORKSPACE,
    );
    assert_eq!(invalid_signature.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&invalid_signature.stderr)
            .contains("invalid observation signature")
    );

    fs::write(&sidecar, &original_sidecar).unwrap();
    fs::write(&members, b"example/a\nexample/changed\n").unwrap();
    let tampered_members = run(
        &sidecar,
        &members,
        &public_key,
        KEY_VERSION,
        ORGANIZATION,
        WORKSPACE,
    );
    assert_eq!(tampered_members.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&tampered_members.stderr)
            .contains("witness members digest does not match")
    );

    fs::write(&members, b"example/a\nexample/b\n").unwrap();
    let tampered_record = original_sidecar.replace("existing-set-digest", "modified-set-digest");
    fs::write(&sidecar, tampered_record).unwrap();
    let invalid_record_id = run(
        &sidecar,
        &members,
        &public_key,
        KEY_VERSION,
        ORGANIZATION,
        WORKSPACE,
    );
    assert_eq!(invalid_record_id.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&invalid_record_id.stderr)
            .contains("assurance recordId does not match recordJson")
    );

    fs::write(&sidecar, original_sidecar).unwrap();
    fs::write(&members, b"example/a\nexample/b\n").unwrap();
    let original_sidecar_text = fs::read_to_string(&sidecar).unwrap();
    let sidecar_fields: serde_json::Value = serde_json::from_str(&original_sidecar_text).unwrap();
    let original_record_id = sidecar_fields["recordId"].as_str().unwrap();
    let original_record_json = sidecar_fields["recordJson"].as_str().unwrap();
    let modified_record_json =
        original_record_json.replace("existing-set-digest", "modified-set-digest");
    let modified_record_id = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(modified_record_json.as_bytes()))
    );
    let signed_record_tamper = original_sidecar_text
        .replace("existing-set-digest", "modified-set-digest")
        .replace(original_record_id, &modified_record_id);
    fs::write(&sidecar, signed_record_tamper).unwrap();
    let invalid_commitment = run(
        &sidecar,
        &members,
        &public_key,
        KEY_VERSION,
        ORGANIZATION,
        WORKSPACE,
    );
    assert_eq!(invalid_commitment.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&invalid_commitment.stderr)
            .contains("signed observation does not commit to recordJson")
    );

    fs::write(&sidecar, original_sidecar_text).unwrap();
    let wrong_key = run(
        &sidecar,
        &members,
        &public_key,
        "projects/test/cryptoKeyVersions/2",
        ORGANIZATION,
        WORKSPACE,
    );
    assert_eq!(wrong_key.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&wrong_key.stderr)
            .contains("unexpected scope, schema, algorithm or signing key")
    );

    let wrong_organization = run(
        &sidecar,
        &members,
        &public_key,
        KEY_VERSION,
        "other-org",
        WORKSPACE,
    );
    assert_eq!(wrong_organization.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&wrong_organization.stderr)
            .contains("unexpected scope, schema, algorithm or signing key")
    );

    let wrong_workspace = run(
        &sidecar,
        &members,
        &public_key,
        KEY_VERSION,
        ORGANIZATION,
        "other-space",
    );
    assert_eq!(wrong_workspace.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&wrong_workspace.stderr)
            .contains("unexpected scope, schema, algorithm or signing key")
    );
}
