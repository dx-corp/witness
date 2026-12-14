use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::io::Read;

pub const ALGORITHM: &str = "RSA_SIGN_PKCS1_3072_SHA256";
pub const SIGNATURE_BYTES: usize = 384;
pub const MAX_RECEIPT_BYTES: usize = 1024 * 1024 + 4096;
pub const MAX_SIDECAR_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PUBLIC_KEY_BYTES: usize = 1024;
const RECEIPT_SCHEMA: &str = "deixic.audit-observation-signature/v1";
const COMMITMENT_SCHEMA: &str = "deixic-assurance-digest/v1";
const ASSURANCE_SCHEMA: &str = "deixic-assurance-record/v1";
const SIDECAR_SCHEMA: &str = "deixic-audit-population-sidecar/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt<'a> {
    algorithm: &'a str,
    signature: String,
    #[serde(borrow)]
    statement: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement<'a> {
    schema: &'a str,
    organization_id: &'a str,
    workspace_id: &'a str,
    signing_key_version: &'a str,
    #[serde(borrow)]
    observation: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sidecar<'a> {
    schema: String,
    #[serde(rename = "recordId")]
    record_id: String,
    #[serde(rename = "witnessMembersSha256")]
    witness_members_sha256: String,
    #[serde(rename = "recordJson")]
    record_json: String,
    #[serde(borrow, rename = "signatureJson")]
    signature_json: &'a RawValue,
}

pub struct VerifiedAssurance {
    pub record_id: String,
    pub witness_members_sha256: String,
    pub members_bytes: u64,
    pub audit_log_reason: String,
}

struct VerifiedObservation {
    observation_json: String,
    audit_log_reason: String,
}

/// Domain-separated commitment to the exact canonical assurance record bytes.
pub fn assurance_commitment(record: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"schema":"{COMMITMENT_SCHEMA}","sha256":"{:x}"}}"#,
        Sha256::digest(record)
    )
    .into_bytes()
}

/// Verify a signed observation receipt without fetching keys or contacting the issuer.
pub fn verify_observation(
    receipt: &[u8],
    public_key_der: &[u8],
    expected_key_version: &str,
    expected_tenant: (&str, &str),
) -> Result<String> {
    Ok(verify_observation_inner(
        receipt,
        public_key_der,
        expected_key_version,
        expected_tenant,
    )?
    .audit_log_reason)
}

/// Verify a signed population sidecar and the exact bytes of its members file.
pub fn verify_assurance<R: Read>(
    sidecar_bytes: &[u8],
    members: R,
    public_key_der: &[u8],
    expected_key_version: &str,
    expected_tenant: (&str, &str),
) -> Result<VerifiedAssurance> {
    verify_assurance_record(
        sidecar_bytes,
        members,
        public_key_der,
        expected_key_version,
        expected_tenant,
    )
    .map(|(verified, _)| verified)
}

/// Hand the workpaper verifier only the already authenticated canonical record.
pub(crate) fn verify_assurance_record(
    sidecar_bytes: &[u8],
    members: impl Read,
    public_key_der: &[u8],
    expected_key_version: &str,
    expected_tenant: (&str, &str),
) -> Result<(VerifiedAssurance, serde_json::Value)> {
    ensure!(
        sidecar_bytes.len() <= MAX_SIDECAR_BYTES,
        "assurance sidecar exceeds the {MAX_SIDECAR_BYTES}-byte input limit"
    );
    let sidecar: Sidecar<'_> =
        serde_json::from_slice(sidecar_bytes).context("invalid assurance sidecar encoding")?;
    ensure!(
        sidecar.schema == SIDECAR_SCHEMA,
        "unsupported assurance sidecar schema"
    );

    let record_bytes = sidecar.record_json.as_bytes();
    let record_id = format!("sha256:{}", hex::encode(Sha256::digest(record_bytes)));
    ensure!(
        sidecar.record_id == record_id,
        "assurance recordId does not match recordJson"
    );

    let record: serde_json::Value =
        serde_json::from_slice(record_bytes).context("invalid assurance record JSON")?;
    ensure!(record.is_object(), "assurance record must be a JSON object");
    ensure!(
        serde_jcs::to_vec(&record)
            .context("could not canonicalize assurance record")?
            .as_slice()
            == record_bytes,
        "assurance record is not canonical JSON"
    );
    ensure!(
        record.get("schema").and_then(serde_json::Value::as_str) == Some(ASSURANCE_SCHEMA),
        "unsupported assurance record schema"
    );
    let record_members_digest = record
        .get("witnessMembersSha256")
        .and_then(serde_json::Value::as_str)
        .context("assurance record is missing witnessMembersSha256")?;
    ensure!(
        record_members_digest == sidecar.witness_members_sha256,
        "sidecar witnessMembersSha256 does not match the assurance record"
    );

    let (members_digest, members_bytes) = sha256_reader(members)?;
    ensure!(
        members_digest == sidecar.witness_members_sha256,
        "witness members digest does not match the signed assurance record"
    );

    let verified = verify_observation_inner(
        sidecar.signature_json.get().as_bytes(),
        public_key_der,
        expected_key_version,
        expected_tenant,
    )?;
    let commitment = assurance_commitment(record_bytes);
    ensure!(
        verified.observation_json.as_bytes() == commitment.as_slice(),
        "signed observation does not commit to recordJson"
    );

    Ok((
        VerifiedAssurance {
            record_id,
            witness_members_sha256: members_digest,
            members_bytes,
            audit_log_reason: verified.audit_log_reason,
        },
        record,
    ))
}

fn verify_observation_inner(
    receipt_bytes: &[u8],
    public_key_der: &[u8],
    expected_key_version: &str,
    expected_tenant: (&str, &str),
) -> Result<VerifiedObservation> {
    ensure!(
        receipt_bytes.len() <= MAX_RECEIPT_BYTES,
        "observation receipt exceeds the {MAX_RECEIPT_BYTES}-byte input limit"
    );
    ensure!(
        !public_key_der.is_empty() && public_key_der.len() <= MAX_PUBLIC_KEY_BYTES,
        "expected the signing key's RSA public key in DER format"
    );
    let receipt: Receipt<'_> =
        serde_json::from_slice(receipt_bytes).context("invalid observation receipt encoding")?;
    let statement: Statement<'_> = serde_json::from_str(receipt.statement.get())
        .context("invalid observation statement encoding")?;
    ensure!(
        receipt.algorithm == ALGORITHM
            && statement.schema == RECEIPT_SCHEMA
            && statement.signing_key_version == expected_key_version
            && (statement.organization_id, statement.workspace_id) == expected_tenant,
        "unexpected scope, schema, algorithm or signing key"
    );
    let signature = STANDARD
        .decode(receipt.signature)
        .context("invalid observation signature encoding")?;
    ensure!(
        signature.len() == SIGNATURE_BYTES,
        "invalid RSA-3072 observation signature size"
    );
    let key = ParsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_key_der)
        .map_err(|_| anyhow::anyhow!("invalid RSA public key DER"))?;
    key.verify_sig(receipt.statement.get().as_bytes(), &signature)
        .map_err(|_| anyhow::anyhow!("invalid observation signature"))?;

    Ok(VerifiedObservation {
        observation_json: statement.observation.get().to_owned(),
        audit_log_reason: format!(
            "Deixic audit observation {:x}",
            Sha256::digest(receipt.statement.get().as_bytes())
        ),
    })
}

fn sha256_reader(mut reader: impl Read) -> Result<(String, u64)> {
    let mut digest = Sha256::new();
    let mut length = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .context("could not read members file")?;
        if read == 0 {
            break;
        }
        length = length
            .checked_add(read as u64)
            .context("members file size overflow")?;
        digest.update(&buffer[..read]);
    }
    Ok((hex::encode(digest.finalize()), length))
}
