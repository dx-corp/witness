//! Authenticate the platform roster separately from the company's census.
use super::{
    archive,
    rows::{TestContext, instant},
};
use crate::{assurance, cli::PlatformTrust, digest, output};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use time::OffsetDateTime;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    audit_id: String,
    audit_revision: String,
    scope_revision: String,
    baseline_sha256: String,
    period_start: String,
    period_end: String,
    through: String,
    tests: [Test; 1],
    witness_members_test_object_id: String,
    witness_members_as_of: String,
    witness_github_organization: String,
    witness_members_count: usize,
    witness_roster_count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Test {
    test_object_id: String,
    test_key: String,
    control_ids: [String; 1],
    runs: Vec<Run>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Run {
    source_family: String,
    #[serde(default)]
    resource_kind: String,
    complete: bool,
    selection_complete: bool,
    collection_issue: String,
    #[serde(default)]
    missing_regions: Vec<String>,
    evaluated_at: String,
    observed_at: Option<String>,
    #[serde(default)]
    collection_receipt_sha256: Vec<String>,
}

fn digest_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn revision(signed: &str, indexed: Option<&str>, pinned: Option<u64>) -> Result<()> {
    let value = signed.parse::<u64>().context("invalid signed revision")?;
    ensure!(
        value > 0
            && signed == value.to_string()
            && indexed == Some(signed)
            && pinned.is_none_or(|expected| expected == value),
        "unexpected signed audit or scope revision"
    );
    Ok(())
}

fn required(value: &Option<String>) -> Result<&str> {
    value
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .context("supply the expected engagement and platform signing key information")
}

pub(super) fn check(
    download: &archive::Download,
    trust: &PlatformTrust,
    context: &TestContext,
    org: &str,
    observed: OffsetDateTime,
    count: usize,
) -> Result<String> {
    let Some(key_file) = &trust.platform_key else {
        return Ok(if download.sidecar.is_some() || download.index.witness.is_some() {
            "Platform signature unchecked. Supply --platform-key and the expected engagement to authenticate the test list.\n"
        } else {
            "No platform signature checked for the test list.\n"
        }.into());
    };
    let index = &download.index;
    let sidecar = download
        .sidecar
        .as_deref()
        .context("missing signed platform test list")?;
    let binding = index
        .witness
        .as_ref()
        .context("workpaper has no signed test list reference")?;
    let key = output::read_limited(key_file, assurance::MAX_PUBLIC_KEY_BYTES)?;
    let (verified, value) = assurance::verify_assurance_record(
        sidecar,
        download.repositories.as_slice(),
        &key,
        required(&trust.key_version)?,
        (
            required(&trust.organization_id)?,
            required(&trust.workspace_id)?,
        ),
    )?;
    ensure!(
        trust
            .record_id
            .as_ref()
            .is_none_or(|id| id == &verified.record_id),
        "platform record differs from the one reviewed"
    );
    let record: Record = serde_json::from_value(value).context("invalid signed test record")?;
    let [test] = record.tests;
    ensure!(
        binding.members == "test-repositories.txt"
            && binding.assurance == archive::SIDECAR
            && binding.record_id == verified.record_id
            && binding.test_object_id == context.id
            && binding.test_key == context.key
            && digest_hex(&record.baseline_sha256)
            && record.audit_id == index.audit_id
            && record.audit_id == required(&trust.audit_id)?
            && test.control_ids[0] == index.control_id
            && index.control_id == required(&trust.control_id)?
            && test.test_object_id == context.id
            && context.id == required(&trust.test_id)?
            && record.witness_members_test_object_id == context.id
            && test.test_key == context.key,
        "signed test record does not match the expected audit, control or test"
    );
    revision(
        &record.audit_revision,
        index.audit_revision.as_deref(),
        trust.audit_revision,
    )?;
    revision(
        &record.scope_revision,
        index.scope_revision.as_deref(),
        trust.scope_revision,
    )?;
    let cutoff = observed.replace_nanosecond(0)?;
    ensure!(
        record.witness_github_organization == org.to_ascii_lowercase()
            && record.witness_members_count == count
            && record.witness_roster_count >= count
            && instant(&record.witness_members_as_of)? == cutoff
            && instant(&record.through)? == cutoff
            && instant(&record.period_start)? == context.start
            && instant(&record.period_end)? >= context.end,
        "signed repository scope, count or cutoff differs from the comparison"
    );
    ensure!(!test.runs.is_empty(), "missing retained test runs");
    let mut receipts = 0usize;
    for run in &test.runs {
        let family = run
            .source_family
            .strip_prefix("resource_family:")
            .unwrap_or(&run.source_family);
        ensure!(
            matches!(family, "github.repository" | "github.repositories")
                && matches!(
                    run.resource_kind.as_str(),
                    "" | "github.repository" | "github.code.repository"
                )
                && run.complete
                && run.selection_complete
                && run.collection_issue == "none"
                && run.missing_regions.is_empty()
                && instant(&run.evaluated_at)? <= cutoff
                && run
                    .collection_receipt_sha256
                    .iter()
                    .all(|hash| digest_hex(hash)),
            "incomplete or inconsistent signed test run"
        );
        if run.observed_at.is_some() && !run.collection_receipt_sha256.is_empty() {
            receipts += 1;
        }
    }
    Ok(format!(
        "Platform signature, test list and engagement verified. Audit revision {} · Scope revision {}\n\
         {count} selected from {} test records. {receipts} of {} retained runs include a collection time and receipt hash.\n\
         Platform public key SHA-256 (SPKI) {}\nSigned test record {}\nTest baseline SHA-256 {}\n",
        record.audit_revision,
        record.scope_revision,
        record.witness_roster_count,
        test.runs.len(),
        digest::sha256(&key),
        verified.record_id,
        record.baseline_sha256,
    ))
}
