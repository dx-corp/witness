use super::{archive, platform, report, rows};
use crate::{digest, dsse::Envelope, output, reconcile, signer};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, path::Path};
use time::format_description::well_known::Rfc3339;

pub(crate) struct Report {
    pub summary: String,
    pub equal: bool,
}

pub(crate) fn replay(
    census: &Path,
    zip: &Path,
    public: &str,
    trust: &crate::cli::PlatformTrust,
) -> Result<Report> {
    let original = output::read_limited(census, 1024 * 1024)?;
    let file_hash = digest::sha256(&original);
    ensure!(
        trust
            .census_sha256
            .as_ref()
            .is_none_or(|hash| hash == &file_hash),
        "census file differs from the one reviewed"
    );
    let envelope: Envelope = serde_json::from_slice(&original)?;
    ensure!(
        envelope.signatures.len() == 1,
        "expected a single census signature"
    );
    let statement = envelope.verify(public)?;
    let request = statement.check_challenge(trust.challenge.as_deref())?;
    let p = &statement.predicate;
    let org = p
        .source
        .scope
        .strip_prefix("org:")
        .context("expected a GitHub organization")?;
    ensure!(
        p.source.kind == "github"
            && p.population == "repositories"
            && (1..=39).contains(&org.len())
            && org.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && statement.subject[0].name == format!("github:org/{org}/repositories")
            && statement.subject[0].digest.len() == 1
            && p.members_ref.ends_with(".members.txt")
            && p.members_ref
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && p.tool.name == "witness",
        "expected a GitHub repository census for one organization"
    );
    let (visibility, status) = match p.coverage.as_str() {
        "known_total" => ("Total supplied", "The signer reports a GitHub total."),
        "unknown" => (
            "Unknown",
            "GitHub total unknown. Repositories may be missing.",
        ),
        "shortfall" if !p.complete => ("Shortfall", "The signer reported a visibility shortfall."),
        _ => bail!("inconsistent census visibility"),
    };
    let member_path = output::local_member(census, &p.members_ref)?;
    let members = output::read_limited(&member_path, 8 * 1024 * 1024)?;
    output::validate_members(&statement, &members)?;
    let download = archive::read(zip)?;
    let test = &download.repositories;
    ensure!(
        !test.is_empty() && digest::canonical_count(test, true)?.is_some(),
        "test list must be nonempty, sorted, unique lowercase names with line feeds"
    );
    rows::check_names(org, &members)?;
    rows::check_names(org, test)?;
    let comparison = reconcile::compare_lists(&members, test, p.complete)?;
    let observed = rows::instant(&p.observed_at)?;
    let cutoff = observed
        .replace_nanosecond(0)?
        .format(&Rfc3339)?
        .replace('Z', ".000Z");
    let fingerprint = signer::fingerprint(public)?;
    let list_hash = digest::sha256(test);
    let finished = if p.traversal_complete { "Yes" } else { "No" };
    let fields = BTreeMap::from([
        ("GitHub organization", org.to_owned()),
        ("Reported observation (UTC)", p.observed_at.clone()),
        ("Test records as of (UTC)", cutoff.clone()),
        ("Public key SHA-256 (SPKI)", fingerprint.clone()),
        ("Signed file SHA-256", file_hash.clone()),
        ("Members SHA-256", p.members_digest.clone()),
        ("Test repositories SHA-256", list_hash.clone()),
        ("Listing finished", finished.to_owned()),
        ("Visibility", visibility.to_owned()),
        ("Witness repositories", comparison.witnessed.to_string()),
        ("Test repositories", comparison.population.to_string()),
        ("Matched by owner/name", comparison.matched.to_string()),
    ]);
    let context = rows::check_rows(&download, observed, fields, &comparison)?;
    let platform = platform::check(
        &download,
        trust,
        &context,
        org,
        observed,
        comparison.population,
    )?;
    let summary = report::build(report::Inputs {
        audit_id: &download.index.audit_id,
        control_id: &download.index.control_id,
        test_id: &context.id,
        organization: org,
        observed: &p.observed_at,
        cutoff: &cutoff,
        fingerprint: &fingerprint,
        file_hash: &file_hash,
        members_hash: &p.members_digest,
        list_hash: &list_hash,
        comparison: &comparison,
        status,
        finished,
        platform: &platform,
        request,
        record_authenticated: trust.record_id.is_some(),
        complete: p.complete,
    })?;
    Ok(Report {
        summary,
        equal: comparison.equal(),
    })
}
