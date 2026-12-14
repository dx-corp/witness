//! Replay the repository comparison captured by a control workpaper.
//! The separately pinned platform key authenticates the retained test roster.
mod archive;
mod platform;

use crate::{
    digest,
    dsse::Envelope,
    output,
    reconcile::{self, Comparison},
    signer,
};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, fmt::Write, path::Path};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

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
        !test.is_empty() && digest::read_members(test, true)? == *test,
        "test list must be nonempty, sorted, unique lowercase names with line feeds"
    );
    check_names(org, &members)?;
    check_names(org, test)?;
    let comparison = reconcile::compare_lists(&members, test, p.complete)?;
    let observed = instant(&p.observed_at)?;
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
    let context = check_rows(&download, observed, fields, &comparison)?;
    let id = &context.id;
    let platform = platform::check(
        &download,
        trust,
        &context,
        org,
        observed,
        comparison.population,
    )?;
    let mut summary = format!(
        "Audit {} · Control {} · Test {id}\n\
         Census signature and members verified with the supplied key.\n\
         Workpaper checksums match. Repository comparison reproduced.\n\
         {} in Witness, {} in the test, {} matched\n\
         Listing finished {finished} · {status}\n",
        download.index.audit_id,
        download.index.control_id,
        comparison.witnessed,
        comparison.population,
        comparison.matched
    );
    summary.push_str(&platform);
    if let Some(status) = request {
        writeln!(summary, "{status}")?;
    }
    if trust.record_id.is_some() {
        summary.push_str("Both signed records match the separately supplied fingerprints.\n");
    }
    if !p.complete {
        summary.push_str("The signer marked the census incomplete.\n");
    }
    if comparison.missing.is_empty() && comparison.extra.is_empty() {
        summary.push_str("Repository names match.\n");
    }
    for (label, names) in [
        ("Only in Witness", &comparison.missing),
        ("Only in the test", &comparison.extra),
    ] {
        if !names.is_empty() {
            writeln!(summary, "\n{label}")?;
            for name in names {
                writeln!(summary, "{name}")?;
            }
        }
    }
    write!(
        summary,
        "\n\
         GitHub organization {org} · Reported observation {}\n\
         Test records as of {cutoff}\n\
         The company attests to the source and time. GitHub did not sign these observations.\n\
         Workpaper checksums do not authenticate the audit or prove full coverage.\n\n\
         Public key SHA-256 (SPKI) {fingerprint}\n\
         Signed file SHA-256 {file_hash}\n\
         Members SHA-256 {}\n\
         Test repositories SHA-256 {list_hash}",
        p.observed_at, p.members_digest
    )?;
    Ok(Report {
        summary,
        equal: comparison.equal(),
    })
}

fn check_names(org: &str, bytes: &[u8]) -> Result<()> {
    let prefix = format!("{}/", org.to_ascii_lowercase());
    for id in std::str::from_utf8(bytes)?.lines() {
        let name = id
            .strip_prefix(&prefix)
            .context("different GitHub organization")?;
        ensure!(
            (1..=100).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "invalid GitHub repository name"
        );
    }
    Ok(())
}

fn instant(value: &str) -> Result<OffsetDateTime> {
    ensure!(value.ends_with('Z'), "expected a UTC timestamp");
    Ok(OffsetDateTime::parse(value, &Rfc3339)?)
}

const SECTION: &str = "Witness comparison";
pub(crate) const COLUMNS: [&str; 6] = [
    "Test ID",
    "Section",
    "Record",
    "Field",
    "Value",
    "Recorded by",
];

struct TestContext {
    id: String,
    key: String,
    start: OffsetDateTime,
    end: OffsetDateTime,
}

fn check_rows(
    download: &archive::Download,
    observed: OffsetDateTime,
    mut expected: BTreeMap<&str, String>,
    result: &Comparison,
) -> Result<TestContext> {
    // A control can cover several tests. Identify the comparison first, then
    // bind it to just that test without retaining the rest of the CSV.
    let mut reader = csv::Reader::from_reader(download.rows.as_slice());
    ensure!(
        reader.headers()?.iter().eq(COLUMNS),
        "unexpected control workpaper CSV columns"
    );
    let mut rows = reader.records();
    let id = loop {
        let row = rows
            .next()
            .context("no Witness comparison in this workpaper")??;
        if &row[1] == SECTION {
            break row[0].to_owned();
        }
    };
    let index = &download.index;
    for label in [&index.audit_id, &index.control_id, &id] {
        ensure!(
            (1..=256).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_graphic()),
            "invalid audit, control or test ID"
        );
    }
    let mut missing = result.missing.iter();
    let mut extra = result.extra.iter();
    let mut context = BTreeMap::new();
    for row in csv::Reader::from_reader(download.rows.as_slice()).records() {
        let row = row?;
        let (record, field, value) = (&row[2], &row[3], &row[4]);
        if &row[1] == SECTION {
            ensure!(row[0] == id && record == id, "ambiguous comparison test ID");
            match field {
                "Only in Witness" => ensure!(
                    missing.next().is_some_and(|s| s == value),
                    "Only in Witness list differs"
                ),
                "Only in the test" => ensure!(
                    extra.next().is_some_and(|s| s == value),
                    "Only in the test list differs"
                ),
                "Scope" => continue, // Free text is not a source of coverage claims.
                _ => {
                    let (label, calculated) = expected
                        .remove_entry(field)
                        .context("unexpected or duplicate comparison field")?;
                    ensure!(
                        calculated == value,
                        "workpaper mismatch for {label}. Check the original files and selected test"
                    );
                }
            };
        } else if row[0] == id
            && matches!(
                (&row[1], field),
                (
                    "Engagement",
                    "Audit ID" | "Evidence window start (UTC)" | "Evidence window end (UTC)"
                ) | ("Control", "Control")
                    | ("Test", "Test object")
                    | ("Population", "Source families" | "Record kind")
            )
        {
            ensure!(
                context
                    .insert(field.to_owned(), (record.to_owned(), value.to_owned()))
                    .is_none(),
                "ambiguous test context"
            );
        }
    }
    ensure!(
        expected.is_empty() && missing.next().is_none() && extra.next().is_none(),
        "incomplete recorded comparison"
    );
    let get = |field: &str| {
        context
            .get(field)
            .context("missing control or test context")
    };
    let audit = get("Audit ID")?;
    let test = get("Test object")?;
    let source = get("Source families")?;
    let start = get("Evidence window start (UTC)")?;
    let end = get("Evidence window end (UTC)")?;
    ensure!(
        audit.0 == index.audit_id
            && audit.1 == index.audit_id
            && get("Control")?.0 == index.control_id
            && test.1 == id
            // Population records use a display label when available, otherwise the test key.
            && !test.0.is_empty()
            && context.get("Record kind").is_none_or(|(label, kind)| {
                label == &source.0 && matches!(kind.as_str(), "" | "github.repository" | "github.code.repository")
            })
            && source.1.split(", ").all(|s| matches!(
                s.strip_prefix("resource_family:").unwrap_or(s),
                "github.repository" | "github.repositories"
            )),
        "workpaper does not identify the same audit, control and GitHub test"
    );
    ensure!(
        start.0 == index.audit_id
            && end.0 == index.audit_id
            && instant(&start.1)? <= observed
            && observed < instant(&end.1)?,
        "reported observation is outside the workpaper evidence window"
    );
    Ok(TestContext {
        id,
        key: test.0.clone(),
        start: instant(&start.1)?,
        end: instant(&end.1)?,
    })
}
