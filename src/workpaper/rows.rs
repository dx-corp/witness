use super::archive;
use crate::reconcile::Comparison;
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, str};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(crate) const COLUMNS: [&str; 6] = [
    "Test ID",
    "Section",
    "Record",
    "Field",
    "Value",
    "Recorded by",
];

pub(super) struct TestContext {
    pub(super) id: String,
    pub(super) key: String,
    pub(super) start: OffsetDateTime,
    pub(super) end: OffsetDateTime,
}

pub(super) fn check_names(org: &str, bytes: &[u8]) -> Result<()> {
    let prefix = format!("{}/", org.to_ascii_lowercase());
    for id in str::from_utf8(bytes)?.lines() {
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

pub(super) fn instant(value: &str) -> Result<OffsetDateTime> {
    ensure!(value.ends_with('Z'), "expected a UTC timestamp");
    Ok(OffsetDateTime::parse(value, &Rfc3339)?)
}

const SECTION: &str = "Witness comparison";

pub(super) fn check_rows(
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
                "Scope" => continue,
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
            && !test.0.is_empty()
            && context.get("Record kind").is_none_or(|(label, kind)| {
                label == &source.0
                    && matches!(
                        kind.as_str(),
                        "" | "github.repository" | "github.code.repository"
                    )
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
