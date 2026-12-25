use crate::{audit_csv::AuditRead, digest, output};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, path::Path};
pub struct Comparison {
    pub witnessed: usize,
    pub population: usize,
    pub matched: usize,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    pub complete: bool,
    pub(crate) audit_report: Option<String>,
}
impl Comparison {
    pub fn equal(&self) -> bool {
        self.complete && self.missing.is_empty() && self.extra.is_empty()
    }
}
pub fn compare(
    census: &Path,
    population: &Path,
    format: Option<&str>,
    column: Option<&str>,
) -> Result<Comparison> {
    let statement = output::read(census)?.statement()?;
    let bytes = output::check_members(
        &statement,
        &output::local_member(census, &statement.predicate.members_ref)?,
    )?;
    ensure!(
        !population
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip")),
        "use --workpaper FILE.zip and --public-key KEY for a control workpaper"
    );
    let input = std::fs::read_to_string(population)?;
    let input = input.trim_start_matches('\u{feff}');
    let format = format.unwrap_or_else(|| {
        population
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("lines")
    });
    let mut audit = None;
    let ids: Vec<String> = match format {
        "csv" => {
            let mut reader = csv::Reader::from_reader(input.as_bytes());
            let headers = reader.headers()?;
            let columns = crate::workpaper::COLUMNS;
            ensure!(
                !headers.iter().eq(columns) && !headers.iter().eq(columns[1..].iter().copied()),
                "this CSV contains workpaper notes. Use --workpaper with the complete ZIP and --public-key"
            );
            let fields = AuditRead::columns(headers)?;
            audit = fields.map(|_| AuditRead::default());
            let index = headers
                .iter()
                .position(|s| s == column.unwrap_or("Record"))
                .context("CSV ID column absent; default is Record; use --id-column")?;
            ensure!(
                headers.iter().filter(|h| *h == &headers[index]).count() == 1,
                "duplicate CSV ID column"
            );
            let mut ids = Vec::new();
            for row in reader.records() {
                let row = row?;
                if let (Some(read), Some(fields)) = (&mut audit, fields) {
                    read.observe(&row, fields);
                }
                ids.push(row[index].to_owned());
            }
            ids
        }
        "json" => {
            let value: serde_json::Value = serde_json::from_str(input)?;
            value
                .as_array()
                .context("JSON population must be an array")?
                .iter()
                .map(|row| {
                    row.as_str()
                        .or_else(|| row.get(column.unwrap_or("Record")).and_then(|v| v.as_str()))
                        .map(str::to_owned)
                        .context("JSON row has no string ID")
                })
                .collect::<Result<_>>()?
        }
        "lines" | "txt" => input.lines().map(str::to_owned).collect(),
        _ => anyhow::bail!("format must be csv, json or lines"),
    };
    let rows = ids.len();
    let normalized = digest::members(ids, statement.predicate.source.kind == "github")?;
    let mut comparison = compare_lists(&bytes, &normalized, statement.predicate.complete)?;
    if let Some(read) = audit {
        let (complete, report) = read.report(rows, comparison.population)?;
        comparison.complete &= complete;
        comparison.audit_report = Some(report);
    }
    Ok(comparison)
}

pub(crate) fn compare_lists(members: &[u8], test: &[u8], complete: bool) -> Result<Comparison> {
    let witnessed: BTreeSet<_> = std::str::from_utf8(members)?.lines().collect();
    let population: BTreeSet<_> = std::str::from_utf8(test)?.lines().collect();
    Ok(Comparison {
        witnessed: witnessed.len(),
        population: population.len(),
        matched: witnessed.intersection(&population).count(),
        missing: witnessed
            .difference(&population)
            .map(|s| s.to_string())
            .collect(),
        extra: population
            .difference(&witnessed)
            .map(|s| s.to_string())
            .collect(),
        complete,
        audit_report: None,
    })
}
