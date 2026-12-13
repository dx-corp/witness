use crate::{digest, output};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, path::Path};
pub struct Comparison {
    pub witnessed: usize,
    pub population: usize,
    pub matched: usize,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    pub complete: bool,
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
    let witnessed: BTreeSet<String> = std::str::from_utf8(&bytes)?
        .lines()
        .map(str::to_owned)
        .collect();
    let input = std::fs::read_to_string(population)?;
    let input = input.trim_start_matches('\u{feff}');
    let format = format.unwrap_or_else(|| {
        population
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("lines")
    });
    let ids: Vec<String> = match format {
        "csv" => {
            let mut reader = csv::Reader::from_reader(input.as_bytes());
            let index = reader
                .headers()?
                .iter()
                .position(|s| s == column.unwrap_or("Record"))
                .context("CSV ID column absent; default is Record; use --id-column")?;
            reader
                .records()
                .map(|row| Ok(row?.get(index).context("missing CSV ID")?.to_owned()))
                .collect::<Result<_>>()?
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
    let normalized = digest::members(ids, statement.predicate.source.kind == "github")?;
    let population: BTreeSet<String> = std::str::from_utf8(&normalized)?
        .lines()
        .map(str::to_owned)
        .collect();
    ensure!(
        statement.predicate.members_digest == digest::sha256(&bytes),
        "census members changed"
    );
    Ok(Comparison {
        witnessed: witnessed.len(),
        population: population.len(),
        matched: witnessed.intersection(&population).count(),
        missing: witnessed.difference(&population).cloned().collect(),
        extra: population.difference(&witnessed).cloned().collect(),
        complete: statement.predicate.complete,
    })
}
