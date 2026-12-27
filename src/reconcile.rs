use crate::{audit_csv::AuditRead, digest, output};
use anyhow::{Context, Result, ensure};
use std::{cmp::Ordering, path::Path};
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

/// Both inputs have already been validated or normalized to sorted, unique IDs.
/// Merge the two lists, allocating only for names that differ.
pub(crate) fn compare_lists(members: &[u8], test: &[u8], complete: bool) -> Result<Comparison> {
    let mut witnessed = std::str::from_utf8(members)?.lines().peekable();
    let mut population = std::str::from_utf8(test)?.lines().peekable();
    let mut matched = 0;
    let mut missing = Vec::new();
    let mut extra = Vec::new();
    while let (Some(&left), Some(&right)) = (witnessed.peek(), population.peek()) {
        match left.cmp(right) {
            Ordering::Less => {
                missing.push(left.to_owned());
                witnessed.next();
            }
            Ordering::Greater => {
                extra.push(right.to_owned());
                population.next();
            }
            Ordering::Equal => {
                matched += 1;
                witnessed.next();
                population.next();
            }
        }
    }
    missing.extend(witnessed.map(str::to_owned));
    extra.extend(population.map(str::to_owned));
    Ok(Comparison {
        witnessed: matched + missing.len(),
        population: matched + extra.len(),
        matched,
        missing,
        extra,
        complete,
        audit_report: None,
    })
}

#[cfg(test)]
mod tests {
    use super::compare_lists;
    use std::collections::BTreeSet;

    #[test]
    fn sorted_merge_matches_set_comparison() {
        let subsets: Vec<BTreeSet<_>> = (0..32)
            .map(|mask| {
                ["A", "a", "aa", "b", "é"]
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, id)| (mask & (1 << i) != 0).then_some(id))
                    .collect()
            })
            .collect();
        let encode =
            |set: &BTreeSet<&str>| set.iter().map(|id| format!("{id}\n")).collect::<String>();
        for left in &subsets {
            for right in &subsets {
                let result =
                    compare_lists(encode(left).as_bytes(), encode(right).as_bytes(), true).unwrap();
                assert_eq!(result.witnessed, left.len());
                assert_eq!(result.population, right.len());
                assert_eq!(result.matched, left.intersection(right).count());
                assert_eq!(
                    result.missing,
                    left.difference(right).copied().collect::<Vec<_>>()
                );
                assert_eq!(
                    result.extra,
                    right.difference(left).copied().collect::<Vec<_>>()
                );
                assert_eq!(result.equal(), left == right);
            }
        }
        assert!(!compare_lists(b"a\n", b"a\n", false).unwrap().equal());
    }
}
