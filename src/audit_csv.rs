//! Qualifications emitted on every row by auditRecordExportColumns.
use anyhow::{Result, ensure};
use csv::StringRecord;
use std::fmt::Write;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const FIELDS: [&str; 5] = [
    "Results as of",
    "Result view",
    "Source read partial",
    "Results truncated",
    "Population membership",
];

#[derive(Default)]
pub(crate) struct AuditRead {
    first: Option<(OffsetDateTime, &'static str)>,
    issues: std::collections::BTreeSet<&'static str>,
}

impl AuditRead {
    pub(crate) fn columns(headers: &StringRecord) -> Result<Option<[usize; 5]>> {
        if !FIELDS
            .iter()
            .any(|field| headers.iter().any(|h| h == *field))
        {
            return Ok(None);
        }
        let mut columns = [0; 5];
        for (index, field) in FIELDS.iter().enumerate() {
            let mut matches = headers.iter().enumerate().filter(|(_, h)| h == field);
            let Some((position, _)) = matches.next() else {
                anyhow::bail!("missing audit CSV column: {field}");
            };
            ensure!(
                matches.next().is_none(),
                "duplicate audit CSV column: {field}"
            );
            columns[index] = position;
        }
        Ok(Some(columns))
    }

    pub(crate) fn observe(
        &mut self,
        row: &StringRecord,
        [at, view, partial, truncated, membership]: [usize; 5],
    ) {
        for (valid, issue) in [
            (&row[partial] == "No", "Source read partial or unspecified"),
            (&row[truncated] == "No", "Results truncated or unspecified"),
            (&row[membership] == "Known", "Population membership unknown"),
        ] {
            if !valid {
                self.issues.insert(issue);
            }
        }
        let mode = match &row[view] {
            "Historical" => "Historical",
            "Current" => "Current",
            _ => {
                self.issues.insert("Result view unresolved");
                return;
            }
        };
        let Ok(time) = OffsetDateTime::parse(&row[at], &Rfc3339) else {
            self.issues.insert("Results time unavailable");
            return;
        };
        if *self.first.get_or_insert((time, mode)) != (time, mode) {
            self.issues.insert("Multiple result times or views");
        }
    }

    pub(crate) fn report(mut self, rows: usize, unique: usize) -> Result<(bool, String)> {
        if rows == 0 {
            self.issues
                .insert("No rows to establish population membership");
        } else if rows != unique {
            self.issues.insert("Repeated record names");
        }
        let mut text = String::from(
            "Unsigned audit CSV. Loaded rows alone cannot establish the full population or the census cutoff.",
        );
        if let Some((at, mode)) = self.first {
            write!(
                text,
                "\nFirst reported result view: {mode} as of {}",
                at.format(&Rfc3339)?
            )?;
        }
        for issue in &self.issues {
            write!(text, "\nReview required: {issue}")?;
        }
        Ok((self.issues.is_empty(), text))
    }
}
