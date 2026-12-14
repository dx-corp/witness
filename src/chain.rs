use crate::{access::Observation, digest, dsse::Envelope, statement::Source};
use anyhow::{Result, ensure};
use std::{collections::BTreeMap, fs, path::Path};
pub struct Entry {
    pub statement: Observation,
    pub bytes: Vec<u8>,
    pub time: time::OffsetDateTime,
}
pub fn entries(directory: &Path) -> Result<Vec<Entry>> {
    let mut entries = vec![];
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().ends_with(".dsse.json") {
            continue;
        }
        #[expect(
            clippy::filetype_is_file,
            reason = "chain envelopes must reject symlinks, pipes and other non-regular files"
        )]
        let regular = entry.file_type()?.is_file();
        ensure!(regular, "chain envelope must be a regular file");
        let bytes = fs::read(entry.path())?;
        let statement = serde_json::from_slice::<Envelope>(&bytes)?.observation()?;
        let time = time::OffsetDateTime::parse(
            statement.observed_at(),
            &time::format_description::well_known::Rfc3339,
        )?;
        entries.push(Entry {
            statement,
            bytes,
            time,
        });
    }
    entries.sort_by_key(|entry| entry.time);
    Ok(entries)
}
pub fn verify(directory: &Path, max_gap: Option<std::time::Duration>) -> Result<()> {
    let mut previous: BTreeMap<(String, Source, String), (String, time::OffsetDateTime)> =
        BTreeMap::new();
    let entries = entries(directory)?;
    ensure!(!entries.is_empty(), "no envelopes found");
    for entry in entries {
        let p = &entry.statement;
        let key = p.chain_key();
        match previous.get(&key) {
            Some((digest, time)) => {
                ensure!(
                    p.previous().as_ref() == Some(digest),
                    "chain link broken at {}",
                    p.observed_at()
                );
                ensure!(entry.time > *time, "non-increasing chain timestamp");
                if let Some(max) = max_gap {
                    ensure!(
                        (entry.time - *time).unsigned_abs() <= max,
                        "chain time gap at {}",
                        p.observed_at()
                    );
                }
            }
            None => ensure!(
                p.previous().is_none(),
                "chain starts with missing predecessor"
            ),
        }
        previous.insert(key, (digest::sha256(&entry.bytes), entry.time));
    }
    Ok(())
}
