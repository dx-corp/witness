use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 over UTF-8 IDs sorted bytewise, deduplicated, each followed by LF.
/// Empty populations hash the empty byte string. GitHub IDs are ASCII lowercase;
/// other source identifiers preserve case. Reject embedded line separators.
pub fn members(ids: impl IntoIterator<Item = String>, github: bool) -> Result<Vec<u8>> {
    let mut set = BTreeSet::new();
    for id in ids {
        ensure!(
            !id.is_empty() && !id.chars().any(char::is_control),
            "empty or control-containing member ID"
        );
        set.insert(if github { id.to_ascii_lowercase() } else { id });
    }
    Ok(set
        .into_iter()
        .flat_map(|s| s.into_bytes().into_iter().chain([b'\n']))
        .collect())
}
pub fn read_members(bytes: &[u8], github: bool) -> Result<Vec<u8>> {
    members(
        std::str::from_utf8(bytes)?.lines().map(str::to_owned),
        github,
    )
}
