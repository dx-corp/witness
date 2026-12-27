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
        validate_id(&id)?;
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

fn validate_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty() && !id.chars().any(char::is_control),
        "empty or control-containing member ID"
    );
    Ok(())
}

/// Check the canonical encoding without rebuilding the sorted set. Keep scanning
/// after an ordering mismatch so invalid IDs still produce their original error.
pub(crate) fn canonical_count(bytes: &[u8], github: bool) -> Result<Option<usize>> {
    let text = std::str::from_utf8(bytes)?;
    // lines() accepts CRLF and an unterminated last line. The wire format only accepts LF.
    let mut canonical = text.is_empty() || (text.ends_with('\n') && !text.contains('\r'));
    let mut previous = None;
    let mut count = 0;
    for id in text.lines() {
        validate_id(id)?;
        canonical &= previous.is_none_or(|last| last < id)
            && (!github || !id.bytes().any(|b| b.is_ascii_uppercase()));
        previous = Some(id);
        count += 1;
    }
    Ok(canonical.then_some(count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_count_matches_reencoding() {
        let fragments = [
            "", "a", "a\n", "A\n", "b\n", "é\n", "a\r\n", "\n", "\u{85}", "z\r",
        ];
        for github in [false, true] {
            for first in fragments {
                for second in fragments {
                    let text = format!("{first}{second}");
                    let bytes = text.as_bytes();
                    let expected = read_members(bytes, github)
                        .map(|encoded| (encoded == bytes).then(|| text.lines().count()))
                        .map_err(|e| e.to_string());
                    assert_eq!(
                        canonical_count(bytes, github).map_err(|e| e.to_string()),
                        expected,
                        "{text:?}, github={github}"
                    );
                }
            }
            assert!(canonical_count(&[0xff], github).is_err());
        }
    }
}
