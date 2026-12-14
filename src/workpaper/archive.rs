//! Check the download in place. No archive name is ever opened as a local path.
use crate::digest;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::Path,
};
use zip::ZipArchive;

const MIB: u64 = 1024 * 1024;
const MAX_BYTES: u64 = 256 * MIB;
pub(super) const SIDECAR: &str = "test-repositories.assurance.json";
const SUMS: &str = "WORKPAPER-SHA256SUMS";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Index {
    pub audit_id: String,
    pub control_id: String,
    pub audit_revision: Option<String>,
    pub scope_revision: Option<String>,
    pub witness: Option<Binding>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Binding {
    pub test_object_id: String,
    pub test_key: String,
    pub record_id: String,
    pub assurance: String,
    pub members: String,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "auditId")]
    audit_id: String,
}

pub(super) struct Download {
    pub index: Index,
    pub rows: Vec<u8>,
    pub repositories: Vec<u8>,
    pub sidecar: Option<Vec<u8>>,
}

pub(super) fn read(path: &Path) -> Result<Download> {
    let file = File::open(path).context("could not open the control workpaper ZIP")?;
    ensure!(
        file.metadata()?.len() <= MAX_BYTES,
        "workpaper ZIP exceeds 256 MiB"
    );
    let mut zip = ZipArchive::new(file).context("invalid control workpaper ZIP")?;
    ensure!(zip.len() <= 4096, "too many workpaper entries");
    zip.validate_header_consistency()
        .context("ambiguous ZIP entries")?;
    let mut hashes = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut remaining = MAX_BYTES;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).context("cannot read workpaper entry")?;
        let name = std::str::from_utf8(entry.name_raw())?.to_owned();
        ensure!(
            !entry.is_symlink()
                && !entry.encrypted()
                && entry.name()? == name
                && !name.contains(['\\', ':'])
                && !name.chars().any(char::is_control)
                && name
                    .strip_suffix('/')
                    .unwrap_or(&name)
                    .split('/')
                    .all(|s| !matches!(s, "" | "." | "..")),
            "unsafe workpaper entry"
        );
        if entry.is_dir() {
            ensure!(entry.size() == 0, "nonempty directory entry");
            continue;
        }
        let size = entry.size();
        remaining = remaining
            .checked_sub(size)
            .context("expanded workpaper exceeds 256 MiB")?;
        let limit = match name.as_str() {
            SUMS => MIB,
            "workpaper.csv" | SIDECAR => 32 * MIB,
            "control-index.json" | "manifest.json" | "test-repositories.txt" => 8 * MIB,
            _ => 0,
        };
        let mut reader = (&mut entry).take(size + 1);
        let hash = if limit != 0 {
            ensure!(size <= limit, "workpaper comparison file too large");
            let bytes = files.entry(name.clone()).or_insert_with(Vec::new);
            ensure!(
                reader.read_to_end(bytes)? as u64 == size,
                "wrong workpaper entry length"
            );
            digest::sha256(bytes)
        } else {
            // Evidence attachments can be large. Hash them without retaining or interpreting them.
            let mut hasher = Sha256::new();
            ensure!(
                io::copy(&mut reader, &mut hasher)? == size,
                "wrong attachment length"
            );
            hex::encode(hasher.finalize())
        };
        if name != SUMS {
            hashes.insert(name, hash);
        }
    }
    let sums = files.remove(SUMS).context("missing WORKPAPER-SHA256SUMS")?;
    for line in std::str::from_utf8(&sums)?.lines() {
        let (hash, name) = line
            .split_once("  ")
            .context("invalid workpaper checksum line")?;
        ensure!(
            hashes.remove(name).as_deref() == Some(hash),
            "workpaper checksum mismatch or duplicate entry"
        );
    }
    ensure!(
        hashes.is_empty(),
        "workpaper contains files missing from checksums"
    );
    let repositories = files.remove("test-repositories.txt").context(
        "no test list. Compare repositories in the audit and download the control workpaper again",
    )?;
    let index: Index = serde_json::from_slice(
        files
            .get("control-index.json")
            .context("missing control-index.json")?,
    )?;
    let manifest: Manifest = serde_json::from_slice(
        files
            .get("manifest.json")
            .context("missing manifest.json")?,
    )?;
    ensure!(
        index.audit_id == manifest.audit_id,
        "manifest and control refer to different audits"
    );
    let rows = files
        .remove("workpaper.csv")
        .context("missing workpaper.csv")?;
    Ok(Download {
        index,
        rows,
        repositories,
        sidecar: files.remove(SIDECAR),
    })
}
