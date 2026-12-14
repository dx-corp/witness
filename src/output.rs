use crate::{
    digest,
    dsse::Envelope,
    signer::Signer,
    statement::{Collected, Statement},
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
pub(crate) fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .with_context(|| format!("could not open {}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read {}", path.display()))?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds the {limit}-byte input limit",
        path.display()
    );
    Ok(bytes)
}
pub fn read(path: &Path) -> Result<Envelope> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
pub fn local_member(envelope: &Path, name: &str) -> Result<PathBuf> {
    let mut components = Path::new(name).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(_)))
            && components.next().is_none()
            && !name.contains('\\'),
        "members_ref must be a local file name"
    );
    let parent = envelope
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let path = parent.join(name);
    if path.exists() {
        ensure!(
            fs::canonicalize(&path)?.parent() == Some(fs::canonicalize(parent)?.as_path()),
            "members_ref escapes envelope directory"
        );
    }
    Ok(path)
}
pub fn check_members(statement: &Statement, path: &Path) -> Result<Vec<u8>> {
    let bytes = fs::read(path)?;
    validate_members(statement, &bytes)?;
    Ok(bytes)
}
pub(crate) fn validate_members(statement: &Statement, bytes: &[u8]) -> Result<()> {
    let canonical = digest::read_members(bytes, statement.predicate.source.kind == "github")?;
    ensure!(
        bytes == canonical,
        "members file is not normalized, sorted and deduplicated"
    );
    ensure!(
        digest::sha256(bytes) == statement.predicate.members_digest,
        "members digest mismatch"
    );
    statement.validate()?;
    ensure!(
        std::str::from_utf8(bytes)?.lines().count() == statement.predicate.count,
        "members count mismatch"
    );
    Ok(())
}
fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
pub async fn write(mut data: Collected, directory: &Path, signer: &impl Signer) -> Result<PathBuf> {
    fs::create_dir_all(directory)?;
    let bytes = digest::members(data.ids, data.predicate.source.kind == "github")?;
    data.predicate.count = std::str::from_utf8(&bytes)?.lines().count();
    data.predicate.members_digest = digest::sha256(&bytes);
    let time = time::OffsetDateTime::parse(
        &data.predicate.observed_at,
        &time::format_description::well_known::Rfc3339,
    )?;
    let timestamp = time.format(&time::format_description::parse_borrowed::<3>(
        "[year][month][day]T[hour][minute][second]Z",
    )?)?;
    let slug: String = data
        .predicate
        .source
        .scope
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let name = format!(
        "{timestamp}-census-{}-{slug}.dsse.json",
        data.predicate.source.kind
    );
    data.predicate.members_ref = format!("{name}.members.txt");
    let mut prior = crate::chain::entries(directory)?;
    prior.retain(|e| {
        e.statement.chain_key()
            == (
                format!("{}/census/v1", crate::statement::NAMESPACE),
                data.predicate.source.clone(),
                data.predicate.population.clone(),
            )
    });
    if let Some(previous) = prior.last() {
        ensure!(
            time > previous.time,
            "observation time must advance beyond previous envelope"
        );
        data.predicate.previous = Some(digest::sha256(&previous.bytes));
    }
    let envelope = Envelope::sign(&Statement::new(data.predicate), signer).await?;
    let path = directory.join(&name);
    ensure!(
        !path.exists(),
        "envelope filename collision; retry in a later second"
    );
    create(&directory.join(format!("{name}.members.txt")), &bytes).context("writing members")?;
    create(&path, &serde_json::to_vec_pretty(&envelope)?).context("writing envelope")?;
    Ok(path)
}

pub async fn write_access(
    mut data: crate::access::Access,
    directory: &Path,
    signer: &impl Signer,
) -> Result<PathBuf> {
    fs::create_dir_all(directory)?;
    let time = time::OffsetDateTime::parse(
        &data.observed_at,
        &time::format_description::well_known::Rfc3339,
    )?;
    let timestamp = time.format(&time::format_description::parse_borrowed::<3>(
        "[year][month][day]T[hour][minute][second]Z",
    )?)?;
    let slug: String = data
        .source
        .scope
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    // Multiple installations can be observed in one second; principal identity is part of their separate chain.
    let name = format!(
        "{timestamp}-access-{}-{slug}-{}.dsse.json",
        data.source.kind,
        digest::sha256(data.principal.as_bytes())
    );
    let key = (
        format!("{}/access/v1", crate::statement::NAMESPACE),
        data.source.clone(),
        data.principal.clone(),
    );
    let prior = crate::chain::entries(directory)?;
    if let Some(previous) = prior.iter().rev().find(|e| e.statement.chain_key() == key) {
        ensure!(
            time > previous.time,
            "observation time must advance beyond previous envelope"
        );
        data.previous = Some(digest::sha256(&previous.bytes));
    }
    let envelope = Envelope::sign(&Statement::access(data), signer).await?;
    let path = directory.join(name);
    create(&path, &serde_json::to_vec_pretty(&envelope)?)?;
    Ok(path)
}
