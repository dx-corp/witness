use anyhow::{Context, Result};
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct VerifyAssurance {
    pub sidecar: PathBuf,
    #[arg(long)]
    pub members: PathBuf,
    #[arg(long)]
    pub public_key: PathBuf,
    #[arg(long)]
    pub key_version: String,
    #[arg(long)]
    pub organization_id: String,
    #[arg(long)]
    pub workspace_id: String,
}

pub(super) fn run(
    sidecar: PathBuf,
    members: PathBuf,
    public_key: PathBuf,
    key_version: String,
    organization_id: String,
    workspace_id: String,
) -> Result<u8> {
    let sidecar_bytes = crate::output::read_limited(&sidecar, crate::assurance::MAX_SIDECAR_BYTES)?;
    let public_key =
        crate::output::read_limited(&public_key, crate::assurance::MAX_PUBLIC_KEY_BYTES)?;
    let members = std::fs::File::open(&members)
        .with_context(|| format!("could not open members file {}", members.display()))?;
    let verified = crate::assurance::verify_assurance(
        &sidecar_bytes,
        members,
        &public_key,
        &key_version,
        (&organization_id, &workspace_id),
    )?;
    println!("Verified signed assurance record {}.", verified.record_id);
    println!(
        "Witness members digest matches {} ({} bytes).",
        verified.witness_members_sha256, verified.members_bytes
    );
    println!(
        "Cloud Audit Logs request reason: {}",
        verified.audit_log_reason
    );
    Ok(0)
}
