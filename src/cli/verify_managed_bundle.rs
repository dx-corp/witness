use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

/// Verify an AWS managed-collection receipt entirely offline.
#[derive(Args)]
pub struct VerifyManagedBundle {
    pub receipt: PathBuf,
    /// Auditor-controlled policy with account, function, key, challenge window and scope.
    #[arg(long)]
    pub policy: PathBuf,
    /// Independently trusted AWS KMS P-256 public key in DER or PEM format.
    #[arg(long)]
    pub public_key: PathBuf,
    /// Challenge from the auditor's original request.
    #[arg(long, value_parser = crate::statement::parse_challenge)]
    pub challenge: String,
    /// Independently reviewed SHA-256 digest of the collector source.
    #[arg(long, value_parser = crate::managed_bundle::parse_sha256)]
    pub source_sha256: String,
    /// Include collector digest, request IDs, and signed page response hashes.
    #[arg(long)]
    pub verbose: bool,
}

pub(super) fn run(
    receipt: PathBuf,
    policy: PathBuf,
    public_key: PathBuf,
    challenge: String,
    source_sha256: String,
    verbose: bool,
) -> Result<u8> {
    let verified = crate::managed_bundle::verify(
        &receipt,
        &policy,
        &public_key,
        &challenge,
        &source_sha256,
        verbose,
    )?;
    println!("{}", verified.report);
    Ok(u8::from(!verified.passed))
}
