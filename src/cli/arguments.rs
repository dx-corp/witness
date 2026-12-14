use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// Trust information obtained independently of the downloaded files.
#[derive(Args)]
#[command(next_help_heading = "Verify the platform's test list")]
pub struct PlatformTrust {
    /// Require a signed test list for this engagement. Use a trusted RSA-3072 DER public key.
    #[arg(long, requires_all = ["workpaper", "key_version", "organization_id", "workspace_id", "audit_id", "control_id", "test_id"])]
    pub(crate) platform_key: Option<PathBuf>,
    /// Expected immutable platform signing key version.
    #[arg(long, requires = "platform_key")]
    pub(crate) key_version: Option<String>,
    /// Expected platform organization ID.
    #[arg(long, requires = "platform_key")]
    pub(crate) organization_id: Option<String>,
    /// Expected platform workspace ID.
    #[arg(long, requires = "platform_key")]
    pub(crate) workspace_id: Option<String>,
    /// Expected audit ID from the engagement.
    #[arg(long, requires = "platform_key")]
    pub(crate) audit_id: Option<String>,
    /// Expected control ID from the engagement.
    #[arg(long, requires = "platform_key")]
    pub(crate) control_id: Option<String>,
    /// Expected test object ID from the engagement.
    #[arg(long, requires = "platform_key")]
    pub(crate) test_id: Option<String>,
    /// Reject an older or newer signed audit revision.
    #[arg(long, requires = "platform_key")]
    pub(crate) audit_revision: Option<u64>,
    /// Reject an older or newer scope revision.
    #[arg(long, requires = "platform_key")]
    pub(crate) scope_revision: Option<u64>,
    /// SHA-256 of the exact census file reviewed, kept separately from the ZIP.
    #[arg(long, requires_all = ["platform_key", "record_id"])]
    pub(crate) census_sha256: Option<String>,
    /// Expected `sha256:<hex>` ID of the signed platform record reviewed with this census.
    #[arg(long, requires_all = ["platform_key", "census_sha256"])]
    pub(crate) record_id: Option<String>,
    /// Require the auditor's original request code in the signed census.
    #[arg(long, requires = "workpaper", value_parser = crate::statement::parse_challenge)]
    pub(crate) challenge: Option<String>,
}

#[derive(Args)]
pub struct Write {
    /// Explicit output destination; creates objects without overwriting existing keys.
    #[arg(long)]
    pub(super) s3: Option<String>,
    #[arg(long)]
    pub(super) out: PathBuf,
    #[arg(long)]
    pub(super) signer: String,
}

#[derive(Clone, ValueEnum)]
pub enum Population {
    #[value(name = "iam_users")]
    IamUsers,
    #[value(name = "org_accounts")]
    OrgAccounts,
}
