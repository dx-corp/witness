use super::{PlatformTrust, support};
use anyhow::{Context, Result};
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct Reconcile {
    /// Original signed census file or a folder with the census and its members.
    #[arg(long)]
    pub census: PathBuf,
    /// CSV, JSON or text list. This mode only compares sets.
    #[arg(long, required_unless_present = "workpaper", conflicts_with_all = ["workpaper", "public_key"])]
    pub population: Option<PathBuf>,
    /// Control workpaper ZIP downloaded after comparing repositories. Requires --public-key.
    #[arg(long, requires = "public_key", conflicts_with_all = ["format", "id_column"])]
    pub workpaper: Option<PathBuf>,
    /// Independently trusted Ed25519 hex or public PEM (file or value).
    #[arg(long, requires = "workpaper")]
    pub public_key: Option<String>,
    /// Format of --population (csv, json or lines). Defaults to the file extension.
    #[arg(long)]
    pub format: Option<String>,
    /// Identifier field in a raw export. Defaults to Record.
    #[arg(long)]
    pub id_column: Option<String>,
    #[command(flatten)]
    pub platform: Box<PlatformTrust>,
}

pub(super) fn run(
    census: PathBuf,
    population: Option<PathBuf>,
    workpaper: Option<PathBuf>,
    public_key: Option<String>,
    platform: Box<PlatformTrust>,
    format: Option<String>,
    id_column: Option<String>,
) -> Result<u8> {
    let census = support::envelope_in(census)?;
    if let (Some(zip), Some(key)) = (workpaper, public_key) {
        let report =
            crate::workpaper::replay(&census, &zip, &support::public_key_text(key)?, &platform)?;
        println!("{}", report.summary);
        return Ok(u8::from(!report.equal));
    }
    let result = crate::reconcile::compare(
        &census,
        &population.context("supply --population or --workpaper")?,
        format.as_deref(),
        id_column.as_deref(),
    )?;
    println!("Set comparison only; signature not authenticated. Run verify separately.");
    if let Some(report) = &result.audit_report {
        println!("{report}");
    }
    println!(
        "witnessed {} · in population {} · matched {}",
        result.witnessed, result.population, result.matched
    );
    println!("witnessed but missing from population");
    for id in &result.missing {
        println!("{id}");
    }
    println!("in population but not witnessed");
    for id in &result.extra {
        println!("{id}");
    }
    Ok(u8::from(!result.equal()))
}
