use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Chain {
    Verify {
        directory: PathBuf,
        #[arg(long)]
        max_gap: Option<String>,
    },
}

fn duration(input: &str) -> Result<std::time::Duration> {
    let split = input
        .find(|c: char| !c.is_ascii_digit())
        .context("duration requires s, m, h or d suffix")?;
    let (number, unit) = input.split_at(split);
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => anyhow::bail!("duration requires s, m, h or d suffix"),
    };
    let seconds = number
        .parse::<u64>()?
        .checked_mul(multiplier)
        .context("duration overflow")?;
    ensure!(seconds > 0, "duration must be positive");
    Ok(std::time::Duration::from_secs(seconds))
}

pub(super) fn run(command: Chain) -> Result<u8> {
    match command {
        Chain::Verify { directory, max_gap } => {
            crate::chain::verify(&directory, max_gap.as_deref().map(duration).transpose()?)?;
            println!(
                "links and requested gaps valid; signatures not checked; removed suffixes need an independently known head"
            );
        }
    }
    Ok(0)
}
