use super::{Population, Write, support};
use anyhow::{Context, Result};
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Census {
    Github {
        #[arg(long)]
        org: String,
        /// Bind a new census to the auditor's 64-character hexadecimal request code.
        #[arg(long, value_parser = crate::statement::parse_challenge)]
        challenge: Option<String>,
        #[arg(long, default_value = "GITHUB_TOKEN")]
        token_env: String,
        #[command(flatten)]
        write: Write,
    },
    Aws {
        #[arg(long, value_enum)]
        population: Population,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[command(flatten)]
        write: Write,
    },
}

pub(super) async fn run(source: Census) -> Result<u8> {
    let (collected, write, signer, config) = match source {
        Census::Github {
            org,
            challenge,
            token_env,
            write,
        } => {
            support::validate_destination(&write)?;
            let token =
                std::env::var(token_env).context("token environment variable unavailable")?;
            let signer = support::key(&write.signer).await?;
            let mut report = crate::github::census(
                reqwest::Url::parse("https://api.github.com/")?,
                &org,
                &token,
            )
            .await?;
            report.predicate.challenge = challenge;
            (report, write, signer, None)
        }
        Census::Aws {
            population,
            profile,
            region,
            write,
        } => {
            support::validate_destination(&write)?;
            let config = crate::aws::config(profile, region).await;
            let signer = crate::signer::Key::load(&write.signer, Some(&config)).await?;
            (
                crate::aws::census(
                    &config,
                    match population {
                        Population::IamUsers => "iam_users",
                        Population::OrgAccounts => "org_accounts",
                    },
                )
                .await?,
                write,
                signer,
                Some(config),
            )
        }
    };
    let complete = collected.predicate.complete;
    let path = crate::output::write(collected, &write.out, &signer).await?;
    println!("{}", path.display());
    support::deliver(&write, &path, config.as_ref()).await?;
    Ok(u8::from(!complete))
}
