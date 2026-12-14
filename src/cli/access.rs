use super::{Write, support};
use anyhow::{Context, Result};
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Access {
    Aws {
        #[arg(long)]
        principal: String,
        #[arg(long)]
        actions: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[command(flatten)]
        write: Write,
    },
    Github {
        #[arg(long)]
        org: String,
        #[arg(long)]
        app_slug: Option<String>,
        #[arg(long, default_value = "GITHUB_TOKEN")]
        token_env: String,
        #[command(flatten)]
        write: Write,
    },
}

pub(super) async fn run(source: Access) -> Result<u8> {
    let (reports, write, signer, config) = match source {
        Access::Aws {
            principal,
            actions,
            profile,
            region,
            write,
        } => {
            support::validate_destination(&write)?;
            crate::access::role_account(&principal)?;
            let actions = crate::access::actions(&actions)?;
            let config = crate::aws::config(profile, region).await;
            let signer = crate::signer::Key::load(&write.signer, Some(&config)).await?;
            (
                vec![crate::access::aws(&config, &principal, actions).await?],
                write,
                signer,
                Some(config),
            )
        }
        Access::Github {
            org,
            app_slug,
            token_env,
            write,
        } => {
            support::validate_destination(&write)?;
            let token =
                std::env::var(token_env).context("token environment variable unavailable")?;
            let signer = support::key(&write.signer).await?;
            (
                crate::github::access(
                    reqwest::Url::parse("https://api.github.com/")?,
                    &org,
                    &token,
                    app_slug.as_deref(),
                )
                .await?,
                write,
                signer,
                None,
            )
        }
    };
    let complete = reports.iter().all(|report| report.complete);
    for report in reports {
        let path = crate::output::write_access(report, &write.out, &signer).await?;
        println!("{}", path.display());
        support::deliver(&write, &path, config.as_ref()).await?;
    }
    println!("Scope observations only; simulation and metadata do not prove actual access.");
    Ok(u8::from(!complete))
}
