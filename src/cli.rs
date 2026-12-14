use crate::{
    assurance, aws, chain, github,
    output::{self, read_limited},
    reconcile,
    signer::Key,
    workpaper,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
#[derive(Parser)]
#[command(version, about = "Read-only signed censuses and offline proof checks")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}
#[derive(Subcommand)]
pub enum Command {
    Access {
        #[command(subcommand)]
        source: Access,
    },
    Census {
        #[command(subcommand)]
        source: Census,
    },
    Keygen {
        #[command(subcommand)]
        algorithm: Keygen,
    },
    Pubkey {
        signer: String,
        #[arg(long)]
        pem: bool,
    },
    Verify {
        envelope: PathBuf,
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        members: Option<PathBuf>,
        /// Require the code from the auditor's original request.
        #[arg(long, value_parser = crate::statement::parse_challenge)]
        challenge: Option<String>,
        /// Disclose technical SHA-256 digests in a managed-run summary.
        #[arg(long)]
        show_digests: bool,
    },
    VerifyAssurance {
        sidecar: PathBuf,
        #[arg(long)]
        members: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long)]
        key_version: String,
        #[arg(long)]
        organization_id: String,
        #[arg(long)]
        workspace_id: String,
    },
    /// Compare a raw population, or verify and replay a control workpaper offline.
    Reconcile {
        /// Original signed census file or a folder with the census and its members.
        #[arg(long)]
        census: PathBuf,
        /// CSV, JSON or text list. This mode only compares sets.
        #[arg(long, required_unless_present = "workpaper", conflicts_with_all = ["workpaper", "public_key"])]
        population: Option<PathBuf>,
        /// Control workpaper ZIP downloaded after comparing repositories. Requires --public-key.
        #[arg(long, requires = "public_key", conflicts_with_all = ["format", "id_column"])]
        workpaper: Option<PathBuf>,
        /// Independently trusted Ed25519 hex or public PEM (file or value).
        #[arg(long, requires = "workpaper")]
        public_key: Option<String>,
        /// Format of --population (csv, json or lines). Defaults to the file extension.
        #[arg(long)]
        format: Option<String>,
        /// Identifier field in a raw export. Defaults to Record.
        #[arg(long)]
        id_column: Option<String>,
        #[command(flatten)]
        platform: Box<PlatformTrust>,
    },
    Chain {
        #[command(subcommand)]
        command: Chain,
    },
}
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
    s3: Option<String>,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    signer: String,
}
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
async fn deliver(
    write: &Write,
    path: &std::path::Path,
    config: Option<&aws_config::SdkConfig>,
) -> Result<()> {
    if let Some(destination) = &write.s3 {
        let destination = crate::sink::Destination::parse(destination)?;
        let fallback;
        let config = if let Some(config) = config {
            config
        } else {
            fallback = aws::config(None, None).await;
            &fallback
        };
        let result =
            crate::sink::deliver(&crate::sink::S3::new(config), &destination, path).await?;
        println!("S3 output uploaded without overwrite; {result}");
    }
    Ok(())
}
fn validate_destination(write: &Write) -> Result<()> {
    if let Some(destination) = &write.s3 {
        crate::sink::Destination::parse(destination)?;
    }
    Ok(())
}
#[derive(Clone, ValueEnum)]
pub enum Population {
    #[value(name = "iam_users")]
    IamUsers,
    #[value(name = "org_accounts")]
    OrgAccounts,
}
#[derive(Subcommand)]
pub enum Keygen {
    Ed25519 {
        #[arg(long)]
        out: PathBuf,
    },
}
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
async fn key(spec: &str) -> Result<Key> {
    let config = if spec.starts_with("kms:") {
        Some(aws::config(None, None).await)
    } else {
        None
    };
    Key::load(spec, config.as_ref()).await
}
pub async fn run(command: Command) -> Result<u8> {
    match command {
        Command::Keygen {
            algorithm: Keygen::Ed25519 { out },
        } => println!("{}", crate::signer::keygen(&out)?),
        Command::Pubkey { signer, pem } => println!("{}", key(&signer).await?.public_key(pem)?),
        Command::Census { source } => {
            let (collected, write, signer, config) = match source {
                Census::Github {
                    org,
                    challenge,
                    token_env,
                    write,
                } => {
                    validate_destination(&write)?;
                    let token = std::env::var(token_env)
                        .context("token environment variable unavailable")?;
                    let signer = key(&write.signer).await?;
                    let mut report = github::census(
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
                    validate_destination(&write)?;
                    let config = aws::config(profile, region).await;
                    let signer = Key::load(&write.signer, Some(&config)).await?;
                    (
                        aws::census(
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
            let path = output::write(collected, &write.out, &signer).await?;
            println!("{}", path.display());
            deliver(&write, &path, config.as_ref()).await?;
            return Ok(u8::from(!complete));
        }
        Command::Access { source } => {
            let (reports, write, signer, config) = match source {
                Access::Aws {
                    principal,
                    actions,
                    profile,
                    region,
                    write,
                } => {
                    validate_destination(&write)?;
                    crate::access::role_account(&principal)?;
                    let actions = crate::access::actions(&actions)?;
                    let config = aws::config(profile, region).await;
                    let signer = Key::load(&write.signer, Some(&config)).await?;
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
                    validate_destination(&write)?;
                    let token = std::env::var(token_env)
                        .context("token environment variable unavailable")?;
                    let signer = key(&write.signer).await?;
                    (
                        github::access(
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
                let path = output::write_access(report, &write.out, &signer).await?;
                println!("{}", path.display());
                deliver(&write, &path, config.as_ref()).await?;
            }
            println!(
                "Scope observations only; simulation and metadata do not prove actual access."
            );
            return Ok(u8::from(!complete));
        }
        Command::Verify {
            envelope,
            challenge,
            public_key,
            members,
            show_digests,
        } => {
            let public = public_key_text(public_key)?;
            let envelope = envelope_in(envelope)?;
            let signed = output::read(&envelope)?;
            let observation = signed.verify_observation(&public)?;
            let signing_key_ids = signed
                .signatures
                .iter()
                .map(|signature| signature.keyid.clone())
                .collect::<Vec<_>>();
            match observation {
                crate::access::Observation::Census(statement) => {
                    let request = statement.check_challenge(challenge.as_deref())?;
                    let automatic =
                        output::local_member(&envelope, &statement.predicate.members_ref)?;
                    let members = members.or_else(|| automatic.exists().then_some(automatic));
                    if let Some(path) = members {
                        output::check_members(&statement, &path)?;
                        println!("valid signature and members digest");
                    } else {
                        println!("valid signature; members not checked (file absent)");
                    }
                    if let Some(status) = request {
                        println!("{status}");
                    }
                }
                crate::access::Observation::Access(statement) => {
                    ensure!(
                        challenge.is_none(),
                        "a request code requires a GitHub census"
                    );
                    ensure!(
                        members.is_none(),
                        "access statements do not have a census members file"
                    );
                    println!(
                        "valid access signature; signed scope observations do not prove actual access"
                    );
                    println!("scope: {}", statement.predicate.source.scope);
                }
                crate::access::Observation::Managed(statement) => {
                    ensure!(
                        challenge.is_none(),
                        "a request code applies only to a GitHub census"
                    );
                    ensure!(
                        members.is_none(),
                        "managed runs contain their population in the signed output"
                    );
                    let run = statement.predicate;
                    print_managed(&run, show_digests, &signing_key_ids);
                    let coverage = &run.population.integration_coverage;
                    let passed = run.test.result == crate::managed::Verdict::Pass
                        && run.population.complete
                        && run.population.traversal_complete
                        && run.population.organizations_terminal_reached
                        && coverage.roster_complete
                        && coverage.unconnected_accounts == 0
                        && run.population.provider_total_delta == Some(0)
                        && run.cloudtrail.period_covered
                        && run.cloudtrail.modifications.is_empty();
                    return Ok(u8::from(!passed));
                }
            }
        }
        Command::VerifyAssurance {
            sidecar,
            members,
            public_key,
            key_version,
            organization_id,
            workspace_id,
        } => {
            let sidecar_bytes = read_limited(&sidecar, assurance::MAX_SIDECAR_BYTES)?;
            let public_key = read_limited(&public_key, assurance::MAX_PUBLIC_KEY_BYTES)?;
            let members = std::fs::File::open(&members)
                .with_context(|| format!("could not open members file {}", members.display()))?;
            let verified = assurance::verify_assurance(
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
        }
        Command::Reconcile {
            census,
            population,
            workpaper,
            public_key,
            platform,
            format,
            id_column,
        } => {
            let census = envelope_in(census)?;
            if let (Some(zip), Some(key)) = (workpaper, public_key) {
                let report = workpaper::replay(&census, &zip, &public_key_text(key)?, &platform)?;
                println!("{}", report.summary);
                return Ok(u8::from(!report.equal));
            }
            let result = reconcile::compare(
                &census,
                &population.context("supply --population or --workpaper")?,
                format.as_deref(),
                id_column.as_deref(),
            )?;
            println!("Set comparison only; signature not authenticated. Run verify separately.");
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
            return Ok(u8::from(!result.equal()));
        }
        Command::Chain {
            command: Chain::Verify { directory, max_gap },
        } => {
            chain::verify(&directory, max_gap.as_deref().map(duration).transpose()?)?;
            println!(
                "links and requested gaps valid; signatures not checked; removed suffixes need an independently known head"
            );
        }
    }
    Ok(0)
}

fn print_managed(run: &crate::managed::ManagedRun, show_digests: bool, signing_key_ids: &[String]) {
    let test_result = match run.test.result {
        crate::managed::Verdict::Pass => "Pass",
        crate::managed::Verdict::Fail => "Fail",
        crate::managed::Verdict::Indeterminate => "Indeterminate",
    };
    println!("Valid signature — AWS managed run");
    for key_id in signing_key_ids {
        println!("Signing key ID: {key_id}");
    }
    println!("Test: {} — {test_result}", run.test.id);
    println!(
        "Target role: {} — {} ({})",
        run.test.principal_name, run.test.principal_account_name, run.test.principal_account_id
    );
    println!("Test observed at: {}", run.test.observed_at);
    println!("Signed run completed at: {}", run.observed_at);
    let function_name = run
        .lambda
        .function_arn
        .split(":function:")
        .last()
        .unwrap_or(&run.lambda.function_arn)
        .split(':')
        .next()
        .unwrap_or(&run.lambda.function_arn);
    println!(
        "Lambda: {function_name}, published version {}",
        run.lambda.version
    );
    println!(
        "Requested actions: {}",
        run.test.requested_actions.join(", ")
    );
    if let Some(reason) = &run.test.incomplete_reason {
        println!("Test incomplete: {reason}");
    }
    if show_digests {
        println!("Lambda code SHA-256: {}", run.lambda.code_sha256);
    } else {
        println!("Technical digests hidden; pass --show-digests to disclose.");
    }
    for check in &run.test.checks {
        let decision = match &check.decision {
            crate::access::Decision::Allowed => "allowed",
            crate::access::Decision::ImplicitDeny => "implicit deny",
            crate::access::Decision::ExplicitDeny => "explicit deny",
        };
        println!("  {}: {decision}", check.action);
        for missing in &check.missing_context {
            println!("    Missing policy context: {missing}");
        }
    }
    println!("Test limitation: {}", run.test.limitations);

    let population = &run.population;
    let coverage = &population.integration_coverage;
    println!(
        "Population: {} IAM users; complete: {}",
        population.members.len(),
        population.complete
    );
    println!(
        "Pagination terminal markers: Organizations: {}; all active-account IAM reads: {}",
        population.organizations_terminal_reached, population.traversal_complete
    );
    println!(
        "Paginated API pages: {}; AWS API calls: {}",
        population.pages, population.api_calls
    );
    match (population.provider_total, population.provider_total_delta) {
        (Some(total), Some(delta)) => {
            println!("AWS GetAccountSummary total: {total}; provider-total delta: {delta}")
        }
        _ => println!(
            "AWS provider total unavailable; {}",
            population
                .provider_total_error
                .as_deref()
                .unwrap_or("no independent total was returned")
        ),
    }
    println!(
        "Integration coverage: {} of {} active accounts in roster connected; {} unconnected; roster complete: {} ({})",
        coverage.connected_accounts,
        coverage.expected_accounts,
        coverage.unconnected_accounts,
        coverage.roster_complete,
        population.coverage_status
    );
    println!(
        "Cross-source comparison: {}",
        coverage.cross_source_comparison
    );
    for account in &coverage.accounts {
        let connection = if account.reader_connected {
            "reader connected"
        } else {
            "reader unavailable"
        };
        println!(
            "  Account: {} ({}) — {}",
            account.account_name, account.account_id, account.state
        );
        let terminal = match account.users_terminal_reached {
            Some(true) => "reached",
            Some(false) => "not reached",
            None => "not queried",
        };
        let census = match account.users_complete {
            Some(true) => "complete",
            Some(false) => "incomplete",
            None => "not queried",
        };
        println!(
            "    {connection}; users: {:?}; terminal marker: {terminal}; census: {census}; AWS total: {:?}",
            account.user_count, account.provider_total
        );
        if let Some(error) = &account.error {
            println!("    Coverage note: {error}");
        }
    }
    if let Some(reason) = &population.incomplete_reason {
        println!("Population limitation: {reason}");
    }
    for member in &population.members {
        println!(
            "  User: {} — {} ({})",
            member.name, member.account_name, member.account_id
        );
    }

    let trail = &run.cloudtrail;
    println!(
        "CloudTrail: period covered: {}; status available: {}; current logging: {}; audit period: {} to {}",
        trail.period_covered,
        trail.status_available,
        trail.is_logging,
        trail.window_start,
        trail.window_end
    );
    println!(
        "  Started: {}; stopped: {}; latest delivery: {}",
        trail.start_logging_time.as_deref().unwrap_or("unknown"),
        trail.stop_logging_time.as_deref().unwrap_or("not stopped"),
        trail.latest_delivery_time.as_deref().unwrap_or("unknown")
    );
    println!(
        "  Selectors available: {}; write management events: {}; multi-region: {}; log validation: {}",
        trail.selectors_available,
        trail.records_write_management_events,
        trail.multi_region,
        trail.log_file_validation_enabled
    );
    if trail.history_complete && trail.modifications.is_empty() {
        println!(
            "No Lambda write events for this function were returned in the full event-history window."
        );
    } else if !trail.history_complete {
        println!(
            "CloudTrail history is incomplete; an empty event list does not prove no Lambda changes."
        );
    }
    for modification in &trail.modifications {
        println!(
            "  Lambda modification: {} at {} by {}",
            modification.event_name,
            modification.event_time,
            modification.actor.as_deref().unwrap_or("unknown actor")
        );
    }
    for event in &trail.trail_changes {
        println!(
            "  CloudTrail trail change: {} at {} by {}",
            event.event_name,
            event.event_time,
            event.actor.as_deref().unwrap_or("unknown actor")
        );
    }
    for limitation in &trail.limitations {
        println!("CloudTrail limitation: {limitation}");
    }
    println!(
        "S3 Object Lock: {} until {} at s3://{}/{}",
        run.retention.mode,
        run.retention.retain_until,
        run.retention.bucket,
        run.retention.object_key
    );
}

fn public_key_text(input: String) -> Result<String> {
    // A file beside a download cannot shadow a trusted key pasted as hex.
    let literal = input.trim().len() == 64 && input.trim().bytes().all(|b| b.is_ascii_hexdigit());
    if !literal && !input.contains("BEGIN PUBLIC KEY") && Path::new(&input).is_file() {
        return Ok(String::from_utf8(read_limited(Path::new(&input), 2048)?)?);
    }
    Ok(input)
}

/// An envelope path as given, or for a folder its newest census envelope.
/// Census filenames start with their UTC observation time, so the last name
/// in sorted order is the newest list. The choice goes to stderr so the
/// person sees which list was checked.
fn envelope_in(path: PathBuf) -> Result<PathBuf> {
    if !path.is_dir() {
        return Ok(path);
    }
    let mut lists = std::fs::read_dir(&path)
        .with_context(|| format!("read folder {}", path.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|file| {
            file.is_file()
                && file
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".dsse.json") && name.contains("-census-"))
        })
        .collect::<Vec<_>>();
    lists.sort();
    let newest = lists.pop().with_context(|| {
        format!(
            "no signed list (*-census-*.dsse.json) in {}",
            path.display()
        )
    })?;
    eprintln!("checking {}", newest.display());
    Ok(newest)
}
