use anyhow::{Result, ensure};
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct Verify {
    pub envelope: PathBuf,
    #[arg(long)]
    pub public_key: String,
    #[arg(long)]
    pub members: Option<PathBuf>,
    /// Require the code from the auditor's original request.
    #[arg(long, value_parser = crate::statement::parse_challenge)]
    pub challenge: Option<String>,
    /// Disclose technical SHA-256 digests in a managed-run summary.
    #[arg(long)]
    pub show_digests: bool,
}

pub(super) fn run(
    envelope: PathBuf,
    public_key: String,
    members: Option<PathBuf>,
    challenge: Option<String>,
    show_digests: bool,
) -> Result<u8> {
    let public = super::support::public_key_text(public_key)?;
    let envelope = super::support::envelope_in(envelope)?;
    let signed = crate::output::read(&envelope)?;
    let observation = signed.verify_observation(&public)?;
    match observation {
        crate::access::Observation::Census(statement) => {
            let request = statement.check_challenge(challenge.as_deref())?;
            let automatic =
                crate::output::local_member(&envelope, &statement.predicate.members_ref)?;
            let members = members.or_else(|| automatic.exists().then_some(automatic));
            let checked = members.is_some();
            if let Some(path) = members {
                crate::output::check_members(&statement, &path)?;
                println!("valid signature and members digest");
            } else {
                println!("valid signature; members not checked (file absent)");
            }
            let p = &statement.predicate;
            println!(
                "Signer reports {:?} {:?} in {:?} at {:?}, {} members. Traversal finished: {}. Complete: {}. Visibility: {:?}.",
                p.source.kind,
                p.population,
                p.source.scope,
                p.observed_at,
                p.count,
                p.traversal_complete,
                p.complete,
                p.coverage
            );
            if p.source.kind == "github" {
                println!("GitHub did not sign this observation.");
                if p.coverage != "known_total" {
                    println!("Repository coverage is unconfirmed.");
                }
                println!(
                    "{}",
                    request.unwrap_or("No request code. Collection freshness is unconfirmed.")
                );
            }
            if !checked || !p.complete {
                return Ok(1);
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
            print_managed(&run, show_digests, &crate::signer::fingerprint(&public)?);
            let coverage = &run.population.integration_coverage;
            let passed = run.test.result == crate::managed::Verdict::Pass
                && run.population.complete
                && run.population.traversal_complete
                && run.population.organizations_terminal_reached
                && coverage.roster_complete
                && coverage.unconnected_accounts == 0
                && run.population.provider_totals_reconciled()
                && run.population.provider_total_delta == Some(0)
                && run.cloudtrail.period_covered
                && run.cloudtrail.modifications.is_empty();
            return Ok(u8::from(!passed));
        }
    }
    Ok(0)
}

fn print_managed(run: &crate::managed::ManagedRun, show_digests: bool, public_fingerprint: &str) {
    let test_result = match run.test.result {
        crate::managed::Verdict::Pass => "Pass",
        crate::managed::Verdict::Fail => "Fail",
        crate::managed::Verdict::Indeterminate => "Indeterminate",
    };
    println!("Valid signature — AWS managed run");
    println!("Trusted public key SHA-256 (SPKI): {public_fingerprint}");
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
