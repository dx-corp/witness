//! A single signed record for an AWS test, its population read and integrity evidence.
use crate::{
    access::{Access, Check, Decision},
    digest,
    statement::{STATEMENT_TYPE, Source, Statement, Subject, Tool},
};
use anyhow::{Context, Result, ensure};
use aws_sdk_cloudtrail::{
    Client as CloudTrailClient,
    primitives::DateTime as AwsDateTime,
    types::{LookupAttribute, LookupAttributeKey, ReadWriteType},
};
use aws_sdk_lambda::Client as LambdaClient;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};

pub const PREDICATE_TYPE: &str = "https://witness.dev/managed-run/v1";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub audit_period_start: String,
    pub audit_period_end: String,
    pub principal_arn: String,
    pub actions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Member {
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub account_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    Indeterminate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Test {
    pub id: String,
    pub implementation_sha256: String,
    pub principal_arn: String,
    pub principal_name: String,
    pub principal_account_id: String,
    pub principal_account_name: String,
    pub requested_actions: Vec<String>,
    pub result: Verdict,
    pub complete: bool,
    pub incomplete_reason: Option<String>,
    pub observed_at: String,
    pub checks: Vec<Check>,
    pub limitations: String,
}

impl Test {
    pub fn from_access(
        access: &Access,
        implementation_sha256: String,
        principal_account_name: String,
    ) -> Self {
        let result = if !access.complete
            || access.checks.len() != access.requested_actions.len()
            || access.checks.iter().any(|c| !c.missing_context.is_empty())
        {
            Verdict::Indeterminate
        } else if access
            .checks
            .iter()
            .all(|c| matches!(&c.decision, Decision::Allowed))
        {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        Self {
            id: "aws.iam.role-policy-simulation.v1".into(),
            implementation_sha256,
            principal_arn: access.principal.clone(),
            principal_name: access
                .principal
                .rsplit('/')
                .next()
                .unwrap_or(&access.principal)
                .to_owned(),
            principal_account_id: access
                .source
                .scope
                .strip_prefix("account:")
                .unwrap_or_default()
                .to_owned(),
            principal_account_name,
            requested_actions: access.requested_actions.clone(),
            result,
            complete: access.complete,
            incomplete_reason: access.incomplete_reason.clone(),
            observed_at: access.observed_at.clone(),
            checks: access.checks.clone(),
            limitations: access.limitations.clone(),
        }
    }
}

pub async fn organization_population(config: &aws_config::SdkConfig) -> Result<Population> {
    let identity = aws_sdk_sts::Client::new(config)
        .get_caller_identity()
        .send()
        .await?;
    let management_account = identity.account().context("STS returned no account ID")?;
    let organization = crate::aws::collect(
        &crate::aws::Aws {
            iam: aws_sdk_iam::Client::new(config),
            organizations: aws_sdk_organizations::Client::new(config),
        },
        management_account,
        "org_accounts",
    )
    .await?;
    let account_states_known = organization.ids.iter().all(|id| {
        organization
            .states
            .get(id)
            .is_some_and(|state| state != "unknown")
    });
    let roster_complete = organization.predicate.traversal_complete
        && organization.predicate.complete
        && account_states_known;

    let partition = identity
        .arn()
        .and_then(|arn| arn.split(':').nth(1))
        .unwrap_or("aws");
    let region = std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".into());
    let mut members = Vec::new();
    let mut accounts = Vec::new();
    let mut user_total = 0usize;
    let mut all_totals_known = roster_complete;
    let mut total_errors = Vec::new();
    let mut incomplete = Vec::new();
    let mut traversal_complete = organization.predicate.traversal_complete && account_states_known;
    if !roster_complete {
        let reason = if !account_states_known {
            "AWS Organizations returned an account with unknown state"
        } else {
            organization
                .predicate
                .incomplete_reason
                .as_deref()
                .unwrap_or("AWS Organizations account traversal did not reach its terminal token")
        };
        incomplete.push(reason.to_owned());
        total_errors.push(reason.to_owned());
    }
    let mut api_calls = organization.predicate.api.calls;
    let mut pages = organization.predicate.api.pages;

    for account_id in &organization.ids {
        let account_name = organization
            .names
            .get(account_id)
            .cloned()
            .unwrap_or_else(|| account_id.clone());
        let state = organization
            .states
            .get(account_id)
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        if state != "active" {
            accounts.push(AccountCoverage {
                account_id: account_id.clone(),
                account_name,
                state,
                reader_connected: false,
                user_count: None,
                provider_total: None,
                users_terminal_reached: None,
                users_complete: None,
                error: Some("account is not active; IAM users were not queried".into()),
            });
            continue;
        }

        let member_config = if account_id == management_account {
            Some(config.clone())
        } else {
            let role_arn =
                format!("arn:{partition}:iam::{account_id}:role/deixic-managed-evidence-reader");
            match assume_role(config, &role_arn, &region).await {
                Ok(config) => Some(config),
                Err(error) => {
                    all_totals_known = false;
                    traversal_complete = false;
                    total_errors.push(format!("{account_name}: {error}"));
                    incomplete.push(format!("{account_name}: member reader role unavailable"));
                    accounts.push(AccountCoverage {
                        account_id: account_id.clone(),
                        account_name,
                        state,
                        reader_connected: false,
                        user_count: None,
                        provider_total: None,
                        users_terminal_reached: None,
                        users_complete: None,
                        error: Some("member reader role could not be assumed".into()),
                    });
                    continue;
                }
            }
        };
        let member_config = member_config.context("member reader configuration absent")?;
        match crate::aws::census_with_total(&member_config, "iam_users").await {
            Ok((collected, total, total_error)) => {
                api_calls += collected.predicate.api.calls + 2;
                pages += collected.predicate.api.pages;
                let read_complete =
                    collected.predicate.traversal_complete && collected.predicate.complete;
                traversal_complete &= collected.predicate.traversal_complete;
                let reader_connected = collected.predicate.api.pages > 0;
                let user_count = (collected.predicate.api.pages > 0).then_some(collected.ids.len());
                for id in &collected.ids {
                    members.push(Member {
                        id: id.clone(),
                        name: collected
                            .names
                            .get(id)
                            .cloned()
                            .unwrap_or_else(|| id.clone()),
                        account_id: account_id.clone(),
                        account_name: account_name.clone(),
                        state: None,
                    });
                }
                if !read_complete {
                    incomplete.push(format!(
                        "{account_name}: {}",
                        collected
                            .predicate
                            .incomplete_reason
                            .as_deref()
                            .unwrap_or("IAM user traversal incomplete")
                    ));
                }
                if let Some(total) = total {
                    user_total = user_total.saturating_add(total);
                } else {
                    all_totals_known = false;
                    if let Some(error) = &total_error {
                        total_errors.push(format!("{account_name}: {error}"));
                    }
                }
                accounts.push(AccountCoverage {
                    account_id: account_id.clone(),
                    account_name,
                    state,
                    reader_connected,
                    user_count,
                    provider_total: total,
                    users_terminal_reached: Some(collected.predicate.traversal_complete),
                    users_complete: Some(read_complete),
                    error: collected.predicate.incomplete_reason.or(total_error),
                });
            }
            Err(error) => {
                all_totals_known = false;
                traversal_complete = false;
                total_errors.push(format!("{account_name}: {error}"));
                incomplete.push(format!("{account_name}: IAM census could not be completed"));
                accounts.push(AccountCoverage {
                    account_id: account_id.clone(),
                    account_name,
                    state,
                    reader_connected: false,
                    user_count: None,
                    provider_total: None,
                    users_terminal_reached: None,
                    users_complete: None,
                    error: Some("IAM census request failed".into()),
                });
            }
        }
    }
    members.sort_by(|left, right| {
        left.account_name
            .cmp(&right.account_name)
            .then(left.name.cmp(&right.name))
            .then(left.id.cmp(&right.id))
    });
    let expected_accounts = organization
        .ids
        .iter()
        .filter(|id| {
            organization
                .states
                .get(*id)
                .is_some_and(|state| state == "active")
        })
        .count();
    let connected_accounts = accounts
        .iter()
        .filter(|account| account.state == "active" && account.reader_connected)
        .count();
    let unconnected_accounts = expected_accounts.saturating_sub(connected_accounts);
    let provider_total = all_totals_known.then_some(user_total);
    let provider_total_delta =
        provider_total.and_then(|total| i64::try_from(total as i128 - members.len() as i128).ok());
    let coverage_status = if !roster_complete {
        "organization_roster_incomplete"
    } else if unconnected_accounts > 0 {
        "accounts_missing_reader_access"
    } else if provider_total.is_none() {
        "provider_total_unavailable"
    } else if provider_totals_reconciled(&members, &accounts) {
        "provider_totals_match"
    } else {
        "provider_total_mismatch"
    };
    Ok(Population {
        source: Source {
            kind: "aws".into(),
            scope: format!("organization:management-account:{management_account}"),
        },
        name: "iam_users".into(),
        observed_at: OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)?,
        complete: incomplete.is_empty(),
        organizations_terminal_reached: organization.predicate.traversal_complete,
        traversal_complete,
        provider_total,
        provider_total_delta,
        coverage_status: coverage_status.into(),
        provider_total_error: (!total_errors.is_empty()).then(|| total_errors.join("; ")),
        members,
        integration_coverage: IntegrationCoverage {
            roster_complete,
            expected_accounts,
            connected_accounts,
            unconnected_accounts,
            accounts,
            cross_source_comparison:
                "not available: this AWS-only run has no external identity provider".into(),
            status: coverage_status.into(),
        },
        api_calls,
        pages,
        incomplete_reason: (!incomplete.is_empty()).then(|| incomplete.join("; ")),
    })
}

async fn assume_role(
    config: &aws_config::SdkConfig,
    role_arn: &str,
    region: &str,
) -> Result<aws_config::SdkConfig> {
    let response = aws_sdk_sts::Client::new(config)
        .assume_role()
        .role_arn(role_arn)
        .role_session_name("witness-managed")
        .duration_seconds(900)
        .send()
        .await?;
    let credentials = response
        .credentials()
        .context("STS returned no assumed-role credentials")?;
    let expires_after = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(
        credentials.expiration().secs() as u64,
    ));
    let credentials = aws_credential_types::Credentials::new(
        credentials.access_key_id().to_owned(),
        credentials.secret_access_key().to_owned(),
        Some(credentials.session_token().to_owned()),
        expires_after,
        "witness-managed-assume-role",
    );
    Ok(aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_types::region::Region::new(region.to_owned()))
        .credentials_provider(credentials)
        .load()
        .await)
}

pub async fn lambda_identity(config: &aws_config::SdkConfig) -> Result<LambdaIdentity> {
    let function_name =
        std::env::var("AWS_LAMBDA_FUNCTION_NAME").context("Lambda function name is unavailable")?;
    let version = std::env::var("AWS_LAMBDA_FUNCTION_VERSION")
        .context("Lambda function version is unavailable")?;
    ensure!(
        !version.is_empty() && version != "$LATEST",
        "managed runs must execute a published Lambda version"
    );
    let response = LambdaClient::new(config)
        .get_function_configuration()
        .function_name(&function_name)
        .qualifier(&version)
        .send()
        .await?;
    Ok(LambdaIdentity {
        function_arn: response
            .function_arn()
            .context("Lambda returned no function ARN")?
            .to_owned(),
        version: response
            .version()
            .context("Lambda returned no published version")?
            .to_owned(),
        code_sha256: response
            .code_sha256()
            .context("Lambda returned no code digest")?
            .to_owned(),
    })
}

async fn policy_test(
    config: &aws_config::SdkConfig,
    principal_arn: &str,
    actions: Vec<String>,
    population: &Population,
    management_account: &str,
    partition: &str,
    region: &str,
) -> Result<Access> {
    let target_account = crate::access::role_account(principal_arn)?;
    let account = population
        .integration_coverage
        .accounts
        .iter()
        .find(|account| account.account_id == target_account)
        .context("test principal is outside the enumerated AWS organization")?;
    ensure!(
        account.state == "active",
        "test principal account is not active"
    );
    let test_config = if target_account == management_account {
        Some(config.clone())
    } else {
        let arn =
            format!("arn:{partition}:iam::{target_account}:role/deixic-managed-evidence-reader");
        assume_role(config, &arn, region).await.ok()
    };
    match test_config {
        Some(config) => match crate::access::aws(&config, principal_arn, actions.clone()).await {
            Ok(result) => Ok(result),
            Err(_) => {
                let mut result = Access::new(
                    "aws",
                    format!("account:{target_account}"),
                    principal_arn.into(),
                    "iam:SimulatePrincipalPolicy",
                    "AWS did not return a complete policy-simulation result.",
                )?;
                result.requested_actions = actions;
                result.fail("IAM policy simulation could not be completed");
                Ok(result)
            }
        },
        None => {
            let mut result = Access::new(
                "aws",
                format!("account:{target_account}"),
                principal_arn.into(),
                "iam:SimulatePrincipalPolicy",
                "The target-account reader role could not be assumed; no policy simulation ran.",
            )?;
            result.requested_actions = actions;
            result.fail("member reader role could not be assumed");
            Ok(result)
        }
    }
}

pub async fn build_run(
    config: &aws_config::SdkConfig,
    input: Input,
    lambda: LambdaIdentity,
    trail_arn: &str,
    request_id: &str,
    destination: &crate::sink::Destination,
    sink: &crate::sink::S3,
) -> Result<ManagedRun> {
    let caller = aws_sdk_sts::Client::new(config)
        .get_caller_identity()
        .send()
        .await?;
    let management_account = caller.account().context("STS returned no account ID")?;
    let partition = caller
        .arn()
        .and_then(|arn| arn.split(':').nth(1))
        .unwrap_or("aws");
    let region = std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".into());
    let population = organization_population(config).await?;
    let actions = crate::access::actions(&input.actions.join(","))?;
    let access = policy_test(
        config,
        &input.principal_arn,
        actions,
        &population,
        management_account,
        partition,
        &region,
    )
    .await?;
    let target_account = crate::access::role_account(&input.principal_arn)?;
    let target_account_name = population
        .integration_coverage
        .accounts
        .iter()
        .find(|account| account.account_id == target_account)
        .context("test principal account was not returned by AWS Organizations")?
        .account_name
        .clone();
    let test = Test::from_access(&access, lambda.code_sha256.clone(), target_account_name);
    let function_name =
        std::env::var("AWS_LAMBDA_FUNCTION_NAME").context("Lambda function name is unavailable")?;
    let cloudtrail = cloudtrail_evidence(
        config,
        trail_arn,
        &function_name,
        &input.audit_period_start,
        &input.audit_period_end,
    )
    .await?;
    let object_name = format!("{request_id}.dsse.json");
    let retention = sink.managed_retention(destination, &object_name).await?;
    Ok(ManagedRun {
        observed_at: format_time(OffsetDateTime::now_utc())?,
        test,
        population,
        lambda,
        cloudtrail,
        retention,
        previous: None,
        tool: Tool::default(),
    })
}

#[derive(Debug, Serialize)]
pub struct Receipt {
    pub output_uri: String,
    pub test_id: String,
    pub test_result: String,
    pub principal_name: String,
    pub users_collected: usize,
    pub provider_user_total: Option<usize>,
    pub provider_total_delta: Option<i64>,
    pub coverage_status: String,
    pub accounts_roster_complete: bool,
    pub organizations_terminal_reached: bool,
    pub population_traversal_complete: bool,
    pub population_complete: bool,
    pub accounts_expected: usize,
    pub accounts_connected: usize,
    pub accounts_unconnected: usize,
    pub cloudtrail_period_covered: bool,
    pub lambda_modifications_in_period: usize,
    pub retain_until: String,
}

pub async fn run_lambda(input: Input, request_id: &str) -> Result<Receipt> {
    ensure!(
        !request_id.is_empty()
            && request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "Lambda request ID contains unsupported characters"
    );
    let config = crate::aws::config(None, None).await;
    let lambda = lambda_identity(&config).await?;
    let trail_arn = std::env::var("WITNESS_AUDIT_TRAIL_ARN")
        .context("WITNESS_AUDIT_TRAIL_ARN is unavailable")?;
    let signing_key = std::env::var("WITNESS_SIGNING_KEY_ARN")
        .context("WITNESS_SIGNING_KEY_ARN is unavailable")?;
    let bucket =
        std::env::var("WITNESS_OUTPUT_BUCKET").context("WITNESS_OUTPUT_BUCKET is unavailable")?;
    let prefix =
        std::env::var("WITNESS_OUTPUT_PREFIX").context("WITNESS_OUTPUT_PREFIX is unavailable")?;
    let destination = crate::sink::Destination::parse(&format!("s3://{bucket}/{prefix}"))?;
    let object_name = format!("{request_id}.dsse.json");
    let sink = crate::sink::S3::new(&config);
    let mut run = build_run(
        &config,
        input,
        lambda,
        &trail_arn,
        request_id,
        &destination,
        &sink,
    )
    .await?;
    run.retention.object_key = format!("{}/{object_name}", destination.prefix);
    let statement = run.statement()?;
    let signer = crate::signer::Key::load(&format!("kms:{signing_key}"), Some(&config)).await?;
    let envelope = crate::dsse::Envelope::sign(&statement, &signer).await?;
    let bytes = serde_json::to_vec_pretty(&envelope)?;
    sink.put_managed(&destination, &run.retention, bytes)
        .await?;
    let coverage = &run.population.integration_coverage;
    Ok(Receipt {
        output_uri: format!("s3://{}/{}", run.retention.bucket, run.retention.object_key),
        test_id: run.test.id.clone(),
        test_result: format!("{:?}", run.test.result).to_ascii_lowercase(),
        principal_name: run.test.principal_name.clone(),
        users_collected: run.population.members.len(),
        provider_user_total: run.population.provider_total,
        provider_total_delta: run.population.provider_total_delta,
        coverage_status: run.population.coverage_status.clone(),
        accounts_roster_complete: coverage.roster_complete,
        organizations_terminal_reached: run.population.organizations_terminal_reached,
        population_traversal_complete: run.population.traversal_complete,
        population_complete: run.population.complete,
        accounts_expected: coverage.expected_accounts,
        accounts_connected: coverage.connected_accounts,
        accounts_unconnected: coverage.unconnected_accounts,
        cloudtrail_period_covered: run.cloudtrail.period_covered,
        lambda_modifications_in_period: run.cloudtrail.modifications.len(),
        retain_until: run.retention.retain_until,
    })
}

pub async fn serve_runtime() -> Result<()> {
    #[derive(Serialize)]
    struct RuntimeError {
        #[serde(rename = "errorType")]
        error_type: &'static str,
        #[serde(rename = "errorMessage")]
        error_message: String,
        #[serde(rename = "stackTrace")]
        stack_trace: Vec<String>,
    }

    let runtime_api =
        std::env::var("AWS_LAMBDA_RUNTIME_API").context("AWS_LAMBDA_RUNTIME_API is unavailable")?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15 * 60))
        .build()?;
    loop {
        let response = client
            .get(format!(
                "http://{runtime_api}/2018-06-01/runtime/invocation/next"
            ))
            .send()
            .await?
            .error_for_status()?;
        let request_id = response
            .headers()
            .get("lambda-runtime-aws-request-id")
            .context("Lambda runtime returned no invocation ID")?
            .to_str()?
            .to_owned();
        let event = response.bytes().await?;
        let result = async {
            let input: Input = serde_json::from_slice(&event)?;
            run_lambda(input, &request_id).await
        }
        .await;
        match result {
            Ok(receipt) => {
                client
                    .post(format!(
                        "http://{runtime_api}/2018-06-01/runtime/invocation/{request_id}/response"
                    ))
                    .json(&receipt)
                    .send()
                    .await?
                    .error_for_status()?;
            }
            Err(error) => {
                client
                    .post(format!(
                        "http://{runtime_api}/2018-06-01/runtime/invocation/{request_id}/error"
                    ))
                    .header(
                        "lambda-runtime-function-error-type",
                        "WitnessManagedRunError",
                    )
                    .json(&RuntimeError {
                        error_type: "WitnessManagedRunError",
                        error_message: format!("{error:#}"),
                        stack_trace: Vec::new(),
                    })
                    .send()
                    .await?
                    .error_for_status()?;
            }
        }
    }
}

pub async fn cloudtrail_evidence(
    config: &aws_config::SdkConfig,
    trail_arn: &str,
    function_name: &str,
    start: &str,
    end: &str,
) -> Result<TrailEvidence> {
    ensure!(
        trail_arn.ends_with(":trail/deixic-witness-managed-audit"),
        "managed runs require the dedicated Witness CloudTrail trail"
    );
    let window_start = parse_time(start)?;
    let window_end = parse_time(end)?;
    ensure!(
        window_start <= window_end,
        "audit period start is after its end"
    );
    let now = OffsetDateTime::now_utc();
    ensure!(window_end <= now, "audit period end is in the future");
    let history_available = window_start >= now - Duration::days(90);
    let client = CloudTrailClient::new(config);
    let mut limitations = Vec::new();
    let trail = match client
        .describe_trails()
        .trail_name_list(trail_arn)
        .include_shadow_trails(false)
        .send()
        .await
    {
        Ok(response) => response
            .trail_list()
            .iter()
            .find(|trail| trail.trail_arn() == Some(trail_arn))
            .cloned(),
        Err(_) => {
            limitations.push("The dedicated CloudTrail trail could not be described.".into());
            None
        }
    };
    if trail.is_none() && limitations.is_empty() {
        limitations.push("The dedicated CloudTrail trail was not found.".into());
    }
    let status = match client.get_trail_status().name(trail_arn).send().await {
        Ok(status) => Some(status),
        Err(_) => {
            limitations.push("CloudTrail status could not be read.".into());
            None
        }
    };
    let selectors = match client
        .get_event_selectors()
        .trail_name(trail_arn)
        .send()
        .await
    {
        Ok(selectors) => Some(selectors),
        Err(_) => {
            limitations.push("CloudTrail event selectors could not be read.".into());
            None
        }
    };
    let records_write_management_events = selectors.as_ref().is_some_and(|selectors| {
        selectors.event_selectors().iter().any(|selector| {
            selector.include_management_events() == Some(true)
                && selector
                    .read_write_type()
                    .is_none_or(|kind| kind != &ReadWriteType::ReadOnly)
        })
    });
    let (lambda_events, trail_events, history_complete) = if history_available {
        let lambda_result =
            lookup_events(&client, "lambda.amazonaws.com", window_start, window_end).await;
        let trail_result =
            lookup_events(&client, "cloudtrail.amazonaws.com", window_start, now).await;
        let (lambda_events, lambda_complete) = match lambda_result {
            Ok(events) => (events, true),
            Err(_) => {
                limitations.push(
                    "Lambda event history lookup failed; absence of modifications is unproven."
                        .into(),
                );
                (Vec::new(), false)
            }
        };
        let (trail_events, trail_complete) = match trail_result {
            Ok(events) => (events, true),
            Err(_) => {
                limitations.push(
                    "CloudTrail event history lookup failed; trail continuity is unproven.".into(),
                );
                (Vec::new(), false)
            }
        };
        (
            lambda_events,
            trail_events,
            lambda_complete && trail_complete,
        )
    } else {
        (Vec::new(), Vec::new(), false)
    };
    let mut history_complete = history_complete;
    let mut modifications = Vec::new();
    for event in &lambda_events {
        match lambda_write_for(event, function_name) {
            Some(true) => match modification(event) {
                Some(modification) => modifications.push(modification),
                None => history_complete = false,
            },
            Some(false) => {}
            None => history_complete = false,
        }
    }
    let mut logging_events = Vec::new();
    for event in &trail_events {
        match trail_write_for(event, trail_arn) {
            Some(true) => match modification(event) {
                Some(change) => logging_events.push(change),
                None => history_complete = false,
            },
            Some(false) => {}
            None => history_complete = false,
        }
    }
    if lambda_events
        .iter()
        .chain(&trail_events)
        .any(|event| !event_record_complete(event))
    {
        history_complete = false;
    }
    let start_logging_time = status
        .as_ref()
        .and_then(|status| status.start_logging_time())
        .map(datetime_string)
        .transpose()?;
    let stop_logging_time = status
        .as_ref()
        .and_then(|status| status.stop_logging_time())
        .map(datetime_string)
        .transpose()?;
    let latest_delivery_time = status
        .as_ref()
        .and_then(|status| status.latest_delivery_time())
        .map(datetime_string)
        .transpose()?;
    let started_before_period = status
        .as_ref()
        .and_then(|status| status.start_logging_time())
        .is_some_and(|time| time.secs() <= window_start.unix_timestamp());
    let stopped_in_period = status
        .as_ref()
        .and_then(|status| status.stop_logging_time())
        .is_some_and(|time| {
            time.secs() >= window_start.unix_timestamp()
                && time.secs() <= window_end.unix_timestamp()
        });
    let stopped_after_period = status
        .as_ref()
        .and_then(|status| status.stop_logging_time())
        .is_some_and(|time| time.secs() > window_end.unix_timestamp());
    let delivery_covers_end = status
        .as_ref()
        .and_then(|status| status.latest_delivery_time())
        .is_some_and(|time| time.secs() >= window_end.unix_timestamp());
    let trail_changed_in_period = !logging_events.is_empty();
    let is_logging = status
        .as_ref()
        .and_then(|status| status.is_logging())
        .unwrap_or(false);
    let multi_region = trail
        .as_ref()
        .and_then(|trail| trail.is_multi_region_trail())
        .unwrap_or(false);
    let log_file_validation_enabled = trail
        .as_ref()
        .and_then(|trail| trail.log_file_validation_enabled())
        .unwrap_or(false);
    let period_covered = history_available
        && history_complete
        && trail.is_some()
        && status.is_some()
        && selectors.is_some()
        && records_write_management_events
        && log_file_validation_enabled
        && multi_region
        && started_before_period
        && !stopped_in_period
        && !trail_changed_in_period
        && delivery_covers_end
        && (is_logging || stopped_after_period);
    if !history_available {
        limitations.push(
            "CloudTrail Event History does not cover the full requested period; its lookup window is limited to 90 days.".into(),
        );
    }
    if !records_write_management_events && selectors.is_some() {
        limitations
            .push("The trail selectors do not confirm write management-event recording.".into());
    }
    if !log_file_validation_enabled && trail.is_some() {
        limitations.push("CloudTrail log file validation is not enabled.".into());
    }
    if !multi_region && trail.is_some() {
        limitations.push("The dedicated audit trail is not multi-region.".into());
    }
    if trail_changed_in_period {
        limitations.push("A write change to the dedicated CloudTrail trail occurred during the requested period.".into());
    }
    if !history_complete && history_available {
        limitations.push(
            "CloudTrail event history did not complete; absence of changes is unproven.".into(),
        );
    }
    if !period_covered && history_available {
        limitations.push("Trail status and event history do not establish continuous recording for the full period.".into());
    }
    modifications.sort_by(|left, right| left.event_time.cmp(&right.event_time));
    let mut trail_changes = logging_events;
    trail_changes.sort_by(|left, right| left.event_time.cmp(&right.event_time));
    Ok(TrailEvidence {
        trail_arn: trail
            .as_ref()
            .and_then(|trail| trail.trail_arn())
            .unwrap_or(trail_arn)
            .to_owned(),
        window_start: format_time(window_start)?,
        window_end: format_time(window_end)?,
        is_logging,
        status_available: status.is_some(),
        selectors_available: selectors.is_some(),
        start_logging_time,
        stop_logging_time,
        latest_delivery_time,
        multi_region,
        log_file_validation_enabled,
        records_write_management_events,
        history_complete,
        period_covered,
        trail_changes,
        modifications,
        limitations,
    })
}

async fn lookup_events(
    client: &CloudTrailClient,
    source: &str,
    start: OffsetDateTime,
    end: OffsetDateTime,
) -> Result<Vec<aws_sdk_cloudtrail::types::Event>> {
    let mut token = None;
    let mut events = Vec::new();
    loop {
        let attribute = LookupAttribute::builder()
            .attribute_key(LookupAttributeKey::EventSource)
            .attribute_value(source)
            .build()
            .context("could not construct CloudTrail event lookup")?;
        let response = client
            .lookup_events()
            .lookup_attributes(attribute)
            .start_time(AwsDateTime::from_secs(start.unix_timestamp()))
            .end_time(AwsDateTime::from_secs(end.unix_timestamp()))
            .set_next_token(token)
            .send()
            .await?;
        events.extend(response.events().iter().cloned());
        token = response.next_token().map(str::to_owned);
        if token.is_none() {
            break;
        }
    }
    Ok(events)
}

fn event_value(event: &aws_sdk_cloudtrail::types::Event) -> Option<serde_json::Value> {
    serde_json::from_str(event.cloud_trail_event()?).ok()
}

fn event_read_only(event: &aws_sdk_cloudtrail::types::Event) -> Option<bool> {
    event_value(event)?
        .get("readOnly")
        .and_then(serde_json::Value::as_bool)
}

fn event_record_complete(event: &aws_sdk_cloudtrail::types::Event) -> bool {
    event.event_name().is_some() && event.event_time().is_some() && event_read_only(event).is_some()
}

fn lambda_write_for(event: &aws_sdk_cloudtrail::types::Event, function_name: &str) -> Option<bool> {
    let read_only = event_read_only(event)?;
    if read_only {
        return Some(false);
    }
    let value = event_value(event)?;
    let target = value
        .get("requestParameters")
        .and_then(|params| params.get("functionName"))
        .and_then(serde_json::Value::as_str);
    let resources = event
        .resources()
        .iter()
        .filter_map(|resource| resource.resource_name())
        .collect::<Vec<_>>();
    if target.is_none() && resources.is_empty() {
        return None;
    }
    Some(
        target.is_some_and(|name| refers_to_function(name, function_name))
            || resources
                .iter()
                .any(|resource| refers_to_function(resource, function_name)),
    )
}

fn refers_to_function(value: &str, function_name: &str) -> bool {
    let name = value
        .split(":function:")
        .last()
        .unwrap_or(value)
        .split(':')
        .next()
        .unwrap_or(value);
    name == function_name
}

fn trail_write_for(event: &aws_sdk_cloudtrail::types::Event, trail_arn: &str) -> Option<bool> {
    let read_only = event_read_only(event)?;
    if read_only {
        return Some(false);
    }
    let value = event_value(event)?;
    let trail_name = trail_arn
        .rsplit_once(":trail/")
        .map_or(trail_arn, |(_, name)| name);
    let request_names = value
        .get("requestParameters")
        .and_then(serde_json::Value::as_object)
        .map(|params| {
            ["name", "trailName", "trailARN", "trailArn"]
                .iter()
                .filter_map(|key| params.get(*key).and_then(serde_json::Value::as_str))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let resources = event
        .resources()
        .iter()
        .filter_map(|resource| resource.resource_name())
        .collect::<Vec<_>>();
    if request_names.is_empty() && resources.is_empty() {
        return None;
    }
    Some(
        request_names
            .iter()
            .any(|name| *name == trail_arn || *name == trail_name)
            || resources.iter().any(|name| {
                *name == trail_arn
                    || *name == trail_name
                    || name.ends_with(&format!(":trail/{trail_name}"))
            }),
    )
}

fn modification(event: &aws_sdk_cloudtrail::types::Event) -> Option<Modification> {
    let event_name = event.event_name()?.to_owned();
    let event_time = event
        .event_time()
        .and_then(|time| datetime_string(time).ok())?;
    Some(Modification {
        event_name,
        event_time,
        actor: event.username().map(str::to_owned),
        event_id: event.event_id().map(str::to_owned),
    })
}

fn datetime_string(value: &AwsDateTime) -> Result<String> {
    format_time(OffsetDateTime::from_unix_timestamp(value.secs())?)
}

fn parse_time(value: &str) -> Result<OffsetDateTime> {
    Ok(OffsetDateTime::parse(
        value,
        &time::format_description::well_known::Rfc3339,
    )?)
}

fn format_time(value: OffsetDateTime) -> Result<String> {
    Ok(value.format(&time::format_description::well_known::Rfc3339)?)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Population {
    pub source: Source,
    pub name: String,
    pub observed_at: String,
    pub complete: bool,
    pub organizations_terminal_reached: bool,
    pub traversal_complete: bool,
    pub provider_total: Option<usize>,
    pub provider_total_delta: Option<i64>,
    pub coverage_status: String,
    pub provider_total_error: Option<String>,
    pub members: Vec<Member>,
    pub integration_coverage: IntegrationCoverage,
    pub api_calls: usize,
    pub pages: usize,
    pub incomplete_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrationCoverage {
    pub roster_complete: bool,
    pub expected_accounts: usize,
    pub connected_accounts: usize,
    pub unconnected_accounts: usize,
    pub accounts: Vec<AccountCoverage>,
    pub cross_source_comparison: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountCoverage {
    pub account_id: String,
    pub account_name: String,
    pub state: String,
    pub reader_connected: bool,
    pub user_count: Option<usize>,
    pub provider_total: Option<usize>,
    pub users_terminal_reached: Option<bool>,
    pub users_complete: Option<bool>,
    pub error: Option<String>,
}

fn provider_totals_reconciled(members: &[Member], accounts: &[AccountCoverage]) -> bool {
    accounts
        .iter()
        .filter(|account| account.state == "active")
        .all(|account| {
            let collected = members
                .iter()
                .filter(|member| member.account_id == account.account_id)
                .count();
            account.user_count == Some(collected) && account.provider_total == Some(collected)
        })
}

impl Population {
    pub fn provider_totals_reconciled(&self) -> bool {
        provider_totals_reconciled(&self.members, &self.integration_coverage.accounts)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Modification {
    pub event_name: String,
    pub event_time: String,
    pub actor: Option<String>,
    pub event_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrailEvidence {
    pub trail_arn: String,
    pub window_start: String,
    pub window_end: String,
    pub is_logging: bool,
    pub status_available: bool,
    pub selectors_available: bool,
    pub start_logging_time: Option<String>,
    pub stop_logging_time: Option<String>,
    pub latest_delivery_time: Option<String>,
    pub multi_region: bool,
    pub log_file_validation_enabled: bool,
    pub records_write_management_events: bool,
    pub history_complete: bool,
    pub period_covered: bool,
    pub trail_changes: Vec<Modification>,
    pub modifications: Vec<Modification>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LambdaIdentity {
    pub function_arn: String,
    pub version: String,
    pub code_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectRetention {
    pub mode: String,
    pub retain_until: String,
    pub bucket: String,
    pub object_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManagedRun {
    pub observed_at: String,
    pub test: Test,
    pub population: Population,
    pub lambda: LambdaIdentity,
    pub cloudtrail: TrailEvidence,
    pub retention: ObjectRetention,
    pub previous: Option<String>,
    pub tool: Tool,
}

impl ManagedRun {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.test.id == "aws.iam.role-policy-simulation.v1",
            "unsupported managed test"
        );
        ensure!(
            !self.test.principal_name.is_empty(),
            "managed test principal name is absent"
        );
        ensure!(
            !self.test.principal_arn.is_empty(),
            "managed test principal ARN is absent"
        );
        ensure!(
            !self.test.principal_account_id.is_empty(),
            "managed test account ID is absent"
        );
        ensure!(
            !self.test.principal_account_name.is_empty(),
            "managed test account name is absent"
        );
        ensure!(
            !self.test.requested_actions.is_empty(),
            "managed test has no requested actions"
        );
        ensure!(
            self.test.checks.len() <= 100,
            "managed test has too many checks"
        );
        ensure!(
            self.test.requested_actions.len() <= 100,
            "managed test has too many requested actions"
        );
        let mut actions = std::collections::BTreeSet::new();
        for action in &self.test.requested_actions {
            let (service, operation) = action
                .split_once(':')
                .context("managed test action is malformed")?;
            ensure!(
                !service.is_empty()
                    && !operation.is_empty()
                    && service.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-')
                    && operation.bytes().all(|byte| byte.is_ascii_alphanumeric()),
                "managed test action must be explicit and contain no wildcards"
            );
            ensure!(
                actions.insert(action.clone()),
                "managed test repeats a requested action"
            );
        }
        let mut results = std::collections::BTreeSet::new();
        for check in &self.test.checks {
            ensure!(
                actions.contains(&check.action),
                "managed test returned an unrequested action"
            );
            ensure!(
                results.insert(&check.action),
                "managed test repeats an action result"
            );
        }
        let expected_result = if !self.test.complete
            || self.test.checks.len() != self.test.requested_actions.len()
            || self
                .test
                .checks
                .iter()
                .any(|check| !check.missing_context.is_empty())
        {
            Verdict::Indeterminate
        } else if self
            .test
            .checks
            .iter()
            .all(|check| matches!(&check.decision, Decision::Allowed))
        {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        ensure!(
            self.test.result == expected_result,
            "managed test verdict does not match its results"
        );
        let principal_account = crate::access::role_account(&self.test.principal_arn)?;
        ensure!(
            principal_account == self.test.principal_account_id,
            "managed test principal does not match its account"
        );
        ensure!(
            self.population
                .integration_coverage
                .accounts
                .iter()
                .any(
                    |account| account.account_id == self.test.principal_account_id
                        && account.account_name == self.test.principal_account_name
                        && account.state == "active"
                ),
            "managed test target account is absent from the active population"
        );
        if self.test.complete {
            ensure!(
                self.test.checks.len() == self.test.requested_actions.len(),
                "complete managed test is missing action results"
            );
        } else {
            ensure!(
                self.test.incomplete_reason.is_some(),
                "incomplete test has no reason"
            );
        }
        ensure!(
            self.population.source.kind == "aws",
            "managed population must be AWS"
        );
        ensure!(
            self.population.name == "iam_users",
            "unsupported managed AWS population"
        );
        ensure!(
            self.population.complete || self.population.incomplete_reason.is_some(),
            "incomplete population has no reason"
        );
        ensure!(
            !self.population.traversal_complete || self.population.organizations_terminal_reached,
            "population traversal claims completion before Organizations reached its terminal marker"
        );
        ensure!(
            !self.population.traversal_complete
                || self
                    .population
                    .integration_coverage
                    .accounts
                    .iter()
                    .all(|account| account.state != "unknown"),
            "population traversal claims completion with an unknown account state"
        );
        ensure!(
            self.population.provider_total_delta
                == self.population.provider_total.and_then(|total| {
                    i64::try_from(total as i128 - self.population.members.len() as i128).ok()
                }),
            "provider total delta does not match the population"
        );
        let expected_provider_total = (self.population.integration_coverage.roster_complete
            && self
                .population
                .integration_coverage
                .accounts
                .iter()
                .filter(|account| account.state == "active")
                .all(|account| account.provider_total.is_some()))
        .then(|| {
            self.population
                .integration_coverage
                .accounts
                .iter()
                .filter(|account| account.state == "active")
                .fold(0usize, |total, account| {
                    total.saturating_add(account.provider_total.unwrap_or(0))
                })
        });
        ensure!(
            self.population.provider_total == expected_provider_total,
            "provider total does not match the per-account totals"
        );
        let expected_coverage_status = if !self.population.integration_coverage.roster_complete {
            "organization_roster_incomplete"
        } else if self.population.integration_coverage.unconnected_accounts > 0 {
            "accounts_missing_reader_access"
        } else if self.population.provider_total.is_none() {
            "provider_total_unavailable"
        } else if self.population.provider_totals_reconciled() {
            "provider_totals_match"
        } else {
            "provider_total_mismatch"
        };
        ensure!(
            self.population.coverage_status == expected_coverage_status
                && self.population.integration_coverage.status == expected_coverage_status,
            "coverage status does not match the per-account evidence"
        );
        ensure!(
            self.population.integration_coverage.connected_accounts
                + self.population.integration_coverage.unconnected_accounts
                == self.population.integration_coverage.expected_accounts,
            "integration coverage account counts do not reconcile"
        );
        let active_accounts = self
            .population
            .integration_coverage
            .accounts
            .iter()
            .filter(|account| account.state == "active")
            .count();
        let connected_accounts = self
            .population
            .integration_coverage
            .accounts
            .iter()
            .filter(|account| account.state == "active" && account.reader_connected)
            .count();
        ensure!(
            active_accounts == self.population.integration_coverage.expected_accounts
                && connected_accounts == self.population.integration_coverage.connected_accounts,
            "integration coverage does not match the active account roster"
        );
        let active_account_reads_complete = self
            .population
            .integration_coverage
            .accounts
            .iter()
            .filter(|account| account.state == "active")
            .all(|account| account.users_complete == Some(true));
        let active_account_traversals_complete = self
            .population
            .integration_coverage
            .accounts
            .iter()
            .filter(|account| account.state == "active")
            .all(|account| account.users_terminal_reached == Some(true));
        ensure!(
            !self.population.complete
                || (self.population.integration_coverage.roster_complete
                    && active_account_reads_complete),
            "complete population has an incomplete source read"
        );
        ensure!(
            !self.population.traversal_complete || active_account_traversals_complete,
            "population traversal claims completion before an account reached its terminal marker"
        );
        ensure!(
            !self.lambda.function_arn.is_empty(),
            "Lambda function ARN is absent"
        );
        ensure!(!self.lambda.version.is_empty(), "Lambda version is absent");
        ensure!(
            !self.lambda.code_sha256.is_empty(),
            "Lambda code digest is absent"
        );
        ensure!(
            self.test.implementation_sha256 == self.lambda.code_sha256,
            "test implementation digest does not match the executing Lambda"
        );
        ensure!(
            self.cloudtrail.window_start <= self.cloudtrail.window_end,
            "CloudTrail audit window is reversed"
        );
        ensure!(
            !self.cloudtrail.period_covered
                || (self.cloudtrail.history_complete
                    && self.cloudtrail.status_available
                    && self.cloudtrail.selectors_available
                    && !self.cloudtrail.trail_arn.is_empty()
                    && self.cloudtrail.start_logging_time.is_some()
                    && self.cloudtrail.records_write_management_events
                    && self.cloudtrail.multi_region
                    && self.cloudtrail.log_file_validation_enabled
                    && self.cloudtrail.trail_changes.is_empty()),
            "CloudTrail coverage claim lacks current trail status"
        );
        ensure!(
            self.retention.mode == "COMPLIANCE",
            "managed outputs require compliance retention"
        );
        ensure!(
            !self.retention.object_key.is_empty(),
            "retained output key is absent"
        );
        ensure!(
            !self.retention.bucket.is_empty(),
            "retained output bucket is absent"
        );
        ensure!(
            self.population.members.iter().all(|m| {
                !m.id.is_empty()
                    && !m.name.is_empty()
                    && !m.account_id.is_empty()
                    && !m.account_name.is_empty()
            }),
            "population member is missing its name or identifier"
        );
        let ids: std::collections::BTreeSet<_> =
            self.population.members.iter().map(|m| &m.id).collect();
        ensure!(
            ids.len() == self.population.members.len(),
            "population members contain duplicate identifiers"
        );
        ensure!(
            self.population.members.iter().all(|member| {
                self.population
                    .integration_coverage
                    .accounts
                    .iter()
                    .any(|account| {
                        account.account_id == member.account_id && account.reader_connected
                    })
            }),
            "population member has no connected source account"
        );
        Ok(())
    }

    pub fn statement(&self) -> Result<Statement<Self>> {
        self.validate()?;
        let digest = digest::sha256(&serde_jcs::to_vec(&self.population.members)?);
        Ok(Statement {
            statement_type: STATEMENT_TYPE.into(),
            subject: vec![Subject {
                name: format!(
                    "aws:{}/{}",
                    self.population.source.scope, self.population.name
                ),
                digest: BTreeMap::from([("sha256".into(), digest)]),
            }],
            predicate_type: PREDICATE_TYPE.into(),
            predicate: self.clone(),
        })
    }
}

impl Statement<ManagedRun> {
    pub fn validate_managed(&self) -> Result<()> {
        ensure!(
            self.statement_type == STATEMENT_TYPE && self.predicate_type == PREDICATE_TYPE,
            "unsupported managed statement"
        );
        ensure!(
            self.subject.len() == 1,
            "managed statement must have one subject"
        );
        let expected = digest::sha256(&serde_jcs::to_vec(&self.predicate.population.members)?);
        ensure!(
            self.subject[0].digest.get("sha256") == Some(&expected),
            "managed population digest mismatch"
        );
        ensure!(
            self.subject[0].name
                == format!(
                    "aws:{}/{}",
                    self.predicate.population.source.scope, self.predicate.population.name
                ),
            "managed subject does not match its population"
        );
        self.predicate.validate()
    }
}
