mod support;

use std::{
    io::{Read, Write},
    net::TcpListener,
};
use witness::{
    access::{Access, Check, Decision, Observation},
    dsse::Envelope,
    managed::{
        AccountCoverage, IntegrationCoverage, LambdaIdentity, ManagedRun, Member, Modification,
        ObjectRetention, Population, Test, TrailEvidence, Verdict,
    },
    signer::Key,
    statement::{Source, Tool},
};

fn signer() -> Key {
    Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[9; 32]))
}

fn run() -> ManagedRun {
    ManagedRun {
        observed_at: "2026-12-14T12:00:00Z".into(),
        test: Test {
            id: "aws.iam.role-policy-simulation.v1".into(),
            implementation_sha256: "lambda-code-digest".into(),
            principal_arn: "arn:aws:iam::234567890123:role/auditor-role".into(),
            principal_name: "auditor-role".into(),
            principal_account_id: "234567890123".into(),
            principal_account_name: "Example Member Account".into(),
            requested_actions: vec!["iam:ListUsers".into()],
            result: Verdict::Pass,
            complete: true,
            incomplete_reason: None,
            observed_at: "2026-12-14T11:59:00Z".into(),
            checks: vec![Check {
                action: "iam:ListUsers".into(),
                decision: Decision::Allowed,
                missing_context: vec![],
            }],
            limitations: "IAM policy simulation only; no target action was executed.".into(),
        },
        population: Population {
            source: Source {
                kind: "aws".into(),
                scope: "organization:management-account:123456789012".into(),
            },
            name: "iam_users".into(),
            observed_at: "2026-12-14T11:58:00Z".into(),
            complete: true,
            organizations_terminal_reached: true,
            traversal_complete: true,
            provider_total: Some(1),
            provider_total_delta: Some(0),
            coverage_status: "provider_totals_match".into(),
            provider_total_error: None,
            members: vec![Member {
                id: "arn:aws:iam::234567890123:user/alice".into(),
                name: "alice".into(),
                account_id: "234567890123".into(),
                account_name: "Example Member Account".into(),
                state: None,
            }],
            integration_coverage: IntegrationCoverage {
                roster_complete: true,
                expected_accounts: 2,
                connected_accounts: 2,
                unconnected_accounts: 0,
                accounts: vec![
                    AccountCoverage {
                        account_id: "123456789012".into(),
                        account_name: "Example Management Account".into(),
                        state: "active".into(),
                        reader_connected: true,
                        user_count: Some(0),
                        provider_total: Some(0),
                        users_terminal_reached: Some(true),
                        users_complete: Some(true),
                        error: None,
                    },
                    AccountCoverage {
                        account_id: "234567890123".into(),
                        account_name: "Example Member Account".into(),
                        state: "active".into(),
                        reader_connected: true,
                        user_count: Some(1),
                        provider_total: Some(1),
                        users_terminal_reached: Some(true),
                        users_complete: Some(true),
                        error: None,
                    },
                ],
                cross_source_comparison:
                    "not available: this AWS-only run has no external identity provider".into(),
                status: "provider_totals_match".into(),
            },
            api_calls: 8,
            pages: 4,
            incomplete_reason: None,
        },
        lambda: LambdaIdentity {
            function_arn:
                "arn:aws:lambda:us-east-1:123456789012:function:deixic-managed-evidence-collector:1"
                    .into(),
            version: "1".into(),
            code_sha256: "lambda-code-digest".into(),
        },
        cloudtrail: TrailEvidence {
            trail_arn:
                "arn:aws:cloudtrail:us-east-1:123456789012:trail/deixic-witness-managed-audit"
                    .into(),
            window_start: "2026-12-01T00:00:00Z".into(),
            window_end: "2026-12-14T11:30:00Z".into(),
            is_logging: true,
            status_available: true,
            selectors_available: true,
            start_logging_time: Some("2026-11-01T00:00:00Z".into()),
            stop_logging_time: None,
            latest_delivery_time: Some("2026-12-14T11:45:00Z".into()),
            multi_region: true,
            log_file_validation_enabled: true,
            records_write_management_events: true,
            history_complete: true,
            period_covered: true,
            trail_changes: vec![],
            modifications: vec![Modification {
                event_name: "UpdateFunctionConfiguration".into(),
                event_time: "2026-12-05T12:00:00Z".into(),
                actor: Some("release-role".into()),
                event_id: Some("event-id".into()),
            }],
            limitations: vec![],
        },
        retention: ObjectRetention {
            mode: "COMPLIANCE".into(),
            retain_until: "2027-12-14T12:00:00Z".into(),
            bucket: "witness-test-output-123456789012".into(),
            object_key: "managed-runs/request.dsse.json".into(),
        },
        previous: None,
        tool: Tool::default(),
    }
}

async fn verify_cli(data: ManagedRun, directory: &std::path::Path) -> std::process::Output {
    let statement = data.statement().unwrap();
    let key = signer();
    let public = key.public_key(false).unwrap();
    let envelope = Envelope::sign(&statement, &key).await.unwrap();
    let path = directory.join("managed-run.dsse.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&envelope).unwrap()).unwrap();
    support::witness()
        .args(["verify"])
        .arg(&path)
        .args(["--public-key", &public])
        .output()
        .unwrap()
}

#[tokio::test]
async fn managed_statement_signs_named_census_test_and_period_evidence_together() {
    let data = run();
    let statement = data.statement().unwrap();
    let key = signer();
    let public = key.public_key(false).unwrap();
    let mut envelope = Envelope::sign(&statement, &key).await.unwrap();
    envelope.signatures[0].keyid = "attacker-controlled-key-attribution".into();
    let Observation::Managed(verified) = envelope.verify_observation(&public).unwrap() else {
        panic!("expected a managed AWS statement");
    };
    assert_eq!(
        verified.predicate.test.id,
        "aws.iam.role-policy-simulation.v1"
    );
    assert_eq!(verified.predicate.population.members[0].name, "alice");
    assert_eq!(
        verified.predicate.population.members[0].account_name,
        "Example Member Account"
    );
    assert_eq!(
        verified
            .predicate
            .population
            .integration_coverage
            .unconnected_accounts,
        0
    );
    assert_eq!(verified.predicate.cloudtrail.modifications.len(), 1);
    assert_eq!(verified.predicate.retention.mode, "COMPLIANCE");

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("managed-run.dsse.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&envelope).unwrap()).unwrap();
    let output = support::witness()
        .args(["verify"])
        .arg(&path)
        .args(["--public-key", &public])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let summary = String::from_utf8_lossy(&output.stdout);
    assert!(summary.contains("alice"));
    assert!(summary.contains("Example Member Account"));
    assert!(summary.contains("UpdateFunctionConfiguration"));
    assert!(summary.contains("Technical digests hidden"));
    assert!(summary.contains("Trusted public key SHA-256 (SPKI):"));
    assert!(!summary.contains("attacker-controlled-key-attribution"));
    assert!(!summary.contains("lambda-code-digest"));
    println!("Synthetic fixture only; this is not a live AWS run.\n{summary}");
}

#[test]
fn iam_policy_simulation_verdict_preserves_indeterminate_and_denied_results() {
    let mut access = Access::new(
        "aws",
        "account:123456789012".into(),
        "arn:aws:iam::123456789012:role/auditor".into(),
        "iam:SimulatePrincipalPolicy",
        "simulation only",
    )
    .unwrap();
    access.requested_actions = vec!["iam:ListUsers".into()];
    access.complete = true;
    access.checks = vec![Check {
        action: "iam:ListUsers".into(),
        decision: Decision::Allowed,
        missing_context: vec![],
    }];
    assert_eq!(
        Test::from_access(&access, "digest".into(), "Example".into()).result,
        Verdict::Pass
    );
    access.checks[0].decision = Decision::ExplicitDeny;
    assert_eq!(
        Test::from_access(&access, "digest".into(), "Example".into()).result,
        Verdict::Fail
    );
    access.checks[0].missing_context = vec!["aws:SourceIp".into()];
    assert_eq!(
        Test::from_access(&access, "digest".into(), "Example".into()).result,
        Verdict::Indeterminate
    );
}

#[tokio::test]
async fn opposite_account_total_differences_cannot_pass() {
    let mut data = run();
    data.cloudtrail.modifications.clear();
    let baseline_dir = tempfile::tempdir().unwrap();
    let baseline = verify_cli(data.clone(), baseline_dir.path()).await;
    assert_eq!(baseline.status.code(), Some(0));

    data.population.integration_coverage.accounts[0].provider_total = Some(1);
    data.population.integration_coverage.accounts[1].provider_total = Some(0);
    data.population.coverage_status = "provider_total_mismatch".into();
    data.population.integration_coverage.status = "provider_total_mismatch".into();
    assert_eq!(data.population.provider_total, Some(1));
    assert_eq!(data.population.provider_total_delta, Some(0));
    assert!(!data.population.provider_totals_reconciled());

    let mismatch_dir = tempfile::tempdir().unwrap();
    let output = verify_cli(data, mismatch_dir.path()).await;
    assert_eq!(output.status.code(), Some(1));
    let summary = String::from_utf8_lossy(&output.stdout);
    assert!(summary.contains("provider-total delta: 0"));
    assert!(summary.contains("provider_total_mismatch"));
}

#[test]
fn managed_template_pins_package_and_retains_published_versions() {
    let template = include_str!("../deploy/aws-managed/template.yaml");
    assert!(template.contains("ManagedPackageMustBePinned:"));
    assert!(template.contains("S3ObjectVersion: !Ref BootstrapObjectVersion"));
    assert!(template.contains("CodeSha256: !Ref BootstrapCodeSha256"));
    assert!(!template.contains("!GetAtt ManagedFunction.CodeSha256"));
    let version = template.split("  ManagedVersion:").nth(1).unwrap();
    let version = version.split("  ManagedAlias:").next().unwrap();
    assert!(version.contains("DeletionPolicy: Retain"));
    assert!(version.contains("UpdateReplacePolicy: Retain"));
}

fn cloudtrail_mock(
    trail_arn: &str,
    window_start: time::OffsetDateTime,
    now: time::OffsetDateTime,
    selector_change: time::OffsetDateTime,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let trail_arn = trail_arn.to_owned();
    let thread = std::thread::spawn(move || {
        let mut lookups = 0;
        for _ in 0..5 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut bytes = vec![];
            let mut buffer = [0u8; 4096];
            loop {
                let count = stream.read(&mut buffer).unwrap();
                if count == 0 {
                    break;
                }
                bytes.extend_from_slice(&buffer[..count]);
                if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&bytes[..end]);
                    let length = header
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if bytes.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            let request = String::from_utf8_lossy(&bytes);
            let body = if request.contains("DescribeTrails") {
                serde_json::json!({"trailList":[{
                    "TrailARN":trail_arn,
                    "IsMultiRegionTrail":true,
                    "LogFileValidationEnabled":true
                }]})
            } else if request.contains("GetTrailStatus") {
                serde_json::json!({
                    "IsLogging":true,
                    "StartLoggingTime":window_start.unix_timestamp(),
                    "LatestDeliveryTime":now.unix_timestamp()
                })
            } else if request.contains("GetEventSelectors") {
                serde_json::json!({"EventSelectors":[{
                    "ReadWriteType":"WriteOnly",
                    "IncludeManagementEvents":true
                }]})
            } else {
                assert!(
                    request.contains("LookupEvents"),
                    "unexpected request: {request}"
                );
                lookups += 1;
                if lookups == 1 {
                    serde_json::json!({"Events":[]})
                } else {
                    let request_body = request.split("\r\n\r\n").nth(1).unwrap();
                    let request_json: serde_json::Value =
                        serde_json::from_str(request_body).unwrap();
                    let lookup_end = request_json["EndTime"].as_f64().unwrap();
                    let event_payload = serde_json::json!({
                        "readOnly":false,
                        "requestParameters":{"name":"deixic-witness-managed-audit"}
                    });
                    let events = if (selector_change.unix_timestamp() as f64) <= lookup_end {
                        vec![serde_json::json!({
                            "EventName":"PutEventSelectors",
                            "EventTime":selector_change.unix_timestamp(),
                            "EventId":"selector-change-after-window",
                            "CloudTrailEvent":event_payload.to_string()
                        })]
                    } else {
                        vec![]
                    };
                    serde_json::json!({"Events":events})
                }
            };
            let body = body.to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });
    (endpoint, thread)
}

#[tokio::test]
async fn selector_change_after_window_invalidates_current_snapshot() {
    let now = time::OffsetDateTime::now_utc();
    let window_start = now - time::Duration::hours(3);
    let window_end = now - time::Duration::hours(2);
    let selector_change = now - time::Duration::hours(1);
    let trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/deixic-witness-managed-audit";
    let (endpoint, thread) = cloudtrail_mock(trail_arn, window_start, now, selector_change);
    let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_types::region::Region::new("us-east-1"))
        .credentials_provider(aws_credential_types::Credentials::new(
            "mock",
            "mock",
            None,
            None,
            "managed-test",
        ))
        .endpoint_url(endpoint)
        .load()
        .await;
    let evidence = witness::managed::cloudtrail_evidence(
        &config,
        trail_arn,
        "deixic-managed-evidence-collector",
        &window_start
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
        &window_end
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    )
    .await
    .unwrap();
    thread.join().unwrap();
    assert!(!evidence.period_covered);
    assert_eq!(evidence.trail_changes.len(), 1);
    assert_eq!(evidence.trail_changes[0].event_name, "PutEventSelectors");
    assert_eq!(
        evidence.trail_changes[0].event_id.as_deref(),
        Some("selector-change-after-window")
    );
}
