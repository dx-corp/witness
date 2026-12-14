mod support;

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

#[tokio::test]
async fn managed_statement_signs_named_census_test_and_period_evidence_together() {
    let data = run();
    let statement = data.statement().unwrap();
    let key = signer();
    let public = key.public_key(false).unwrap();
    let envelope = Envelope::sign(&statement, &key).await.unwrap();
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
