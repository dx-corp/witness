# Managed AWS runs

The AWS managed mode runs a fixed, versioned IAM policy-simulation test and an IAM-user census inside the published `deixic-managed-evidence-collector` Lambda version. It signs one DSSE envelope with `alias/deixic-witness-managed-signing`; that envelope contains the test inputs and decisions, execution time, named population, provider totals, account coverage, Lambda identity, and CloudTrail evidence. It is stored as one S3 object under `managed-runs/` with object-level S3 Object Lock in COMPLIANCE mode.

## What the result establishes

- The test is `aws.iam.role-policy-simulation.v1`. Its principal must be an IAM role in the AWS Organization; users and groups are not supported. A Pass means every submitted action returned `allowed` with no missing context. It is an IAM policy simulation, not a live operation and not proof of trust-policy, resource-policy, session-policy, or effective access.
- The census follows AWS Organizations account pagination to its terminal token, then calls IAM `ListUsers` in each active account. The signed result reports the Organizations terminal marker and each account's IAM terminal marker separately from overall completeness. The management-account collector role reads its own account; other active accounts use `deixic-managed-evidence-reader`. Missing roles and failed reads remain in the signed account-coverage list and increase the visible account delta.
- IAM `GetAccountSummary` is the independent user total where it is available. A missing total is unknown, never zero. AWS Organizations does not provide a separate account total; its terminal paginated roster is the baseline. This AWS-only run does not compare Workspace, Rippling, or another identity provider.
- The dedicated multi-region CloudTrail trail records write management events and has log-file validation enabled. The Lambda checks the trail's current status and event selectors, its in-period write-event history (including start/stop or configuration changes), latest delivery time, and all returned write events for its function, including version and alias changes. In-period Lambda changes are listed in the signed result and make `witness verify` exit 1; any in-period trail change leaves continuous coverage unproven.
- AWS CloudTrail Event History is limited to 90 days. Lookup failures and unavailable trail status/selectors are signed as unproven, not as empty history. For an older requested period the signed result says period coverage is unproven; an empty modification list is not evidence that no change occurred. Do not use such a run to claim code integrity for the full period.

The verification summary displays account and user names and hides technical digests by default. Use `witness verify --show-digests` only when the auditor needs to inspect the Lambda code digest. The signed JSON remains the evidence of record; this summary is a human-readable view of it.

## Dogfood deployment

The CloudFormation template owns the dedicated audit trail, its log bucket, the signing key, the evidence bucket, and the Lambda function. The collector execution role and member-reader roles are managed by the AWS IaC stack. Apply the protected IaC workflow first so the collector role exists before CloudFormation creates the KMS key policy. Use `us-east-1` and retain `deixic-managed-evidence-collector` as the only principal trusted by the member-reader role.

1. Deploy `deploy/aws-managed/template.yaml` with `DeployLambda=false`. The evidence and CloudTrail log buckets default to 365 days of COMPLIANCE retention for the dogfood environment. This is not a general legal-retention recommendation.
2. Build the AL2023 bootstrap archive with `deploy/aws-managed/package.sh`, then upload it to the evidence bucket at the configured `BootstrapObjectKey`. Object Lock also retains this package.
3. Update the stack with `DeployLambda=true` and the collector role ARN. Invoke the `managed` alias, not `$LATEST`.
4. Supply a JSON event with an ISO-8601 UTC audit window, one role ARN from the organization, and 1–100 explicit IAM actions:

```json
{
  "audit_period_start": "2026-12-01T00:00:00Z",
  "audit_period_end": "2026-12-14T11:30:00Z",
  "principal_arn": "arn:aws:iam::123456789012:role/auditor",
  "actions": ["iam:ListUsers"]
}
```

The Lambda response names the locked S3 object and summarizes the test and coverage. Download the `.dsse.json` object and verify it with the signing key's trusted public key:

```sh
witness verify managed-run.dsse.json --public-key trusted-public-key.pem
```

Exit 0 means the signature verifies, the requested IAM simulation passes, Organizations and all active-account IAM traversals reach their terminal markers, provider totals reconcile, every active account has reader access, CloudTrail covers the requested period, and no in-period Lambda write events were returned. Exit 1 is a signed result that needs review: an incomplete traversal, failed or indeterminate test, coverage gap, provider-total mismatch, unproven CloudTrail period, or a Lambda modification. Exit 2 means verification failed. This first path is AWS-only; GitHub's existing user-run census is not represented as managed Lambda evidence.
