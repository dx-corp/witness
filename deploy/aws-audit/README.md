# Reperform AWS checks from signed Lambda receipts

A customer runs fixed read-only procedures in one AWS account: the default
security group check and the AWS Organizations account census.
An auditor can check the signed result without AWS credentials or Deixic.
This companion to Witness uses a separate receipt format. Do not use the
Witness census verifier for these receipts.

## Procedure

Read [the complete Lambda source](runner/evidence.py). Starting from the
execution account, enumerate enabled regions, independently page through VPCs
and groups named default, and require exactly one such group per VPC. Both
permission arrays must be empty. Retain their lengths, identities and request
IDs. No CIDRs, secrets, tags or rule bodies are needed. A denied read, repeated
cursor, missing group or difference from the separately established inventory
leaves a gap. A failed invocation leaves a missing receipt.

## Procedure: AWS Organizations account census

Event `{"nonce": "<challenge>", "procedure": "organizations_accounts"}`.
The Lambda reads `organizations:DescribeOrganization`, then calls
`organizations:ListAccounts` until a page comes back without `NextToken`.
Empty pages that carry a cursor are followed. For each page it signs the AWS
request ID, the SHA-256 of the canonical response (ResponseMetadata removed,
keys sorted, timestamps ISO 8601), the account IDs, names and statuses on that
page, and whether a `NextToken` was present. Emails and ARNs are not kept.

The census is `complete` only when the last page is terminal and no cursor
repeated, no cursor was empty and no call failed. The single test,
`all_accounts_active`, fails every member whose Status is not `ACTIVE`.
It reads `State` when `Status` is absent. If the account is not the
organization's management account and cannot list accounts as a delegated
administrator, the receipt records a gap. Gaps and incomplete censuses
produce `INCOMPLETE`, never `PASS`. The signed output looks like this:

```json
{"body": {
  "procedure": "aws.organizations.accounts/v1",
  "source": "<SHA-256 of runner/evidence.py>",
  "nonce": "<auditor challenge>",
  "function": "arn:aws:lambda:us-east-1:111111111111:function:example:1",
  "account": "111111111111", "request": "<Lambda request ID>",
  "key": "<KMS key ARN>", "start": "...", "end": "...",
  "output": "s3://<receipt bucket>/receipts/organizations_accounts/<nonce>.json",
  "organization": {"id": "o-example", "management_account": "111111111111",
                   "caller_role": "management"},
  "pages": [{"request": "<AWS request ID>", "response_sha256": "<hex>",
             "accounts": [{"id": "111111111111", "name": "Management", "status": "ACTIVE"}],
             "next_token": false}],
  "census": {"complete": true, "members": [{"id": "111111111111", "name": "Management", "status": "ACTIVE"}]},
  "gaps": [],
  "test": {"id": "all_accounts_active", "result": "PASS", "failing": []}},
 "signature": "<base64 ECDSA P-256 over SHA-256 of the canonical body>"}
```

`output` appears only when the receipt bucket is enabled. Offline, the
workpaper checks the signature, the challenge, the collector digest against
the reviewed source and that every page's members concatenate to the census.
It also checks that only the last page lacks a cursor and recomputes the test.
A slot may list the auditor's independently sourced account IDs in `scope`.
Any account in one list and not the other is a gap. A complete census with
no account named George shows that AWS Organizations reported no such member
at the signed time. The page hash commits to the raw response. The receipt
does not carry that response, so the hash cannot be recomputed offline.

## Customer deployment

Use Python 3.11+, OpenSSL and AWS CLI v2. From this directory, install the
workpaper dependencies in a virtual environment with
`python3 -m pip install -r requirements.txt`. The Lambda uses the AWS SDK
provided by its runtime.

Select the authorized AWS profile and region and set BUCKET to a private artifact
bucket in that region. Use a fresh STACK name per release. This provisions
a role, signing key, function, versioned log bucket and dedicated multi-region
trail. Set `OutputRetentionDays` above 0 to add a receipt bucket with
S3 Object Lock in COMPLIANCE mode. The Lambda writes every signed receipt there
and refuses to overwrite one. Nobody, including the root user, can delete a
receipt or shorten its retention before it expires, so choose the period
deliberately. For Organizations, deploy in the management account or a
delegated administrator account. Additional management event copies, invocation data events, KMS and
storage can incur charges. The log bucket and key survive stack deletion.
The trail records account-wide management events. Restrict access to its logs.

```sh
set -eu
digest=$(python3 workpaper.py package)
key="audit/$STACK/runner.zip"
aws s3 cp runner.zip "s3://$BUCKET/$key"
aws cloudformation deploy --stack-name "$STACK" --template-file template.yaml \
  --capabilities CAPABILITY_IAM --parameter-overrides \
  ArtifactBucket="$BUCKET" ArtifactKey="$key" CodeDigest="$digest" \
  OutputRetentionDays="${RETENTION_DAYS:-0}"
aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].Outputs'
```

For this revision, the packaged runner's SHA-256 digest (base64) is
`FcRk20VPfr+u4lFlcRoONEy9SS2Rnbvn5eBFj8DOHjU=`. Recompute it with the package
command after changing the runner source or ZIP metadata.

Record the numbered function ARN, key ARN and trail ARN independently.
The auditor obtains the key directly or compares its fingerprint out of band.
Using the independently confirmed KEY_ARN:

```sh
aws kms get-public-key --key-id "$KEY_ARN" --query PublicKey --output text |
  openssl base64 -d -A | openssl pkey -pubin -inform DER -out public.pem
openssl pkey -pubin -in public.pem -outform DER | openssl dgst -sha256
```

## Auditor challenge

Before collection, retain a separate policy.json and the reviewed source.
For each expected observation supply a fresh nonce from `openssl rand -hex 32`,
a timezone-aware window and an independent region-to-VPC inventory (for
example, reconciled AWS Config and account-owner records). Include enabled
regions with no VPCs as empty arrays. Investigate differences before revising
scope. Keep prior expectations. Synthetic example:

```json
{
  "account": "111111111111",
  "function": "arn:aws:lambda:us-east-1:111111111111:function:example:1",
  "key": "arn:aws:kms:us-east-1:111111111111:key/example",
  "slots": [{
    "from": "2026-01-01T00:00:00+00:00",
    "until": "2026-01-02T00:00:00+00:00",
    "nonce": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "scope": {"us-east-1": ["vpc-example"], "us-west-2": []}
  }, {
    "procedure": "organizations_accounts",
    "from": "2026-01-01T00:00:00+00:00",
    "until": "2026-01-02T00:00:00+00:00",
    "nonce": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "scope": ["111111111111", "222222222222"]
  }]
}
```

A slot without `procedure` runs the default security group check. For
`organizations_accounts`, `scope` is optional.

Run the first two commands as the customer or delegated challenger with
GetFunctionConfiguration and InvokeFunction on that exact version. Run the
last command offline using the auditor's own policy, public key and source.
Keep receipts in a dedicated directory. Retain copies outside the operator's
control. Do not reuse a challenge after an error.

```sh
mkdir -p receipts
python3 workpaper.py collect policy.json receipts "$NONCE"
python3 workpaper.py review policy.json receipts public.pem > workpaper.txt
python3 workpaper.py review --verbose policy.json receipts public.pem > workpaper-detail.txt
```

The census report lists accounts by name first. `--verbose` adds the
collector digest, challenge, request IDs and page hashes.

Exit 0 means every supplied slot passed. Exit 1 means review exceptions,
empty scope, missing runs or gaps. Exit 2 means reject the input and discard
any partial report. The check does not establish the company owns only this
account, that all expected slots were supplied, or continuous compliance.

## Corroborate execution before relying on the result

A signature authenticates a key's statement. Neither the self-reported source
hash nor timestamps independently prove execution. Compare the reviewed ZIP
digest with GetFunctionConfiguration on the pinned version. Check the role,
key policy, environment, handler and layers. Verify the trail's selectors,
logging and delivery throughout the window, including management changes to
the function, role, signing key, trail and log bucket. The trail's management
events record Lambda control-plane calls such as `UpdateFunctionCode`,
`UpdateFunctionConfiguration`, `PublishVersion` and `AddPermission`. Its data
events record each `Invoke` and, with the receipt bucket, each `PutObject`. After digest delivery:

```sh
aws cloudtrail get-event-selectors --trail-name "$TRAIL_ARN"
aws cloudtrail get-trail-status --name "$TRAIL_ARN"
aws cloudtrail validate-logs --trail-arn "$TRAIL_ARN" --start-time "$START" --end-time "$END" --verbose
```

Check relevant regions. Match the Lambda Invoke event, EC2 or Organizations request IDs and
KMS Sign activity to the expected identity and window in delivered logs.
Record gaps or unexplained activity separately. Log integrity alone cannot
prove event coverage or bind a particular output to an invocation. This is
manual corroboration, not hardware attestation. Keep the workpaper and
corroboration together. The auditor decides whether to rely on them.

Run `python3 -m pytest tests` (or `python3 -m unittest discover -s tests -v`)
and `cfn-lint template.yaml`.
