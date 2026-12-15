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
request ID, `response_body_sha256` (the SHA-256 of the raw HTTP response body
exactly as AWS sent it, captured by a botocore `after-call` handler before the
SDK parses it), the account IDs, names and statuses on that page, and whether
a `NextToken` was present. Emails and ARNs are not kept. If the raw body of a
page cannot be captured, the census is incomplete.

The census is `complete` only when the last page is terminal and no cursor
repeated, no cursor was empty and no call failed. The single test,
`all_accounts_active`, fails every member whose `State` is not `ACTIVE`.
AWS deprecated `Status`. The Lambda reads `State` first and falls back to
`Status` when `State` is absent. Each member's `status` holds the value used.
If the account is not the organization's management account and cannot list
accounts as a delegated administrator, the receipt records a gap. Gaps and
incomplete censuses produce `INCOMPLETE`, never `PASS`. The signed
`test.result` covers the control over the enumerated members only. The
Lambda has no independent inventory to reconcile against. The signed output
looks like this:

```json
{"body": {
  "procedure": "aws.organizations.accounts/v1",
  "source": "<SHA-256 of runner/evidence.py>",
  "nonce": "<auditor challenge>",
  "function": "arn:aws:lambda:us-east-1:111111111111:function:example:1",
  "invoked_function_arn": "arn:aws:lambda:us-east-1:111111111111:function:example:1",
  "account": "111111111111", "request": "<Lambda request ID>",
  "aws_request_id": "<Lambda request ID>",
  "key": "<KMS key ARN>", "start": "...", "end": "...",
  "output": "s3://<receipt bucket>/receipts/organizations_accounts/<nonce>.json",
  "organization": {"id": "o-example", "management_account": "111111111111",
                   "caller_role": "management"},
  "pages": [{"request": "<AWS request ID>", "response_body_sha256": "<hex>",
             "accounts": [{"id": "111111111111", "name": "Management", "status": "ACTIVE"}],
             "next_token": false}],
  "census": {"complete": true, "members": [{"id": "111111111111", "name": "Management", "status": "ACTIVE"}]},
  "gaps": [],
  "test": {"id": "all_accounts_active", "result": "PASS", "failing": []}},
 "signature": "<base64 ECDSA P-256 over SHA-256 of the canonical body>"}
```

`invoked_function_arn` and `aws_request_id` come from the Lambda's own
invocation context. The verifier requires them to equal `function` and
`request`. `output` appears only when the receipt bucket is enabled. In that
case the Lambda's response also carries, outside the signed body,
`"s3": {"bucket", "key", "version_id"}`: the object version that Object Lock
retains. S3 assigns the version after signing. Changing any signed data
invalidates the signature.

Offline, the workpaper checks the signature, the challenge, the pinned
`organization_id`, the collector digest against the reviewed source and that
every page's members concatenate to the census. It also checks that only the
last page lacks a cursor and recomputes the test. It reports three states
separately:

- enumeration: `COMPLETE` when pagination reached the terminal page with no
  error, otherwise `INCOMPLETE`.
- reconciliation: `VERIFIED` only when the slot's `scope` lists the auditor's
  independently sourced account IDs and they match the census exactly.
  `DIFFERS` names each account in one list and not the other. With no `scope`,
  or an empty one, reconciliation is `UNRECONCILED`, population assurance is `NOT_ESTABLISHED` and the gap
  `no independent inventory supplied` is recorded.
- control: `PASS` or `FAIL` over the enumerated members, or `NOT_EVALUATED`
  when enumeration is incomplete.

The overall result is `PASS` only when all three pass and no other gap
exists. A complete, reconciled census with no account named George shows that
AWS Organizations reported no such member at the signed time. The page hash
commits to the raw response bytes. The receipt does not carry that response,
so the hash cannot be recomputed offline. It can be compared with a copy of
the same response kept elsewhere.

## Customer deployment

Use Python 3.11+, OpenSSL and AWS CLI v2. From this directory, install the
workpaper dependencies in a virtual environment with
`python3 -m pip install -r requirements.txt`. The Lambda uses the AWS SDK
provided by its runtime.

Select the authorized AWS profile and region and set BUCKET to a private artifact
bucket in that region. Reuse the same STACK name to update a deployment. The
default `CollectorRoleName` is account-wide, so only one stack per account can
use it; set a unique role name for parallel stacks and update their
cross-account trust policies accordingly. Each package digest gets its own S3
key so updates do not overwrite code already attached to a published Lambda
version. This provisions a role, signing key, function, versioned log bucket
and dedicated multi-region trail. Set `OutputRetentionDays` above 0 to add a
receipt bucket with
S3 Object Lock in COMPLIANCE mode. The Lambda writes every signed receipt there
and refuses to overwrite one. Nobody, including the root user, can delete a
receipt or shorten its retention before it expires, so choose the period
deliberately. For Organizations, deploy in the management account or a
delegated administrator account. Additional management event copies, invocation data events, KMS and
storage can incur charges. The log bucket and key survive stack deletion.
The trail records account-wide management events. Restrict access to its logs.

`ConnectorReaderRoleName` is optional. When set, the stack grants that existing
customer role `cloudtrail:ListPublicKeys` and read-only access to this stack's
log bucket under `AWSLogs/<account>/CloudTrail/` and
`AWSLogs/<account>/CloudTrail-Digest/`; it grants no bucket writes or access to
other buckets. This template creates an account-level trail; organization
trail prefixes are not included in the approved account-prefix grant, so
organization-trail digest and request checks remain unavailable. The
corroboration worker also reports trail status as partial because
`cloudtrail:GetTrailStatus` and
`cloudtrail:DescribeTrails` are intentionally not granted under the current
read boundary; do not interpret event or digest matches as proof of continuous
trail logging. Supply `trail_log_bucket` from this stack's `TrailLogBucket`
output and keep `trail_s3_key_prefix` empty; do not substitute the separate
receipt-object pins. The signed digest binds its bucket and object location,
but it does not carry the trail ARN, and the worker cannot independently prove
that the issued bucket pin equals this stack output without an unapproved
trail-configuration read. Treat any request or digest match as evidence for
the issued bucket pin only, not proof of this trail's identity. If the output
pin cannot be established, report the checks as unavailable rather than
relying on matches from another bucket.

```sh
set -eu
digest=$(python3 workpaper.py package)
key="audit/$STACK/$digest/runner.zip"
aws s3 cp runner.zip "s3://$BUCKET/$key"
aws cloudformation deploy --stack-name "$STACK" --template-file template.yaml \
  --capabilities CAPABILITY_NAMED_IAM --parameter-overrides \
  ArtifactBucket="$BUCKET" ArtifactKey="$key" CodeDigest="$digest" \
  CollectorRoleName=deixic-managed-evidence-collector \
  ConnectorReaderRoleName="${CONNECTOR_READER_ROLE_NAME:-}" \
  OutputRetentionDays="${RETENTION_DAYS:-0}"
aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].Outputs'
```

For this revision, the packaged runner's SHA-256 digest (base64) is
`Vk3cR137JLrmKspqz1V1IixMzrt+orDMCSjb/TkUAl0=`. Recompute it with the package
command after changing the runner source or ZIP metadata.

Receipt retention: a 1-day `OutputRetentionDays` is for demonstrations only.
In production, set it to cover the whole audit period plus the audit firm's
workpaper retention requirement. Retention cannot be shortened later.

Record the numbered function ARN, key ARN and trail ARN independently.
The auditor obtains the key directly or compares its fingerprint out of band.
Using the independently confirmed KEY_ARN:

```sh
aws kms get-public-key --key-id "$KEY_ARN" --query PublicKey --output text |
  openssl base64 -d -A | openssl pkey -pubin -inform DER -out public.pem
openssl pkey -pubin -in public.pem -outform DER | openssl dgst -sha256
```

## Auditor challenge

Confirm that CloudTrail is logging before you open any window. In the
trail's home region, run:

```sh
aws cloudtrail get-trail-status --name "$TRAIL_ARN" \
  --query '{IsLogging:IsLogging,StartLoggingTime:StartLoggingTime,StopLoggingTime:StopLoggingTime,LatestDeliveryError:LatestDeliveryError}'
aws cloudtrail get-event-selectors --trail-name "$TRAIL_ARN"
aws cloudtrail describe-trails --trail-name-list "$TRAIL_ARN" \
  --query 'trailList[0].{MultiRegion:IsMultiRegionTrail,Home:HomeRegion,Validation:LogFileValidationEnabled,Bucket:S3BucketName}'
```

Proceed only if `IsLogging` is true, `LatestDeliveryError` is empty, the
selectors include the collector's Invoke data events and the trail is
multi-region with log file validation. Record `StartLoggingTime` as the
policy's `trail_logging_since`. Then set every slot's `from` later than it.
`StartLoggingTime` is the most recent start, so a stop and restart moves it.
If it is not before a slot's `from`, the workpaper records a gap. If
`trail_logging_since` is absent, the workpaper records the gap
`CloudTrail start not checked`.

Before collection, retain a separate policy.json and the reviewed source.
For each expected observation supply a fresh nonce from `openssl rand -hex 32`,
a timezone-aware window and an independent inventory. For the default group
check, that is a region-to-VPC map (for example, reconciled AWS Config and
account-owner records). Include enabled regions with no VPCs as empty
arrays. For the account census, it is the list of account IDs from a source
other than AWS Organizations. Pin the organization ID you expect in
`organization_id`. A receipt from any other organization is rejected.
Investigate differences before revising scope. Keep prior expectations.
After validating the logs (see below), record the result in `log_validation`.
Until then the workpaper prints `log integrity: pending until digest delivered`.
Synthetic example:

```json
{
  "account": "111111111111",
  "function": "arn:aws:lambda:us-east-1:111111111111:function:example:1",
  "key": "arn:aws:kms:us-east-1:111111111111:key/example",
  "organization_id": "o-example",
  "trail_logging_since": "2025-12-31T18:00:00+00:00",
  "log_validation": {"result": "valid", "through": "2026-01-02T03:00:00+00:00"},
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

A slot without `procedure` runs the default security group check. Every
slot needs a `scope`. Without one the result is `INCOMPLETE`, never `PASS`.

Run the first two commands as the customer or delegated challenger with
GetFunctionConfiguration and InvokeFunction on that exact version. Run the
last command offline using the auditor's own policy, public key and source.
Keep receipts in a dedicated directory. Retain copies outside the operator's
control. Do not reuse a challenge after an error. With a receipt bucket,
`collect` writes `receipts/<nonce>.json` and a sidecar
`receipts/<nonce>.s3.json` holding the bucket, key and `version_id` of the
retained object. If the sidecar is missing, the review records a gap.

```sh
mkdir -p receipts
python3 workpaper.py collect policy.json receipts "$NONCE"
python3 workpaper.py review policy.json receipts public.pem > workpaper.txt
python3 workpaper.py review --verbose policy.json receipts public.pem > workpaper-detail.txt
```

The census report lists accounts by name first, then a `STATES` line, the
log integrity line and the
`CORROBORATE` lines to check in CloudTrail. `--verbose` adds the collector
digest, challenge, request IDs and page hashes.

| State | Meaning |
| --- | --- |
| `enumeration=COMPLETE` | The listing reached AWS's last page. |
| `control=PASS` | Every observed account is active. |
| `reconciliation=UNRECONCILED` | No independent inventory was supplied. |
| `reconciliation=DIFFERS` | Account IDs differ from the inventory; each one is a `GAP` line. |
| `reconciliation=VERIFIED` | Account IDs match the inventory one for one, not by count. |
| `population_assurance=ESTABLISHED` | Enumeration complete and reconciliation verified. Anything else is `NOT_ESTABLISHED`, and the slot cannot pass. |

The independent inventory (`scope`) comes from the auditor, from a source the
collector and the customer's tooling do not produce.

Exit 0 means every supplied slot passed. Exit 1 means review exceptions,
empty scope, missing runs or gaps. Exit 2 means reject the input and discard
any partial report. The check does not establish the company owns only this
account, that all expected slots were supplied, or continuous compliance.

## Corroborate execution before relying on the result

What the signature alone does not prove: a valid signature shows only that
something allowed to call `kms:Sign` on this key produced the body. The key
is limited to the collector role, and the role's Sign permission is limited
by `lambda:SourceFunctionArn` to code running in this function. AWS sets that
key to the unqualified function ARN, so `$LATEST` or any other version of
the function can sign a body that claims version `:1`. Credentials copied
out of the function's environment can sign too. The signature does not prove
which code ran, that the signed times are true, that AWS returned what the
body reports, or that CloudTrail was recording. The source hash and
timestamps are self-reported. The steps below supply that proof. Skipping
any of them leaves a gap in what the result shows.

Compare the reviewed ZIP digest with GetFunctionConfiguration on the pinned
version. Check the role, key policy, environment, handler and layers.

Set these first. `FUNCTION_ARN` is the qualified version ARN from the
policy. `REQUEST_ID` comes from the workpaper's `CORROBORATE` line.
`DEPLOYED` is the `eventTime` of the `PublishVersion*` event that created the
pinned version. `COLLECTED` is the receipt's `end`. Use CloudTrail's UTC
format (`2026-01-01T00:00:00Z`) for both. `LOG_BUCKET` and `TRAIL_ARN` are
stack outputs, as is `KEY_ARN`. `TRAIL_NAME` is the stack name. `ACCOUNT`
is the account ID. `FUNCTION_NAME` is the function name without a version.
`ROLE_NAME` is the last part of the function's `Role`.

`aws cloudtrail lookup-events` cannot do this check. It returns management
events only, for one region and the last 90 days, so it never shows Invoke
data events. Read the trail's own log files instead. Copy every region the
trail covers (it is multi-region) for every UTC day from `DEPLOYED` through
`COLLECTED`:

```sh
for region in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  for day in $DAYS; do  # e.g. DAYS="2026/01/01 2026/01/02"
    aws s3 cp --recursive --quiet \
      "s3://$LOG_BUCKET/AWSLogs/$ACCOUNT/CloudTrail/$region/$day/" "trail/$region/$day/"
  done
done
find trail -name '*.json.gz' -exec gzip -dc {} + | jq -c '.Records[]' > records.jsonl
```

If the account has a CloudTrail Lake event data store that holds the same
events, the same filters can run there as SQL.

1. The collection ran on the reviewed version. Expect exactly one record,
   with `functionName` equal to `$FUNCTION_ARN` (qualified, ending in the
   version number) and `eventTime` between the receipt's `start` and `end`:

   ```sh
   jq -c --arg req "$REQUEST_ID" 'select(.eventSource=="lambda.amazonaws.com"
       and .eventName=="Invoke" and .requestID==$req)
     | {eventTime, requestID, functionName: .requestParameters.functionName,
        resources: [.resources[]?.ARN], caller: .userIdentity.arn, errorCode}' records.jsonl
   ```

   Then list every Invoke of the function, under any qualifier. Each one must
   be a collection you ran:

   ```sh
   jq -c --arg name "$FUNCTION_NAME" '
     def fname: if (split(":") | length) > 6 then split(":")[6] else . end;
     select(.eventSource=="lambda.amazonaws.com" and .eventName=="Invoke"
       and ([.requestParameters.functionName?, .resources[]?.ARN] | map(select(. != null) | fname) | index($name)))
     | {eventTime, requestID, functionName: .requestParameters.functionName}' records.jsonl
   ```

2. The function did not change between deployment and collection. Lambda
   management event names carry API version suffixes (for example
   `UpdateFunctionCode20150331v2`), so match by prefix. Expect no output:

   ```sh
   jq -c --arg name "$FUNCTION_NAME" --arg from "$DEPLOYED" --arg to "$COLLECTED" '
     def fname: if (split(":") | length) > 6 then split(":")[6] else . end;
     select(.eventSource=="lambda.amazonaws.com"
       and (.eventName | test("^(UpdateFunctionCode|UpdateFunctionConfiguration|PublishVersion|UpdateAlias|CreateAlias|AddPermission|RemovePermission)"))
       and ((.requestParameters.functionName // "") | fname) == $name
       and .eventTime > $from and .eventTime <= $to)
     | {eventTime, eventName, caller: .userIdentity.arn, errorCode}' records.jsonl
   ```

3. Nothing around the collector changed during the window: IAM policy changes
   on the collector role, the KMS key policy and grants, and this trail's
   logging and selectors. The trail filter uses this trail's name
   (`requestParameters.name`) across every region copied above. Expect no
   output:

   ```sh
   jq -c --arg role "$ROLE_NAME" --arg key "$KEY_ARN" --arg trail "$TRAIL_NAME" \
       --arg from "$DEPLOYED" --arg to "$COLLECTED" '
     select(.eventTime > $from and .eventTime <= $to and (
       (.eventSource=="iam.amazonaws.com" and (.requestParameters.roleName // "") == $role
         and (.eventName | test("^((Put|Delete|Attach|Detach)RolePolicy|UpdateAssumeRolePolicy|(Put|Delete)RolePermissionsBoundary)$")))
       or (.eventSource=="kms.amazonaws.com"
         and (.eventName | test("^(PutKeyPolicy|CreateGrant|DisableKey|ScheduleKeyDeletion)$"))
         and ((.requestParameters.keyId // "") | split("/") | last) == ($key | split("/") | last))
       or (.eventSource=="cloudtrail.amazonaws.com"
         and (.eventName | test("^(StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors)$"))
         and ((.requestParameters.name // "") | split("/") | last) == $trail)))
     | {eventTime, eventSource, eventName, awsRegion, caller: .userIdentity.arn, errorCode}' records.jsonl
   ```

4. Signing happened when the collection ran. Each `Sign` should fall inside
   a collection Invoke you identified in step 1. A CloudTrail Sign record does
   not contain the signed digest. It shows that signing took place, not what
   was signed:

   ```sh
   jq -c --arg key "$KEY_ARN" 'select(.eventSource=="kms.amazonaws.com" and .eventName=="Sign"
       and ((.requestParameters.keyId // "") == $key or ([.resources[]?.ARN] | index($key))))
     | {eventTime, caller: .userIdentity.arn, errorCode}' records.jsonl
   ```

5. The log files were not altered after delivery. CloudTrail delivers digest
   files about once an hour, so run this an hour or more after `COLLECTED`.
   Otherwise the last hour is reported as not yet validated:

   ```sh
   aws cloudtrail validate-logs --trail-arn "$TRAIL_ARN" \
     --start-time "$DEPLOYED" --end-time "$COLLECTED" --verbose
   ```

   This proves that the log files delivered in that range match their digests
   and that none were deleted. It does not prove that the selectors captured
   every event, and it cannot cover a period when logging was stopped. Step 3
   and `trail_logging_since` cover those. Record a valid result in the
   policy's `log_validation` (`through` = `COLLECTED`). Until you do, the
   workpaper prints `log integrity: pending until digest delivered`.

6. The retained receipt is the one you reviewed. Using the sidecar's bucket,
   key and version id, fetch that exact version and compare it. Then confirm
   the key has exactly one version and no delete markers, and that the
   version is under COMPLIANCE retention. Object Lock protects that version,
   not the key:

   ```sh
   aws s3api get-object --bucket "$RECEIPT_BUCKET" --key "$RECEIPT_KEY" \
     --version-id "$VERSION_ID" retained.json
   cmp retained.json "receipts/$NONCE.json"
   aws s3api list-object-versions --bucket "$RECEIPT_BUCKET" --prefix "$RECEIPT_KEY" \
     --query '{Versions: Versions[].[Key,VersionId], DeleteMarkers: DeleteMarkers[].[Key,VersionId]}'
   aws s3api get-object-retention --bucket "$RECEIPT_BUCKET" --key "$RECEIPT_KEY" \
     --version-id "$VERSION_ID"
   ```

Record gaps or unexplained activity separately. This is manual
corroboration, not hardware attestation. Keep the workpaper and
corroboration together. The auditor decides whether to rely on them.

Run `python3 -m pytest tests` (or `python3 -m unittest discover -s tests -v`)
and `cfn-lint template.yaml`.
