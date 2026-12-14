# Reperform the AWS default security group check

A customer runs one read-only inventory procedure in one AWS account.
An auditor can check the signed result without AWS credentials or Deixic.
This companion to Witness uses a separate receipt format. Do not use the
Witness census verifier for these receipts.

For a browser workpaper, open [Witness Reader](reader.html) and select **Review an existing AWS observation** with your retained policy, trusted key and original receipts. The [reader guide](READER.md) also covers new requests, company signatures and scheduled windows.

## Procedure

Read [the complete Lambda source](runner/evidence.py). Starting from the
execution account, enumerate enabled regions, independently page through VPCs
and groups named default, and require exactly one such group per VPC. Both
permission arrays must be empty. Retain their lengths, identities and request
IDs. No CIDRs, secrets, tags or rule bodies are needed. A denied read, repeated
cursor, missing group or difference from the separately established inventory
leaves a gap. A failed invocation leaves a missing receipt.

## Customer deployment

Use Python 3.11+, OpenSSL and AWS CLI v2. From this directory, install the
workpaper dependencies in a virtual environment with
`python3 -m pip install -r requirements.txt`. The Lambda uses the AWS SDK
provided by its runtime.

Select the authorized AWS profile and region and set BUCKET to a private artifact
bucket in that region. Use a fresh STACK name per release. This provisions
a role, signing key, function, versioned log bucket and dedicated multi-region
trail. Additional management event copies, invocation data events, KMS and
storage can incur charges. The log bucket and key survive stack deletion.
The trail records account-wide management events. Restrict access to its logs.

```sh
set -eu
digest=$(python3 workpaper.py package)
key="audit/$STACK/runner.zip"
aws s3 cp runner.zip "s3://$BUCKET/$key"
aws cloudformation deploy --stack-name "$STACK" --template-file template.yaml \
  --capabilities CAPABILITY_IAM --parameter-overrides \
  ArtifactBucket="$BUCKET" ArtifactKey="$key" CodeDigest="$digest"
aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].Outputs'
```

For this revision, the packaged runner's SHA-256 digest (base64) is
`Pj3/M5+2MezVaQHUgmX60MvrDWHndgiEZGan23nEI1E=`. Recompute it with the package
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
  }]
}
```

Run the first two commands as the customer or delegated challenger with
GetFunctionConfiguration and InvokeFunction on that exact version. Run the
last command offline using the auditor's own policy, public key and source.
Keep receipts in a dedicated directory. Retain copies outside the operator's
control. Do not reuse a challenge after an error.

```sh
mkdir -p receipts
python3 workpaper.py collect policy.json receipts "$NONCE"
python3 workpaper.py review policy.json receipts public.pem > workpaper.txt
```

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
the function, role, signing key, trail and log bucket. After digest delivery:

```sh
aws cloudtrail get-event-selectors --trail-name "$TRAIL_ARN"
aws cloudtrail get-trail-status --name "$TRAIL_ARN"
aws cloudtrail validate-logs --trail-arn "$TRAIL_ARN" --start-time "$START" --end-time "$END" --verbose
```

Check relevant regions. Match the Lambda Invoke event, EC2 request IDs and
KMS Sign activity to the expected identity and window in delivered logs.
Record gaps or unexplained activity separately. Log integrity alone cannot
prove event coverage or bind a particular output to an invocation. This is
manual corroboration, not hardware attestation. Keep the workpaper and
corroboration together. The auditor decides whether to rely on them.

Run `python3 -m unittest discover -s tests -v` and `cfn-lint template.yaml`.
