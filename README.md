# witness

`witness` lets an auditor check which GitHub repositories, AWS users or AWS accounts a company says it found. The company collects and signs its list. The auditor can check the signature and reproduce a repository comparison from a downloaded Deixic control workpaper on their own computer.

For AWS dogfood, the managed mode runs an IAM role-policy simulation and an organization-wide IAM-user census inside a published Lambda. It signs the test, named population, coverage, CloudTrail window evidence, and retention details into one KMS-backed output. See [Managed AWS runs](docs/managed-aws.md) for the exact scope and limits.

## Open an assigned audit

[Sign in to Witness](https://app.deixic.com/witness) with the identity invited to the audit. Choose the engagement and open **Controls → Control testing**. Select a control to download its report or the complete workpaper ZIP. Open the HTML report in a browser to print or save as PDF.

Use **Review with my agent** on an assigned control to connect your agent through Deixic. Sign in as the invited auditor in the agent. The engagement assignment and the client's sharing settings determine the records available. Check discrepancies and request supporting evidence in the same audit. The command-line tools below are optional for collection and independent checks.

The AWS default security group procedure still uses a separate receipt format; see the collector instructions in [audit evidence](../../../platform/audit-evidence/README.md). The managed Organizations command below verifies only account-census receipts and does not import them into a control report.

## Install

On a Mac or Linux, open Terminal and paste:

```sh
curl -fsSL https://raw.githubusercontent.com/dx-corp/witness/main/install.sh | sh
```

On Windows, open PowerShell and paste:

```powershell
irm https://raw.githubusercontent.com/dx-corp/witness/main/install.ps1 | iex
```

To check it worked, run `witness --version`.

## If you are the company being audited

**1. Confirm the request and the organization.** Use a dedicated, read-only GitHub token approved for that organization. Load it as `GITHUB_TOKEN` with your usual secret manager. Keep it out of shell history, the audit request, and the evidence folder. If it only sees some repositories, tell the auditor.

**2. Collect the requested list.** Set `GITHUB_ORG` to your organization's name. For a new request, set `REQUEST_CODE` to the 64 lowercase hexadecimal characters after `--challenge` in your auditor's request. This code is public and will appear in the signed statement. Never put a credential there.

Create your signing key once, or reuse the existing key your auditor trusts. Keep it outside the evidence folder.

```sh
witness keygen ed25519 --out company.key > public-key.txt
```

Run the collection into a new folder. For an ordinary collection without a code, omit the entire `--challenge` option and its value.

```sh
witness census github --org "$GITHUB_ORG" --signer ed25519:company.key --out evidence --challenge "$REQUEST_CODE"
```

For a historical request, provide the original files from the requested period. Running the command today collects today's list.

**3. Share the results.**

- Attach the original files from **`evidence/`** to the auditor's request in Deixic.
- Confirm **`public-key.txt`** with the auditor through a separately trusted channel.
- Keep **`company.key`** private and store it securely.

## If you are the auditor

For an open audit, choose **Request a new collection** in **Compare with Witness** when available. It drafts a request with a fresh random code. You can also generate one with `openssl rand -hex 32`. Keep a copy in your engagement records and ask the company to pass it to Witness. Add `--challenge "$REQUEST_CODE"` to `witness verify` or `witness reconcile --workpaper` using the value from your original request. A match rules out reuse of a statement signed before the unpredictable code was disclosed. The signer could still sign older data. Historical censuses without a request code remain usable for historical comparisons.

### Verify a managed AWS Organizations receipt

Use the auditor's original `policy.json`, trusted KMS public key, challenge, and independently reviewed collector-source digest:

```sh
witness verify-managed-bundle receipt.json \
  --policy policy.json --public-key public.pem \
  --challenge "$CHALLENGE" --source-sha256 "$SOURCE_SHA256"
```

Witness verifies the signed body, policy account/function/key and `organization_id`, challenge and time window, and the pinned collector digest. It checks that the signed invocation ARN and AWS request ID match the receipt's function and request fields. It reconciles each page's accounts with the census, checks pagination and recomputes `all_accounts_active`; a nonempty account-ID `scope` in the matching policy slot is required as an independent inventory. The report separates enumeration, reconciliation, control, and population-assurance states; `population_assurance` is derived from the review and is not a signed receipt field. The policy should also set `trail_logging_since` to a timestamp before the slot opens; a missing or late timestamp makes the review incomplete. An optional `log_validation` record is reported as auditor-supplied and is not rerun. When the signed body includes `output`, Witness checks the adjacent `<challenge>.s3.json` sidecar for the matching S3 location and retained object version; a missing sidecar makes the review incomplete. Witness does not query AWS or CloudTrail. Names and statuses appear by default. `--verbose` adds the collector digest, challenge, request IDs, page response hashes and retained S3 location/version.

Each `pages[].response_body_sha256` is signature-bound and checked for lowercase SHA-256 form, but cannot be recomputed offline: the raw HTTP response bodies are not retained because they contain account email addresses. The report states this limitation. Exit 0 means `PASS`; exit 1 means `FAIL`, `INCOMPLETE` or a review gap; exit 2 rejects invalid input, policy, signature or trust data. The signature does not establish which code version ran, what AWS returned, the collection time, or CloudTrail completeness; corroborate those independently.

### Check a GitHub control workpaper

1. Ask the company for its original `.dsse.json` and `.members.txt` files. Keep just that pair together in `evidence/`. Confirm the company's public key through a separate trusted channel and save it as `public-key.txt`.
2. In Deixic, open the audit and choose **Controls → Control testing → Population**. On a GitHub repository test, choose **Compare with Witness**. After comparing the files, download the control workpaper ZIP and save it as `control-workpaper.zip` beside `evidence/`.
3. Keep the ZIP intact. For a test with a platform signature, obtain the platform's RSA public key in DER format and its immutable key version independently. Save the key as `audit-key.der`. Set the variables below from your engagement records. The organization and workspace IDs identify the platform tenant. The test ID is the test object ID.
4. With a build that lists `--platform-key` in `witness reconcile --help`, check both signatures offline.

```sh
witness reconcile --census evidence --workpaper control-workpaper.zip \
  --public-key public-key.txt --platform-key audit-key.der \
  --key-version "$KEY_VERSION" --organization-id "$ORGANIZATION_ID" --workspace-id "$WORKSPACE_ID" \
  --audit-id "$AUDIT_ID" --control-id "$CONTROL_ID" --test-id "$TEST_ID" \
  --audit-revision "$AUDIT_REVISION" --scope-revision "$SCOPE_REVISION"
```

The platform signs the retained list selected at the same UTC second. The company signs its account of GitHub and the observation time. Neither signature proves which repositories GitHub actually returned. The two revision flags are optional. Pin them when the engagement requires a specific revision. If the platform signature is absent or either check fails, the command exits 2 without printing a comparison.

If the app offers **Verify test signature**, confirm the platform key and version there. Open **Verify offline**, choose **Copy verification command** and keep the command separately from the ZIP. Check the audit identifiers against your own records. To build the command by hand, start with the command above. Add `--census-sha256 "$CENSUS_SHA256" --record-id "$RECORD_ID"` together to require the exact signed pair you saw. This detects substitution of a different, genuinely signed record from the same engagement. A pair of fingerprints copied from a replacement archive offers no such protection.

For an older workpaper or a review of the company's signature alone, the following command checks the ZIP's internal consistency and leaves the test list unauthenticated.

```sh
witness reconcile --census evidence --workpaper control-workpaper.zip --public-key public-key.txt
```

The report identifies the audit, control and test, then shows which names appear **Only in Witness** and **Only in the test**. Two lists of the same size can contain different repositories. To save the report, append `> comparison.txt` and keep it with the workpaper. It contains repository names.

| Exit | What to do |
| --- | --- |
| 0 | The recorded comparison reproduced, names match and the signer marked the census complete. Check the visibility warning even on a match. |
| 1 | The comparison reproduced. Review the differences or ask why the census was incomplete. |
| 2 | The check failed. Confirm the key, original files and workpaper belong together before relying on the report. |

The platform signature covers the selected names and the signed record. Anyone who can edit the ZIP can update its checksums or remove a signature. Always require `--platform-key` when you need both signatures. [What gets checked](docs/reference.md#control-workpaper-zip).

### Compare a plain list or CSV

For earlier versions, choose **Verify offline → Download test list** in the comparison and use `test-repositories.txt` below. To compare the records currently loaded instead, use **Export loaded records (CSV)** in **Records**. This export can cover a different set or time.

Keep the download beside `evidence/` and `public-key.txt`. Check the signature first.

```sh
witness verify evidence --public-key public-key.txt
```

Continue only if you see `valid signature and members digest`. A missing list or a census marked incomplete returns 1. Check the reported scope, time and visibility. A completed listing can still have unknown visibility. GitHub does not sign these observations. If you issued a request code, add `--challenge "$REQUEST_CODE"` to the verification command.

Use the name of the file you downloaded.

```sh
witness reconcile --census evidence --population test-repositories.txt
```

`--population` only compares sets. To check an audit Records CSV, substitute its filename for `test-repositories.txt`. Witness reads the `Record` column and reports the result view and time. It still lists differences when the read is partial, truncated, unresolved, missing membership information, or spans multiple times. Those cases, repeated names and an audit CSV with no rows return 1 even when the sets match. Missing or duplicate qualification columns in a qualified export return 2.

A zero exit code means the names matched under the reported conditions. The unsigned CSV may contain only the loaded rows. Older exports and plain lists have no read qualifications. Use the signed control workpaper above to check the retained roster at the census cutoff.

### Check a signed assurance record

For a signed population download, verify its `.assurance.json` sidecar and the exact `.members.txt` bytes with the issuer's trusted KMS public key and scope:

```sh
witness verify-assurance population.assurance.json \
  --members population.members.txt --public-key audit-key.der \
  --key-version projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY/cryptoKeyVersions/VERSION \
  --organization-id ORGANIZATION_ID --workspace-id WORKSPACE_ID
```

This check is offline. Obtain the DER key, key version, organization ID, and workspace ID through a trusted channel. It authenticates the assurance record and confirms the members file matches its signed witness digest; it does not replace verification of the company's census envelope.

## What it proves

The signature ties the reported list, source and time to the supplied key. A match applies to the files you checked. Witness cannot independently establish what the source returned, the observation time, whether the token saw everything or whether a control worked.

## More

AWS, keys held in AWS KMS, saving to S3, linking lists over time, and the file format are in the [reference](docs/reference.md). Licensed under Apache-2.0 ([LICENSE](LICENSE)).
