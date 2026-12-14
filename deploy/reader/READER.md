# Witness Reader

Download [reader.html](https://raw.githubusercontent.com/dx-corp/witness/main/deploy/reader/reader.html) from a release or revision your firm trusts. Save it as HTML and open it in a current Chrome or Edge browser. Select **Try an example** to walk through a fictional departure review. You can disconnect from the internet first. The reader needs no account or installation.

Use a copy obtained independently of the evidence. Keep the reviewed version with your workpapers. Never open a replacement reader supplied inside a client package. Files stay local to the browser. Use approved storage and secure transfer for all evidence and downloads. Only the private signing key file is encrypted by the reader.

## For the auditor

1. **Library** — Agree on the question, population and sources. Obtain the company's public certificate separately and confirm the displayed fingerprint with a known contact. For AWS or GitHub also obtain the original collector's public key independently. Save the approved procedure as a `.plan` in your firm's protected library. Compare plans before reuse. The approval name is a record you enter. Retain actual authorization separately.
2. **Request** — Load that plan. Enter the engagement reference, attach your independently established list and describe scope and exclusions. Pick a start time, window length and number of observations. Save your private `.review`, then save and send only the matching `.wreq`. The roster and scope notes stay in your review file. Confirm the scope separately with the company. Store the original review file outside the company's control.
3. **Review** — Open your retained file and select all returned `.witness` files together. Each window needs one response. An **exception** is a known deviation. A **gap** means more evidence is needed. Both can occur together. A rejected file needs investigation before use. Keep failed attempts and issue a fresh request for a retest.
4. **Document** — Review exceptions and gaps, draft follow-up questions, export the full CSV and save the page with Print → Save as PDF. Save the review record with notes, original inputs and any independent corroboration. The PDF, notes and CSV are working copies. Recheck the original signed packages for later review.

The same list applies to every window. Daily windows are 24 hours apart, even across daylight saving changes. Issue a new request for a changed population. Scheduling defines expected observations and flags missed ones. Arrange collection with the company separately. A set of observations cannot establish continuous operation.

**Already have AWS receipts?** Expand **Review an existing AWS observation**. Choose your original policy, the trusted public key and the original signed receipts. This path checks the Lambda signatures without a second company signature.

## For the company

1. In **Package**, create a company signing key once. Protect the `.signer` file and passphrase separately. There is no password reset. Give the auditor only the public `.company` file and confirm its fingerprint through a separate trusted channel.
2. Confirm the request, destination and collection authority with the auditor. Load the `.wreq` and select the observation window. Check the target before collecting anything. The request itself is unsigned.
3. Attach the originals as prompted, select your private key and enter the passphrase. Sign and save one `.witness` file per window. Return those files securely. They contain the original evidence. Do not edit, reformat or forward them to unauthorized recipients.

## Preparing the evidence

A technical owner can supply the files below. For each procedure, reconcile the population independently and document the source, permissions, filters, timing and omissions. Confirm who controls each key. A valid signature identifies a key and protects the signed contents. It cannot prove that the signer disclosed every record or reported the correct time.

### AWS default security groups

Use a numbered Lambda version, KMS key ARN and public key in PEM format. Supply a JSON list by region such as `{"us-east-1":["vpc-12345678"],"us-west-2":[]}`. Include all enabled regions, even those without networks.

In Package, save the AWS collection inputs. Use the [AWS instructions](README.md) and collector matching the reviewed deployed ZIP. Set NONCE to the selected challenge and use `python3 workpaper.py collect collection.json receipts "$NONCE"`. Attach the original receipt. The Lambda signs the challenge. Independently verify the deployed code, key policy and CloudTrail records as described in the instructions before relying on the result.

### GitHub repository coverage

Use the organization name and the Witness census public key (hex or PEM). Supply one `organization/repository` per line. Attach the signed Witness census (`.dsse.json`) and its original `.members.txt`. Check the collector's permissions and total separately. The company signs the response to this request. The underlying census has a collection time but no auditor challenge.

### Employee access after departure

Agree on the systems and removal deadline in hours. The auditor supplies an independent list. The company supplies its HR export in the same format, then one export for each named system. Use stable case-sensitive IDs and identical departure timestamps. Omit names and unrelated personal details. Use UTF-8, plain comma-separated fields without quotes, and timestamps with a time zone.

HR example

```csv
employee_id,terminated_at
e101,2026-01-02T09:00:00Z
e102,2026-01-02T10:00:00Z
```

System example for an observation on January 4

```csv
employee_id,status,revoked_at,observed_at
e101,revoked,2026-01-02T10:00:00Z,2026-01-04T09:15:00Z
e102,active,,2026-01-04T09:15:00Z
```

Every observation must fall inside the requested window. Leave the removal time blank for active accounts. Investigate missing accounts and identity changes. The company signs these extracts. Confirm their origin and completeness with the source owners.

## Limits and checks

Keep each input and resulting package within 8 MiB. Encoding originals increases package size. Select up to 90 responses totaling at most 32 MiB. Use separate documented requests for larger populations and reconcile the partitions before drawing a conclusion.

To run the reader checks from this directory use `node --test tests/reader.test.mjs` with Node 22 or later.
