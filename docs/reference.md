# witness reference

The full command, key and format reference. For the quick start, see the [README](../README.md).

`witness` takes a read-only census using credentials supplied by a customer and signs an assertion with their key. Auditors can verify the signature and the member list and compare it with another population offline, without trusting a vendor's database. The signature authenticates the signer's assertion: it does not independently prove what a source returned or when. This tool counts and fingerprints; it makes no compliance verdict.

## Install

Install a release with the one-line installers in the [README](../README.md#1-install), or build from source:

```sh
cargo install --locked --git https://github.com/dx-corp/witness
```

To build from source with Rust 1.95 or later. The crate has no dependency on other repository packages. Its own lockfile supports a standalone `cargo metadata --locked` and `cargo test -p witness --locked`.

## Five minutes

Use a read-only GitHub token in `GITHUB_TOKEN`. Commands write only the seed and census output; GitHub receives GET requests only.

```sh
witness keygen ed25519 --out ./demo.key
witness pubkey ed25519:./demo.key > ./public-key.txt
witness census github --org example --signer ed25519:./demo.key --out ./w
# Replace ENVELOPE with the filename printed above.
witness verify ./w/ENVELOPE --public-key "$(cat ./public-key.txt)"
LC_ALL=C sort -u ./w/ENVELOPE.members.txt | shasum -a 256
witness reconcile --census ./w/ENVELOPE --population ./repositories-records-current.csv
witness chain verify ./w --max-gap 26h
```

The members file already contains normalized IDs: GitHub `owner/name` in ASCII lowercase; AWS IAM user ARNs and account IDs preserve case. IDs cannot be empty or contain control characters. UTF-8 bytes sort in ascending byte order, duplicates are removed, and every ID ends with LF. Empty populations are zero bytes. Do not hash a header, BOM or CRLF file. `sort` with `LC_ALL=C` reproduces this order.

The auditor population download is a CSV. Its `Record` column contains the resource name (or resource ID if unnamed); this is the default column for CSV input. For GitHub the name must be `owner/name`; display names and opaque IDs are not silently mapped to repositories. Use `--id-column NAME` for another export. Extra result, source-time and coverage columns are ignored for the set comparison; equality does not establish period coverage or correctness of the exported tests. UTF-8 BOM and quoted CSV fields are supported. `--format lines` accepts one ID per line; `--format json` accepts an array of strings or objects containing the selected column. Without `--format`, the filename extension selects CSV/JSON, otherwise lines.

## AWS and keys

```sh
witness census aws --population iam_users --profile audit --region us-east-1 --signer ed25519:./demo.key --out ./w
witness census aws --population org_accounts --profile audit --region us-east-1 --signer kms:KEY_ARN --out ./w
witness pubkey kms:KEY_ARN --pem > ./public.pem
witness verify ./w/ENVELOPE --public-key ./public.pem
```

AWS uses the standard SDK credential chain, including a selected profile. Calls are limited to STS GetCallerIdentity, IAM ListUsers, Organizations ListAccounts and, for a KMS signer, GetPublicKey and Sign. KMS signing is an explicit output operation, never a write to an observed inventory. Ed25519 accepts a raw 32-byte seed or PKCS#8 PEM. `keygen` creates a new seed with mode 0600 and refuses overwrite. KMS must be an asymmetric ECC_NIST_P256 SIGN_VERIFY key; the resolved key ARN labels signatures. Public keys must come through a trusted channel; key IDs in an envelope are labels, not trust anchors.

## Auditor walkthrough

Ask the customer for their public key through a trusted channel, all envelopes, matching members files, the population export, and any independently retained chain head. Run:

1. `witness verify ENVELOPE --public-key PUBLIC_KEY` for every envelope. Exit 0 authenticates a signature and, when found, verifies the members file. A missing members file is explicitly reported; supply `--members FILE` to require one. Other exits indicate an error.
2. `witness reconcile --census ENVELOPE --population EXPORT.csv`. This is an unauthenticated set comparison; first run `verify`. Exit 0 means equal sets and a `complete: true` assertion; exit 1 means a difference or incomplete assertion; exit 2 is an input error. Both difference lists are printed.
3. `witness chain verify DIRECTORY --max-gap 26h`. Exit 0 means available links and time gaps check out; exit 1 means an error or break. It does not authenticate signatures or prove no suffix was removed.

For a signed population download, verify its `.assurance.json` sidecar against the downloaded `.members.txt` file:

```sh
witness verify-assurance population.assurance.json \
  --members population.members.txt --public-key audit-key.der \
  --key-version projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY/cryptoKeyVersions/VERSION \
  --organization-id ORGANIZATION_ID --workspace-id WORKSPACE_ID
```

The verifier checks the sidecar and record schemas, the record ID over the exact canonical `recordJson` bytes, the signed assurance commitment, and the SHA-256 of the exact members-file bytes. It uses the supplied DER key and expected key version and tenant as trust inputs; it performs no network reads. The signature proves only that the trusted key signed the record, not that its source observations are true or complete.

`complete` describes successful traversal with no known visibility shortfall. `traversal_complete` and `coverage` are separate fields. Absent GitHub visibility totals leave coverage unknown even if pagination finishes. AWS coverage beyond the credential scope is unknown. A changing inventory is not an atomic snapshot: totals matching is useful evidence, not proof that every expected object was visible.

## Control workpaper ZIP

```sh
witness reconcile --census evidence --workpaper control-workpaper.zip --public-key public-key.txt
```

Use the control ZIP downloaded after **Compare with Witness** on a GitHub repository test. An audit-wide evidence package, an older workpaper without a comparison, or `workpaper.csv` alone lacks the necessary inputs. In a folder, Witness selects the newest census by filename. Pass the original `.dsse.json` path directly to select an older census. Keep its matching members file alongside it. The trusted key may be Ed25519 hex, Ed25519 public PEM or P-256 public PEM.

The command performs four checks locally.

1. Authenticate the census with the supplied key. Require the referenced members and compare the canonical names, count and both signed digests. The signer reports the organization, observation time, pagination and visibility.
2. Check every file against `WORKPAPER-SHA256SUMS`. Read the control and audit IDs from `control-index.json` and check the audit against `manifest.json`. Ignore other tests in the six-column `workpaper.csv` and require a single comparison with a matching test ID. The reported observation must fall inside its evidence window, including the start and excluding the end. The historical read must use the same UTC second.
3. Check the four recorded SHA-256 values against the DER public key (SubjectPublicKeyInfo), original envelope bytes, members and `test-repositories.txt`. Recompute the intersection and both ordered lists of differences. Compare the counts, names, listing status and visibility with the recorded rows.
4. Print the report to standard output only after these checks pass. Exit 0 means equal names and a complete assertion, 1 means different names or an incomplete assertion, and 2 means an input or verification error. A zero exit can still carry unknown visibility.

Without the additional platform trust arguments, the ZIP and its labels remain unsigned inputs. The comparison can reproduce even if someone rewrites the test list, notes and hashes together.

### Require both signatures

Use the [two-key command](../README.md#check-a-github-control-workpaper) for the signed control workpaper. Supply `--platform-key` (trusted RSA-3072 public key in DER SubjectPublicKeyInfo format), `--key-version`, `--organization-id`, `--workspace-id`, `--audit-id`, `--control-id` and `--test-id`. Get those identifiers from the engagement independently of the ZIP. An optional `--audit-revision` or `--scope-revision` pins that revision. Without a pin, earlier genuine revisions can verify.

Witness requires the exact `test-repositories.assurance.json` entry and checks its signed commitment and `test-repositories.txt` using the same verifier as `verify-assurance`. It checks the tenant, signing key version, audit, control, test object, test key, revisions, GitHub organization, count, observation cutoff and signed period against the original census and the workpaper. The period in an ongoing workpaper can end earlier than the signed engagement. One or more completed, fully selected GitHub repository runs must cover the recorded roster at the cutoff. The report counts runs with both a reported collection time and receipt hash. Witness does not retrieve or independently authenticate those provider receipts.

Missing signatures, mismatched context and partial trust arguments fail before the report is printed. The signatures cover the company's statement and the platform's retained roster separately. Free-text notes, attached documents, test outcomes and other tests remain outside this verification. Neither signature proves the source returned every repository, the reported time is correct or the engagement has full-period coverage.

The `zip` reader accepts stored and Deflate entries without extracting or executing attachments. Limits are 4,096 entries, 256 MiB each for archive and total expanded size, 32 MiB each for the CSV and test signature file, 8 MiB each for the manifest, index and repository lists, 1 MiB each for checksums and envelope, and 2 KiB for the key file. For a larger download, use the separate verification and text-list commands. Those commands leave the ZIP and recorded comparison unchecked.

For repeat verification, keep the SHA-256 of the original DSSE envelope file and the signed record ID from your trusted review. Supply `--census-sha256` (lowercase hex) and `--record-id` (`sha256:` plus lowercase hex) together. Both require platform verification. This binds the comparison to those exact signed inputs. The ZIP container and other attachments remain outside this check. Without separately kept fingerprints, a different authentic pair within the same audit revisions could also verify.

### Verify a managed AWS Organizations receipt

Verify the locally supplied signed account-census receipt with the auditor's policy, trusted KMS P-256 public key, original challenge and independently reviewed collector-source digest:

```sh
witness verify-managed-bundle receipt.json \
  --policy policy.json --public-key public.pem \
  --challenge "$CHALLENGE" --source-sha256 "$SOURCE_SHA256"
```

The policy pins the account, function, key, organization ID, challenge window and independent account-ID inventory. The verifier checks the canonical signed body, invocation ARN and request-ID consistency, page/census agreement, terminal pagination and `all_accounts_active`; it reports enumeration, reconciliation, control and population assurance separately. `population_assurance` is a review result computed from complete enumeration and the policy inventory, not a signed receipt field. Missing inventory is `UNRECONCILED`; a differing inventory is `DIFFERS`; either prevents population assurance from being established. The policy should include `trail_logging_since` before the slot opens; otherwise review is incomplete. Optional `log_validation` is reported as auditor-supplied and is not rerun.

Each `pages[].response_body_sha256` must be lowercase SHA-256 and is covered by the signature. Raw HTTP responses are not retained, so Witness cannot recompute those hashes offline; the report states this. Default output lists account names, IDs and statuses; `--verbose` adds the collector digest, challenge, request IDs and page hashes. If the signed body has an S3 `output`, Witness requires an adjacent `<challenge>.s3.json` sidecar matching bucket, key and version ID. This verifies only the supplied receipt and sidecar; Witness does not query AWS or CloudTrail, prove Object Lock, or independently establish the collector source or timestamp. Exit 0 means PASS, exit 1 means FAIL or INCOMPLETE, and exit 2 means invalid input, policy, signature or trust data.

## Format and limits

See [format reference](format.md). One writer should own an output directory; simultaneous writes are not supported. Filename collisions and non-increasing observation times are rejected rather than overwriting evidence. Preserve the original files, including their whitespace, because links hash entire envelope bytes. Failed writes can leave an orphan members file; inspect and retain it separately before retrying with a new timestamp.

- Proves, with a trusted public key: the key signed these exact statement bytes; supplied members match the signed digest; retained adjacent envelope links match.
- Does not prove the source emitted the asserted observations or timestamp, that the signer was honest, that omitted systems exist, that token visibility was universal, that collection was atomic, or that any vendor's tests are correct.
- Chains detect missing interior links against retained successors. Removal of a suffix cannot be detected without an independent known head. Signatures and clocks alone do not establish freshness.
- The AWS managed Lambda mode binds one IAM policy simulation, an organization IAM-user census, account coverage, CloudTrail evidence and Object Lock retention in one KMS-signed output. It does not prove actual access or compare other identity providers. CloudTrail Event History limits period verification to the most recent 90 days; older periods remain explicitly unproven.

Dependencies: clap handles the CLI; serde/serde_json/serde_jcs encode standard JSON and JCS; base64, hex and sha2 handle encoding and digests; aws-lc-rs verifies RSA-PKCS#1 observation signatures, ed25519-dalek and p256 implement Witness envelope signatures; rand supplies OS randomness; reqwest and tokio bound asynchronous HTTP; AWS SDK crates provide the standard credential, IAM, Organizations, STS, Lambda, CloudTrail, KMS and S3 APIs; csv parses exports; time handles UTC timestamps; anyhow reports edge errors. tempfile is test-only. Witness is licensed under Apache-2.0; see [LICENSE](../LICENSE).

AWS compatibility: the credential/KMS/STS pins match the parent workspace. IAM 1.128.0 and Organizations 1.132.0 are the newest stable releases using Smithy schema 0.2; aws-types is pinned to 1.6.0. Later releases require schema 1.x and cannot compile with the required aws-config 1.9.0 pin. The standalone lockfile is resolved separately.

## Managed AWS Lambda

See [Managed AWS runs](managed-aws.md) for the published Lambda input contract, CloudTrail period checks through the current configuration snapshot, per-account provider-total reconciliation, one-object KMS output, compliance retention and version-pinned dogfood deployment steps. The Lambda accepts a role ARN and explicit actions; its only test is IAM policy simulation. `witness verify` displays account and user names and hides technical digests unless `--show-digests` is supplied. Its signing identity is the SHA-256 fingerprint of the trusted public key supplied by the auditor, not an unsigned DSSE key ID. The output is signed, but the CloudTrail absence claim is limited by the 90-day Event History window.

## Scope observations and an optional S3 output sink

```sh
witness access aws --principal arn:aws:iam::123456789012:role/auditor \
  --actions iam:ListUsers,s3:ListAllMyBuckets --profile audit --region us-east-1 \
  --signer ed25519:./demo.key --out ./w
witness access github --org example --app-slug example-app \
  --token-env GITHUB_TOKEN --signer ed25519:./demo.key --out ./w
witness census github --org example --signer ed25519:./demo.key --out ./w \
  --s3 s3://example-output/auditor
```

`access aws` calls only IAM `SimulatePrincipalPolicy` for the explicitly supplied role and actions. `--actions` accepts a comma list or a text file containing comma/whitespace-separated action names. Wildcard action names are not expanded. The simulation uses `ResourceArns=*` and supplies no context values; returned `missing_context` is preserved. An `allowed` decision is a simulator result, **not proof of actual access**: it does not assume the supplied principal for testing or execute the action, test a trust policy, establish resource-policy access, or establish complete organization/session-policy evaluation. A denied simulation API call is recorded as an incomplete observation, never converted into a simulated deny. The caller authenticates through the configured AWS credential chain, which may itself use a configured role; this is distinct from assuming the supplied principal to test access. No permissions or policies are changed.

`access github` lists organization installations and, for each matching installation, lists `/user/installations/{id}/repositories`. Omitting `--app-slug` reports all visible installations. `repository_selection` comes from installation metadata; `repositories_visible` counts only repositories the supplied token can list. The token needs permission for both read endpoints; this command never acquires a new token or broadens a grant. A token usable for one endpoint may be denied on the other. A failed read yields a null count and `complete: false`, not zero or universal visibility. Even selection `all` with successful pagination does not establish all app permissions or full token coverage. No repository permission probes are executed.

Each access observation is signed in its own `access/v1` envelope with no members file. `verify` and `chain verify` accept both predicates; `reconcile` accepts censuses only. Access exit 0 means all requested observations finished, including simulator decisions that deny an action; exit 1 means incomplete collection or an error. Signature verification authenticates the signer, not actual permission or independent API emission.

`--s3` is available on census and access commands only. It never uploads a private key. The sink supports general-purpose buckets only; directory buckets and their access-point aliases are rejected and S3 Express session authentication is disabled. The explicit destination must include a bucket and nonempty prefix (letters, digits, `/`, `-`, `_`, `.`; no empty or dot segments). AWS census/access delivery uses that command's profile/region; GitHub delivery uses the standard AWS configuration. Only the local signed envelope and its validated census members file are sent. Local output is retained on failure. Members upload first, envelope last; uploads are not an atomic transaction. Every PUT uses `If-None-Match: *`, so an existing key causes a failure rather than overwrite; retries do not delete or replace objects. Preserve partial output and choose a new observation timestamp when retrying.

The ordinary census/access sink reads `GetObjectLockConfiguration` for this destination and reports any default retention. A denied/unavailable read reports retention unknown and does not prevent uploading. Bucket defaults are not proof of per-object retention; this sink does not independently read back each object. It never creates a bucket, changes configuration/ACLs/grants, deletes objects, or sets retention. Required destination rights are `s3:PutObject` on the chosen prefix and optional IAM action `s3:GetBucketObjectLockConfiguration`; these are operator-managed, never added by Witness. Managed AWS output uses a separate path: it requires a days-based COMPLIANCE default, sets object-level compliance retention, and reads the retained object's version back. No live cloud integration is implied by fixture-based tests.

Dependency review: S3 SDK 1.152.0 uses upstream `lru >=0.18.2`, which fixes RUSTSEC-2026-0253. The standalone lock contains the patched upstream crate and does not inherit the parent workspace's private compatibility package. S3 1.152.0 is the newest non-yanked release on the Smithy 0.2 / aws-types 1.6 generation used here; later releases require a different generation. The other direct AWS pins are unchanged. Express session authentication remains disabled as part of the explicit output-only sink; this restriction is not a substitute for the dependency fix.

For an actual-entry-point GitHub access fixture, build the binary and run `python3 tests/github_cli.py --witness /absolute/path/to/witness` (Python 3 and OpenSSL required). It creates an ephemeral CA and a non-forwarding loopback TLS fixture, sets trust only for the child process, excludes ambient credentials/proxies, and verifies the signed result offline. The Cargo P1 tests similarly execute the AWS access/census and S3 paths against loopback HTTP fixtures with synthetic credentials. These runs do not exercise live service authorization.
