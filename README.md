# witness

`witness` takes a read-only census using credentials supplied by a customer and signs an assertion with their key. Auditors can verify the signature and the member list and compare it with another population offline, without trusting a vendor's database. The signature authenticates the signer's assertion: it does not independently prove what a source returned or when. This tool counts and fingerprints; it makes no compliance verdict.

## Install

The public destination repository exists; source and release publication have not run:

```sh
cargo install --git https://github.com/dx-corp/witness
```

A release binary is not published yet. Build from source with Rust 1.95 or later. The crate has no dependency on other repository packages. Its own lockfile supports a standalone `cargo metadata --locked` and `cargo test -p witness --locked`.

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

`complete` describes successful traversal with no known visibility shortfall. `traversal_complete` and `coverage` are separate fields. Absent GitHub visibility totals leave coverage unknown even if pagination finishes. AWS coverage beyond the credential scope is unknown. A changing inventory is not an atomic snapshot: totals matching is useful evidence, not proof that every expected object was visible.

## Format and limits

See [format reference](docs/format.md). One writer should own an output directory; simultaneous writes are not supported. Filename collisions and non-increasing observation times are rejected rather than overwriting evidence. Preserve the original files, including their whitespace, because links hash entire envelope bytes. Failed writes can leave an orphan members file; inspect and retain it separately before retrying with a new timestamp.

- Proves, with a trusted public key: the key signed these exact statement bytes; supplied members match the signed digest; retained adjacent envelope links match.
- Does not prove the source emitted the asserted observations or timestamp, that the signer was honest, that omitted systems exist, that token visibility was universal, that collection was atomic, or that any vendor's tests are correct.
- Chains detect missing interior links against retained successors. Removal of a suffix cannot be detected without an independent known head. Signatures and clocks alone do not establish freshness.
- Access assertions, S3 delivery and Lambda mode are not included. No external repository, publication or live customer verification is part of this implementation.

Dependencies: clap handles the CLI; serde/serde_json/serde_jcs encode standard JSON and JCS; base64, hex and sha2 handle encoding and digests; ed25519-dalek and p256 implement signatures; rand supplies OS randomness; reqwest and tokio bound asynchronous HTTP; AWS SDK crates provide the standard credential and read APIs; csv parses exports; time handles UTC timestamps; anyhow reports edge errors. tempfile is test-only. Witness is licensed under Apache-2.0; see [LICENSE](LICENSE).

AWS compatibility: the credential/KMS/STS pins match the parent workspace. IAM 1.128.0 and Organizations 1.132.0 are the newest stable releases using Smithy schema 0.2; aws-types is pinned to 1.6.0. Later releases require schema 1.x and cannot compile with the required aws-config 1.9.0 pin. The standalone lockfile is resolved separately.
