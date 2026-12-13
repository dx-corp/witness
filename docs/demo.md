# Auditor CLI demo

This walkthrough runs the actual `witness` executable: generate an Ed25519 key,
collect a GitHub organization census, verify the signature and members offline,
and reconcile a matching CSV before removing one repository as a negative control.
The default is entirely synthetic. It needs no GitHub credentials, cloud account,
or public network access after building the executable.

## Build and run

Requirements: Linux, Rust 1.95 or newer, Python 3.10 or newer, and OpenSSL. The
synthetic transport uses Linux's child-process `SSL_CERT_FILE` support; macOS and
Windows trust stores are not covered by this fixture.

From this crate's standalone checkout:

```sh
cargo build --locked
python3 -B docs/demo.py --witness ./target/debug/witness
```

From a monorepo checkout (set `--witness` to the binary in your configured Cargo
target directory):

```sh
cargo build --manifest-path rust/Cargo.toml -p witness --locked
python3 -B rust/tools/witness/docs/demo.py --witness ./rust/target/debug/witness
```

The script invokes these commands with temporary local paths:

```sh
witness keygen ed25519 --out DEMO_DIR/demo.key
witness census github --org witness-demo --token-env WITNESS_DEMO_TOKEN \
  --signer ed25519:DEMO_DIR/demo.key --out DEMO_DIR/census
witness verify ENVELOPE --public-key HEX_PUBLIC_KEY
witness reconcile --census ENVELOPE --population MATCHING.csv --format csv
witness reconcile --census ENVELOPE --population ONE_REMOVED.csv --format csv
```

Expected sanitized output:

```text
SYNTHETIC MODE: actual Witness CLI; loopback GitHub fixture; no external requests.
keygen: exit 0 (new local Ed25519 key; key material omitted)
census github: exit 0 (names, paths and raw inventory omitted)
asserted traversal_complete=True; coverage=known_total
verify: exit 0 (signature and members verified offline)
reconcile matching CSV: exit 0
reconcile one repository removed: exit 1 (expected; missing ID omitted)
Set comparison is not authentication; verification ran separately first.
Temporary inventory, keys and child-local TLS trust removed.
```

The fixture serves two repository pages and an organization total. Its loopback
HTTPS proxy accepts only `api.github.com:443` and never forwards requests. The
production CLI still requests its normal GitHub URL and validates TLS. A newly
generated local CA and server certificate are trusted only by the census child
process through environment variables. No system trust store, DNS entry, CLI
endpoint, or certificate-verification setting changes. Ambient credentials,
proxies and custom trust variables are excluded. Verification and reconciliation
run without the mock token, proxy or custom trust. Temporary keys and inventory
are removed when the script exits.

The matching synthetic CSV uses the auditor export's `Record` column. The negative
CSV removes every occurrence of one distinct repository ID; its expected exit is
1. No source API is changed. The script returns nonzero if any step has an
unexpected exit, if pagination was not exercised, or if the population is empty
and therefore cannot support the negative control.

## Explicit live invocation

A real run requires a previously authorized dedicated read-only token and a
previously authorized matching auditor CSV export. This script cannot establish
that authorization or prove token permissions; the operator must already have
both. Do not substitute a personal, production, or broadly scoped credential.
The token is read only from the explicitly selected environment variable, never
from an argument, a credential file, or a logged value.

For an authorized `dx-corp` run, set `WITNESS_READ_ONLY_TOKEN` securely outside
shell history, then use a new local output directory:

```sh
python3 -B rust/tools/witness/docs/demo.py --witness /path/to/witness \
  --org dx-corp --token-env WITNESS_READ_ONLY_TOKEN \
  --population /private/auditor-repositories.csv --out /private/new-witness-demo
```

`--org` accepts another explicitly authorized organization. Live mode requires
all three of `--token-env`, `--population` and `--out`; it never falls back to a
credential already present in the environment. The export must be CSV with a
`Record` column containing GitHub `owner/name` IDs. Live artifacts remain in the
new mode-0700 output directory. Do not commit or paste these files: they contain
the seed, envelope, members and negative-control export. Terminal output omits
member IDs, organization names, file paths, tokens and raw child diagnostics,
including on failure. A mismatch in the original export stops the demo rather
than presenting it as a matching population.

## What this demonstrates

The commands demonstrate executable plumbing and offline signature/member
verification, then the two reconciliation exit codes. A signature authenticates
the signer's assertion, not independently what GitHub emitted or when. Successful
pagination is separate from known coverage; absent visibility totals remain
unknown. The script prints the signed traversal and coverage fields. It does not
call a permission simulation or prove the token can see every required system.

Reconciliation compares sets and does not authenticate the census itself; this is
why `verify` runs first. A synthetic passing CSV establishes a controlled example,
not the correctness of a vendor's export or tests. There is no S3 delivery, KMS,
CloudTrail, UI, deployment or external publication in this demo.
