# witness

`witness` lets an auditor check a company's list of systems (every GitHub repository, every AWS account) without trusting anyone in between. The company pulls the list straight from GitHub or AWS and signs it. The auditor checks the signature and compares the list with the population in Deixic, on their own computer.

It takes about five minutes on each side.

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

**1. Get a GitHub token.** If you use the GitHub CLI, run `gh auth token`. Otherwise [create a token](https://github.com/settings/personal-access-tokens/new) with **Resource owner** set to your organization and **Repository access** set to *All repositories*. Leave the permissions as they are. `witness` only reads; it never changes anything in GitHub.

**2. Run these three lines,** with your token and your GitHub organization's name:

```sh
witness keygen ed25519 --out company.key > public-key.txt
export GITHUB_TOKEN=your-token
witness census github --org your-org --signer ed25519:company.key --out evidence
```

On Windows, write the middle line as `$env:GITHUB_TOKEN="your-token"`.

**3. Share the results:**

- Attach the **`evidence`** folder to your auditor's request in Deixic.
- Send **`public-key.txt`** to your auditor separately, for example by email. Sending it a different way stops anyone from swapping in a fake list.
- Keep **`company.key`** private, and keep it for next year.

## If you are the auditor

**1. Download the population from Deixic.** Open the audit, go to **Controls**, open the control that covers these systems, and in **Records** click **Export loaded records (CSV)**.

**2. Put three things in one folder:** the company's `evidence` folder, their `public-key.txt`, and the CSV you downloaded. Open Terminal (or PowerShell) in that folder.

**3. Check the signature:**

```sh
witness verify evidence --public-key public-key.txt
```

`valid signature and members digest` means the company signed this exact list and nobody changed it afterwards. Anything else: stop and ask the company.

**4. Compare it with Deixic,** using your CSV's file name:

```sh
witness reconcile --census evidence --population your-download.csv
```

You'll see a line like `witnessed 167 · in population 167 · matched 167`. If the numbers match, you're done. If not, every item that appears on only one side is listed below that line. Each one is a question for the company.

For a signed population download, verify its `.assurance.json` sidecar and the exact `.members.txt` bytes with the issuer's trusted KMS public key and scope:

```sh
witness verify-assurance population.assurance.json \
  --members population.members.txt --public-key audit-key.der \
  --key-version projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY/cryptoKeyVersions/VERSION \
  --organization-id ORGANIZATION_ID --workspace-id WORKSPACE_ID
```

This check is offline. Obtain the DER key, key version, organization ID, and workspace ID through a trusted channel. It authenticates the assurance record and confirms the members file matches its signed witness digest; it does not replace verification of the company's census envelope.

## What it proves

- **Proves:** the company's key signed this list, and the list Deixic tested matches what the company's own read of GitHub found.
- **Doesn't prove:** that the company's token could see everything, or that any control works. `witness` compares lists; it doesn't give a compliance opinion.

## More

AWS, keys held in AWS KMS, saving to S3, linking lists over time, and the file format are in the [reference](docs/reference.md). Licensed under Apache-2.0 ([LICENSE](LICENSE)).
