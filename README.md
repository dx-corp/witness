# witness

`witness` lets an auditor check which GitHub repositories, AWS users or AWS accounts a company says it found. The company collects and signs its list. The auditor can check the signature and reproduce a repository comparison from a downloaded Deixic control workpaper on their own computer.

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

### Check a GitHub control workpaper

1. Ask the company for its original `.dsse.json` and `.members.txt` files. Keep just that pair together in `evidence/`. Confirm the company's public key through a separate trusted channel and save it as `public-key.txt`.
2. In Deixic, open the audit and choose **Controls → Control testing → Population**. On a GitHub repository test, choose **Compare with Witness**. After comparing the files, download the control workpaper ZIP and save it as `control-workpaper.zip` beside `evidence/`.
3. With a build that lists `--workpaper` in `witness reconcile --help`, run this offline. Keep the ZIP intact.

```sh
witness reconcile --census evidence --workpaper control-workpaper.zip --public-key public-key.txt
```

The report identifies the audit, control and test, then shows which names appear **Only in Witness** and **Only in the test**. Two lists of the same size can contain different repositories. To save the report, append `> comparison.txt` and keep it with the workpaper. It contains repository names.

| Exit | What to do |
| --- | --- |
| 0 | The recorded comparison reproduced, names match and the signer marked the census complete. Check the visibility warning even on a match. |
| 1 | The comparison reproduced. Review the differences or ask why the census was incomplete. |
| 2 | The check failed. Confirm the key, original files and workpaper belong together before relying on the report. |

The company's key authenticates the census. Anyone who can edit the ZIP can also update its checksums. [What gets checked](docs/reference.md#control-workpaper-zip).

### Compare a plain list or CSV

For earlier versions, choose **Verify offline → Download test list** in the comparison and use `test-repositories.txt` below. To compare the records currently loaded instead, use **Export loaded records (CSV)** in **Records**. This export can cover a different set or time.

Keep the download beside `evidence/` and `public-key.txt`. Check the signature first.

```sh
witness verify evidence --public-key public-key.txt
```

Continue only if you see `valid signature and members digest`. Use the name of the file you downloaded.

```sh
witness reconcile --census evidence --population test-repositories.txt
```

`--population` only compares sets. The line `witnessed 167 · in population 167 · matched 167` means the names match. Check any differences listed below it and confirm the scope of both lists.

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
