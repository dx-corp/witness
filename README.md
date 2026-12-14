# witness

`witness` lets an auditor check which GitHub repositories, AWS users or AWS accounts a company says it found. The company collects and signs its list. The auditor can check the signature and reproduce a repository comparison from a downloaded Deixic control workpaper on their own computer.

It takes about five minutes on each side.

## Review evidence without a terminal

[Download Witness Reader](https://github.com/dx-corp/witness/raw/refs/heads/main/deploy/reader/reader.html) and open the saved HTML file in a current browser. Try the built-in example or [follow the guide](https://github.com/dx-corp/witness/blob/main/deploy/reader/READER.md). Obtain the reader and signer information separately from the returned evidence.

Request and review AWS default security groups, compare a signed GitHub census with a repository list, or check employee departures against access exports from multiple systems. The reader checks files locally. Print a workpaper, export the rows, or save reviewer notes. The CLI below remains the collection tool for GitHub and supports the separate Deixic control workpaper ZIP.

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
3. Keep the ZIP intact. For a test with a platform signature, obtain the platform's RSA public key in DER format and its immutable key version independently. Save the key as `audit-key.der`. Set the variables below from your engagement records. The organization and workspace IDs identify the platform tenant. The test ID is the test object ID.
4. With a build that lists `--platform-key` in `witness reconcile --help`, check both signatures offline.

```sh
witness reconcile --census evidence --workpaper control-workpaper.zip \
  --public-key public-key.txt --platform-key audit-key.der \
  --key-version "$KEY_VERSION" --organization-id "$ORGANIZATION_ID" --workspace-id "$WORKSPACE_ID" \
  --audit-id "$AUDIT_ID" --control-id "$CONTROL_ID" --test-id "$TEST_ID" \
  --audit-revision "$AUDIT_REVISION" --scope-revision "$SCOPE_REVISION"
```

The platform signs its retained test list at the same UTC second. The company signs its account of GitHub and the observation time. Neither signature proves which repositories GitHub actually returned. The two revision flags are optional. Pin them when the engagement requires a specific revision. If the platform signature is absent or either check fails, the command exits 2 without printing a comparison.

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
