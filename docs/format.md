# Format v1

Each file is a DSSE JSON envelope with payloadType `application/vnd.in-toto+json`, base64 payload and a signatures array. The payload is an RFC 8785 JCS canonical in-toto Statement v1 with one subject and predicate type `https://witness.dev/census/v1`. The namespace is the single `NAMESPACE` constant. Unknown statement extensions currently fail strict canonical decoding; this verifier understands census v1 and access v1.

DSSE PAE is `DSSEv1 SP len(type) SP type SP len(payload) SP payload`. Lengths are ASCII decimal byte lengths, not character counts. The [DSSE specification test vector](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md#test-vectors) uses type `http://example.com/HelloWorld` and payload `hello world`, producing exactly `DSSEv1 29 http://example.com/HelloWorld 11 hello world`. Empty type and payload produce `DSSEv1 0  0 `, including the final space.

Ed25519 signs PAE bytes directly. Its keyid is `ed25519:` followed by the hex SHA-256 of the raw public key. KMS signs SHA-256(PAE) using MessageType DIGEST and ECDSA_SHA_256. KMS returns ASN.1 DER-encoded ECDSA (r,s), not a concatenated raw signature. Offline P-256 verification hashes PAE once and parses DER. Test keys simulate this prehashed KMS operation entirely locally.

Members are stable source IDs: GitHub owner/name ASCII-lowercased, IAM user ARN, or AWS account ID. Sort UTF-8 bytewise ascending, deduplicate, append LF after every member, and SHA-256 those bytes. No trimming, Unicode case folding, header or BOM is added. A members file is `ENVELOPE.members.txt` alongside its envelope. Local members references must be a single filename and cannot escape the envelope directory through a symlink. Explicit `--members` paths are supplied by the user.

Vectors:

| Input | Digested bytes | SHA-256 |
| --- | --- | --- |
| empty | empty | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| b,a,b | `a\nb\n` | `911169ddaaf146aff539f58c26c489af3b892dff0fe283c1c264c65ae5aa59a2` |

GitHub input `Acme/Z, acme/z, ACME/A` normalizes to exactly `acme/a\nacme/z\n`, SHA-256 `c741973d2aa1ca779ac25838d5d02c4609871a4379a922480aabfc6d69903ef2`. The test fixture for auditor CSV input is transcribed from the repository UI test `audit-tests-model.test.ts`, test “the export holds the rows and columns shown”, at source revision `61d5c56153f82120b92bafc333e72c851f97b0cb`. Its asserted header and row are preserved, including quoted fields. The current exporter appends five qualification columns; these do not change the Record ID column.

Census predicate fields include source, population, observed_at (signer's UTC clock), complete, incomplete_reason, count, members_digest, members_ref, attributes, api, previous and tool. Additional fields `traversal_complete` and `coverage` distinguish completed pagination from known visibility totals. `coverage: unknown` never claims full coverage; `complete: true` is not proof of full coverage. API page failures retain partial members and mark complete false. GitHub missing totals explicitly explain the limit; shortfall marks complete false. AWS completed traversal records its scope limitation.

Envelopes are named `yyyymmddThhmmssZ-census-kind-scope-slug.dsse.json`. A chain groups predicate type, source kind/scope and population; distinct AWS populations cannot be spliced together. `previous` hashes the newest earlier envelope in that group, including all file whitespace. Same-second filenames are refused. Chain checks validate links and optional maximum gaps, without verifying signatures. Neither a locally generated chain nor a timestamp can detect a removed suffix without an independent known head.


## Access v1

Access uses the same in-toto Statement v1/DSSE/JCS encoding with `predicateType: https://witness.dev/access/v1` and an empty `subject` array: it asserts scope metadata rather than an artifact population. Its predicate contains `source`, `principal`, `observed_at`, `checks` (`action`, `decision`, `missing_context`), `github_installation` (`app_slug`, `repository_selection`, `repositories_visible`) or null, `previous`, and `tool`. Additional `requested_actions`, `resource_arns`, `requested_app_slug`, `complete`, `incomplete_reason`, `api` and `limitations` fields record the requested scope and bound the observation. Unknown repository visibility is null, not zero. `complete` means collection of the requested simulation/metadata finished, not actual permission or universal coverage.

Access chains additionally group by principal so separate app installations or roles never link to each other. Their filename is `yyyymmddThhmmssZ-access-kind-scope-slug-PRINCIPAL_SHA256.dsse.json`; the principal suffix permits multiple installation reports at the same second without collisions. Access has no members file. Census encoding and digest rules are unchanged. Census-only operations reject access envelopes. The signed checks describe simulation output, never independent execution of the named actions.

S3 receives the exact existing local envelope bytes and, for census, the validated canonical members bytes. Members are uploaded before the envelope using conditional PUTs that refuse existing keys. The destination is explicit and no key material is uploaded. There is no multi-object atomicity or automatic recovery/delete; failure retains local files and any successfully uploaded object.

## Request code

A GitHub repository census may include `predicate.challenge`, 32 random bytes encoded as 64 lowercase hexadecimal characters. The auditor chooses it independently for one request before the company signs. Witness omits it entirely on other censuses. The DSSE signature covers the code in the canonical statement. Verify it with the value kept at issuance. It cannot establish a trusted observation time or authenticate the source response. Older verifiers may reject a statement containing this field.
