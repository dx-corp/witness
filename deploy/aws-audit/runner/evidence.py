"""Fixed AWS procedures. The caller supplies a challenge and picks one by name."""

import base64
import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

PROCEDURE = "aws.default-group.empty/v1"
ORG_PROCEDURE = "aws.organizations.accounts/v1"
ORG_TEST = "all_accounts_active"
# Event name -> signed procedure identifier. Nothing else can be run.
PROCEDURES = {"default_group": PROCEDURE, "organizations_accounts": ORG_PROCEDURE}
MAX_PAGES = 5000


def encode(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def source_hash():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def now():
    return datetime.now(UTC).isoformat()


def capture_raw(api, operation):
    """SHA-256 of each raw HTTP response body of one operation, by request ID.

    botocore emits after-call once per API call with the final HTTP response,
    before the SDK's parsed output is handed back. The hash covers the exact
    bytes AWS sent, not a re-serialization of the parsed output."""
    raw = {}

    def record(http_response=None, parsed=None, **_):
        metadata = parsed.get("ResponseMetadata") if isinstance(parsed, dict) else None
        request = metadata.get("RequestId") if isinstance(metadata, dict) else None
        content = getattr(http_response, "content", None)
        if isinstance(request, str) and isinstance(content, bytes):
            raw[request] = hashlib.sha256(content).hexdigest()

    api.meta.events.register(f"after-call.organizations.{operation}", record)
    return raw


def error_code(exc):
    """A provider error code, never its message, which can echo request data."""
    response = getattr(exc, "response", None)
    error = response.get("Error") if isinstance(response, dict) else None
    code = error.get("Code") if isinstance(error, dict) else None
    if isinstance(code, str) and re.fullmatch("[A-Za-z0-9.]{1,64}", code):
        return code
    return type(exc).__name__


def pages(api, method, field, receipts, **kwargs):
    seen = set()
    for _ in range(100):
        page = getattr(api, method)(**kwargs)
        receipts.append(
            [method, page["ResponseMetadata"]["RequestId"], len(page[field])]
        )
        yield from page[field]
        token = page.get("NextToken")
        if token is None:
            return
        if not token or token in seen:
            break
        seen.add(token)
        kwargs["NextToken"] = token
    raise ValueError("incomplete pagination")


def observe(client, region):
    row = {"region": region, "vpcs": [], "groups": [], "pages": [], "complete": False}
    try:
        api = client("ec2", region_name=region)
        for vpc in pages(api, "describe_vpcs", "Vpcs", row["pages"], MaxResults=100):
            row["vpcs"].append(vpc["VpcId"])
        for group in pages(
            api,
            "describe_security_groups",
            "SecurityGroups",
            row["pages"],
            MaxResults=100,
            Filters=[{"Name": "group-name", "Values": ["default"]}],
        ):
            if group["GroupName"] != "default":
                raise ValueError("unexpected group")
            item = {"vpc": group["VpcId"], "id": group["GroupId"]}
            for name in ("IpPermissions", "IpPermissionsEgress"):
                if not isinstance(group[name], list):
                    raise TypeError("invalid permissions")
                item[name] = len(group[name])
            row["groups"].append(item)
        row["complete"] = True
    except Exception as exc:  # noqa: BLE001 - every provider failure marks this region incomplete
        # Retain partial observations, never provider error bodies or credentials.
        row["error"] = type(exc).__name__
    return row


def account_status(account):
    """AWS deprecated Status in favour of State. Read State first."""
    for field in ("State", "Status"):
        value = account.get(field)
        if isinstance(value, str) and value:
            return value
    return "UNKNOWN"


def census_accounts(api, raw):
    """Page ListAccounts until the terminal page (no NextToken). Empty pages
    with a cursor are followed. A repeated or empty cursor, a provider error or
    the page limit leaves the census incomplete."""
    pages_read, members, seen, error, terminal = [], [], set(), None, False
    kwargs = {}
    try:
        for _ in range(MAX_PAGES):
            page = api.list_accounts(**kwargs)
            token = page.get("NextToken")
            accounts = [
                {"id": a["Id"], "name": a["Name"], "status": account_status(a)}
                for a in page["Accounts"]
            ]
            request = page["ResponseMetadata"]["RequestId"]
            digest = raw.pop(request, None)
            if digest is None:
                error = "raw response not captured"
                break
            pages_read.append(
                {
                    "request": request,
                    # SHA-256 of the raw HTTP response body.
                    "response_body_sha256": digest,
                    "accounts": accounts,
                    "next_token": token is not None,
                }
            )
            members.extend(accounts)
            if token is None:
                terminal = True
                break
            if not isinstance(token, str) or not token:
                error = "empty cursor"
                break
            if token in seen:
                error = "repeated cursor"
                break
            seen.add(token)
            kwargs["NextToken"] = token
        else:
            error = "page limit"
    # Any provider failure leaves the census incomplete.
    except Exception as exc:
        error = error_code(exc)
    ids = [m["id"] for m in members]
    if error is None and len(set(ids)) != len(ids):
        error = "duplicate account"
    census = {"complete": terminal and error is None, "members": members}
    if error is not None:
        census["error"] = error
    return pages_read, census


def organizations_accounts(client, account):
    api = client("organizations")
    gaps = []
    organization = {"id": None, "management_account": None, "caller_role": "unknown"}
    try:
        org = api.describe_organization()["Organization"]
        organization["id"] = org["Id"]
        organization["management_account"] = org["MasterAccountId"]
    # Recorded as a gap, never a pass.
    except Exception as exc:
        gaps.append("organization unreadable: " + error_code(exc))
        return organization, [], {"complete": False, "members": []}, gaps
    pages_read, census = census_accounts(api, capture_raw(api, "ListAccounts"))
    if account == organization["management_account"]:
        organization["caller_role"] = "management"
    elif pages_read:
        # Only the management account and delegated administrators can list.
        organization["caller_role"] = "delegated_administrator"
    else:
        organization["caller_role"] = "member"
        gaps.append(
            "caller is not the organization management account or a delegated administrator"
        )
    if census["complete"] is not True:
        gaps.append("census incomplete: " + census.get("error", "no terminal page"))
    elif not census["members"]:
        gaps.append("census is empty")
    return organization, pages_read, census, gaps


def account_test(census, gaps):
    failing = [m for m in census["members"] if m["status"] != "ACTIVE"]
    result = "INCOMPLETE" if gaps else "FAIL" if failing else "PASS"
    return {"id": ORG_TEST, "result": result, "failing": failing}


def receipt_key(name, nonce):
    return f"receipts/{name}/{nonce}.json"


def execute(event, context, client, key, output=None):
    if not isinstance(event, dict):
        raise ValueError("expected a 32-byte challenge and a known procedure")
    name = event.get("procedure", "default_group")
    if (
        not set(event) <= {"nonce", "procedure"}
        or name not in PROCEDURES
        or not re.fullmatch("[0-9a-f]{64}", event.get("nonce", ""))
    ):
        raise ValueError("expected a 32-byte challenge and a known procedure")
    version = context.function_version
    arn = context.invoked_function_arn
    if not version.isdecimal() or not arn.endswith(":" + version):
        raise ValueError("invoke a numbered version directly")
    start = now()
    account = client("sts").get_caller_identity()["Account"]
    if arn.split(":")[4] != account:
        raise ValueError("account mismatch")
    body = {
        "procedure": PROCEDURES[name],
        "source": source_hash(),
        "nonce": event["nonce"],
        "function": arn,
        "account": account,
        "request": context.aws_request_id,
        # Lambda's own view of this invocation. The auditor matches both to an
        # Invoke data event on the qualified version ARN in CloudTrail.
        "invoked_function_arn": arn,
        "aws_request_id": context.aws_request_id,
        "start": start,
        "key": key,
    }
    if output:
        body["output"] = f"s3://{output}/{receipt_key(name, event['nonce'])}"
    if name == "default_group":
        result = client("ec2").describe_regions(AllRegions=False)
        regions = sorted(r["RegionName"] for r in result["Regions"])
        body["regions"] = regions
        body["regions_request"] = result["ResponseMetadata"]["RequestId"]
        body["observations"] = [observe(client, region) for region in regions]
    else:
        organization, pages_read, census, gaps = organizations_accounts(client, account)
        body["organization"] = organization
        body["pages"] = pages_read
        body["census"] = census
        body["gaps"] = gaps
        body["test"] = account_test(census, gaps)
    body["end"] = now()
    signed = client("kms").sign(
        KeyId=key,
        MessageType="DIGEST",
        Message=hashlib.sha256(encode(body)).digest(),
        SigningAlgorithm="ECDSA_SHA_256",
    )
    if signed["KeyId"] != key:
        raise ValueError("unexpected signing key")
    receipt = {"body": body, "signature": base64.b64encode(signed["Signature"]).decode()}
    if output:
        stored = store(client("s3"), output, receipt_key(name, event["nonce"]), encode(receipt))
        # Outside the signed body: S3 assigns the version after signing.
        return dict(receipt, s3=stored)
    return receipt


def conditional_put_supported(s3):
    """Whether this SDK models PutObject If-None-Match."""
    try:
        shape = s3.meta.service_model.operation_model("PutObject").input_shape
    except AttributeError:
        return False
    return "IfNoneMatch" in shape.members


def store(s3, bucket, key, data):
    """Write the receipt once and return the object version Object Lock retains.

    COMPLIANCE retention protects that version, not the key. If-None-Match
    refuses a write while a current version exists. An SDK without it falls
    back to refusing when any version or delete marker exists for the key."""
    params = {
        "Bucket": bucket,
        "Key": key,
        "Body": data,
        "ContentType": "application/json",
        "ChecksumAlgorithm": "SHA256",
    }
    if conditional_put_supported(s3):
        params["IfNoneMatch"] = "*"
    else:
        listed = s3.list_object_versions(Bucket=bucket, Prefix=key)
        existing = listed.get("Versions", []) + listed.get("DeleteMarkers", [])
        if any(v.get("Key") == key for v in existing):
            raise ValueError("receipt already exists")
    version = s3.put_object(**params).get("VersionId")
    if not isinstance(version, str) or not version or version == "null":
        raise ValueError("receipt bucket returned no object version")
    return {"bucket": bucket, "key": key, "version_id": version}


def handler(event, context):
    import boto3

    return execute(
        event,
        context,
        boto3.client,
        os.environ["KEY_ARN"],
        os.environ.get("OUTPUT_BUCKET") or None,
    )
