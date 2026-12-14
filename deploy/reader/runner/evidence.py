"""One fixed AWS procedure. The caller supplies only a challenge."""

import base64
import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

PROCEDURE = "aws.default-group.empty/v1"


def encode(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def source_hash():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def now():
    return datetime.now(UTC).isoformat()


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


def execute(event, context, client, key):
    if set(event) != {"nonce"} or not re.fullmatch("[0-9a-f]{64}", event["nonce"]):
        raise ValueError("expected a 32-byte challenge")
    version = context.function_version
    arn = context.invoked_function_arn
    if not version.isdecimal() or not arn.endswith(":" + version):
        raise ValueError("invoke a numbered version directly")
    start = now()
    account = client("sts").get_caller_identity()["Account"]
    if arn.split(":")[4] != account:
        raise ValueError("account mismatch")
    result = client("ec2").describe_regions(AllRegions=False)
    regions = sorted(r["RegionName"] for r in result["Regions"])
    body = {
        "procedure": PROCEDURE,
        "source": source_hash(),
        "nonce": event["nonce"],
        "function": arn,
        "account": account,
        "request": context.aws_request_id,
        "start": start,
        "key": key,
        "regions": regions,
        "regions_request": result["ResponseMetadata"]["RequestId"],
        "observations": [observe(client, region) for region in regions],
        "end": now(),
    }
    signed = client("kms").sign(
        KeyId=key,
        MessageType="DIGEST",
        Message=hashlib.sha256(encode(body)).digest(),
        SigningAlgorithm="ECDSA_SHA_256",
    )
    if signed["KeyId"] != key:
        raise ValueError("unexpected signing key")
    return {"body": body, "signature": base64.b64encode(signed["Signature"]).decode()}


def handler(event, context):
    import boto3

    return execute(event, context, boto3.client, os.environ["KEY_ARN"])
