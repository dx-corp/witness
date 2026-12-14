"""Reperform the fixed procedure locally using independent trust and scope inputs."""

import argparse
import base64
import hashlib
import io
import json
import re
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

from runner import evidence


def package():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        info = zipfile.ZipInfo("evidence.py")
        info.create_system = 3
        info.external_attr = 0o644 << 16
        archive.writestr(info, Path(evidence.__file__).read_bytes())
    return buf.getvalue()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique)


def verify(receipt, policy, public, slot):
    body = receipt["body"]
    signature = base64.b64decode(receipt["signature"], validate=True)
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "signature"
        sig.write_bytes(signature)
        checked = subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-verify",
                str(public),
                "-signature",
                str(sig),
            ],
            check=False,
            input=evidence.encode(body),
            capture_output=True,
        )
        require(checked.returncode == 0, "invalid signature")
    for field in ("account", "function", "key"):
        require(body[field] == policy[field], "unexpected " + field)
    require(
        body["procedure"] == evidence.PROCEDURE
        and body["source"] == evidence.source_hash(),
        "unreviewed procedure",
    )
    require(body["nonce"] == slot["nonce"], "challenge mismatch")
    times = [
        datetime.fromisoformat(s)
        for s in (slot["from"], body["start"], body["end"], slot["until"])
    ]
    require(
        all(t.tzinfo for t in times) and times == sorted(times),
        "outside expected window",
    )
    return body


def evaluate(body, scope):
    gaps, failures, rows = [], [], []
    regions = body["regions"]
    if not scope or sorted(scope) != sorted(regions):
        gaps.append("enabled regions differ from independent inventory")
    if sorted(r["region"] for r in body["observations"]) != sorted(regions):
        gaps.append("regional observations missing or duplicated")
    for r in body["observations"]:
        region = r["region"]
        if r["complete"] is not True or "error" in r:
            gaps.append(f"{region} incomplete read {r.get('error', '')}")
        vpcs = r["vpcs"]
        if sorted(vpcs) != sorted(scope.get(region, [])) or len(set(vpcs)) != len(vpcs):
            gaps.append(
                f"{region} VPC difference {sorted(set(vpcs) ^ set(scope.get(region, [])))}"
            )
        groups = r["groups"]
        if sorted(g["vpc"] for g in groups) != sorted(vpcs) or len(
            {g["id"] for g in groups}
        ) != len(groups):
            gaps.append(f"{region} expected one distinct default group per VPC")
        for g in groups:
            counts = [g["IpPermissions"], g["IpPermissionsEgress"]]
            require(all(type(n) is int and n >= 0 for n in counts), "invalid counts")
            line = (
                f"{region} {g['vpc']} {g['id']} ingress={counts[0]} egress={counts[1]}"
            )
            rows.append(line)
            if any(counts):
                failures.append(line)
    status = (
        "INCOMPLETE" if gaps else "FAIL" if failures else "PASS" if rows else "EMPTY"
    )
    return status, gaps, failures, rows


def review(policy, public, directory):
    slots = policy["slots"]
    nonces = [s["nonce"] for s in slots]
    require(slots and len(nonces) == len(set(nonces)), "empty or repeated challenges")
    require(all(re.fullmatch("[a-f0-9]{64}", n) for n in nonces), "invalid challenge")
    files = {p.stem: p for p in Path(directory).glob("*.json")}
    require(set(files) <= set(nonces), "unscheduled receipt")
    print(evidence.PROCEDURE, policy["function"], evidence.source_hash())
    print("Signed snapshots only. Independently review CloudTrail, scope and time.")
    result = 0
    for slot in slots:
        nonce = slot["nonce"]
        if nonce not in files:
            print("MISSING", slot["from"], nonce)
            result = 1
            continue
        body = verify(read(files[nonce]), policy, public, slot)
        status, gaps, failures, rows = evaluate(body, slot["scope"])
        print("SIGNATURE VALID", body["request"], body["start"], body["end"], nonce)
        print(status, len(rows), "groups,", len(failures), "exceptions")
        for gap in gaps:
            print("GAP", gap)
        for row in rows:
            print("EXCEPTION" if row in failures else "OBSERVED", row)
        if status != "PASS":
            result = 1
    return result


def collect(policy, nonce, directory):
    import boto3
    from botocore.config import Config

    require(any(s["nonce"] == nonce for s in policy["slots"]), "unscheduled challenge")
    require(re.fullmatch("[a-f0-9]{64}", nonce), "invalid challenge")
    target = Path(directory) / (nonce + ".json")
    require(
        target.parent.is_dir() and not target.exists(),
        "missing directory or used challenge",
    )
    arn = policy["function"]
    # Do not automatically invoke a second time on a slow regional census.
    api = boto3.client(
        "lambda",
        region_name=arn.split(":")[3],
        config=Config(read_timeout=630, retries={"total_max_attempts": 1}),
    )
    config = api.get_function_configuration(FunctionName=arn)
    digest = base64.b64encode(hashlib.sha256(package()).digest()).decode()
    require(
        config["CodeSha256"] == digest
        and config["FunctionArn"] == arn
        and config["Version"].isdecimal()
        and config["Handler"] == "evidence.handler"
        and not config.get("Layers"),
        "unexpected deployment",
    )
    reply = api.invoke(FunctionName=arn, Payload=evidence.encode({"nonce": nonce}))
    require(
        "FunctionError" not in reply and reply["ExecutedVersion"] == config["Version"],
        "invocation failed or changed version",
    )
    receipt = json.loads(reply["Payload"].read(), object_pairs_hook=unique)
    require(receipt["body"]["nonce"] == nonce, "unexpected response")
    with target.open("xb") as out:
        out.write(evidence.encode(receipt))


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("package")
    for action in ("collect", "review"):
        cmd = commands.add_parser(action)
        cmd.add_argument("policy")
        cmd.add_argument("directory")
        cmd.add_argument("public" if action == "review" else "nonce")
    args = parser.parse_args()
    if args.action == "package":
        Path("runner.zip").write_bytes(package())
        print(base64.b64encode(hashlib.sha256(package()).digest()).decode())
    elif args.action == "collect":
        collect(read(args.policy), args.nonce, args.directory)
    else:
        return review(read(args.policy), args.public, args.directory)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, TypeError, KeyError, OSError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        sys.exit(2)
