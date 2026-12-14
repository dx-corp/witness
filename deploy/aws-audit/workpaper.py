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
    expected = evidence.PROCEDURES.get(slot.get("procedure", "default_group"))
    require(
        expected is not None
        and body["procedure"] == expected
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


def evaluate_accounts(body, slot):
    """Recompute the organizations_accounts census and test from signed pages."""
    gaps = list(body["gaps"])
    organization, pages, census = body["organization"], body["pages"], body["census"]
    members = census["members"]
    for page in pages:
        require(
            re.fullmatch("[0-9a-f]{64}", page["response_sha256"])
            and type(page["next_token"]) is bool,
            "invalid page record",
        )
    if [a for page in pages for a in page["accounts"]] != members:
        gaps.append("page members differ from the census")
    ids = [m["id"] for m in members]
    if len(set(ids)) != len(ids):
        gaps.append("duplicate account in the census")
    terminal = (
        bool(pages)
        and pages[-1]["next_token"] is False
        and all(page["next_token"] for page in pages[:-1])
    )
    if census["complete"] is not True:
        gaps.append("census incomplete: " + census.get("error", "no terminal page"))
    elif not terminal or "error" in census:
        gaps.append("census marked complete without reaching the terminal page")
    if organization["caller_role"] not in ("management", "delegated_administrator"):
        gaps.append(
            "caller is not the organization management account or a delegated administrator"
        )
    if census["complete"] is True and not members:
        gaps.append("census is empty")
    scope = slot.get("scope")
    if scope is not None:
        names = {m["id"]: m["name"] for m in members}
        for account in sorted(set(ids) - set(scope)):
            gaps.append(f"in census, not in independent inventory: {names[account]} {account}")
        for account in sorted(set(scope) - set(ids)):
            gaps.append(f"in independent inventory, not in census: {account}")
    failing = [m for m in members if m["status"] != "ACTIVE"]
    test = body["test"]
    require(test["id"] == evidence.ORG_TEST, "unreviewed test")
    if test["failing"] != failing:
        gaps.append("signed failing list differs from the census")
    gaps = list(dict.fromkeys(gaps))
    status = "INCOMPLETE" if gaps else "FAIL" if failing else "PASS"
    if test["result"] != status and not gaps:
        gaps.append(f"signed result {test['result']} differs from recomputed {status}")
        status = "INCOMPLETE"
    rows = [f"{m['name']} {m['id']} {m['status']}" for m in members]
    return status, gaps, [f"{m['name']} {m['id']} {m['status']}" for m in failing], rows


def report_accounts(body, status, gaps, failures, rows, verbose):
    org = body["organization"]
    census = body["census"]
    print(
        "TEST",
        body["test"]["id"],
        status,
        "-",
        len(rows),
        "accounts,",
        len(failures),
        "not ACTIVE, census complete" if census["complete"] else "census INCOMPLETE",
    )
    print(
        "ORGANIZATION",
        org["id"],
        "management",
        org["management_account"],
        "caller",
        body["account"],
        org["caller_role"],
    )
    for gap in gaps:
        print("GAP", gap)
    for row in sorted(rows, key=str.casefold):
        print("EXCEPTION" if row in failures else "ACCOUNT", row)
    if verbose:
        for number, page in enumerate(body["pages"], 1):
            print(
                "PAGE",
                number,
                page["request"],
                page["response_sha256"],
                len(page["accounts"]),
                "accounts",
                "next_token" if page["next_token"] else "terminal",
            )


def review(policy, public, directory, verbose=False):
    slots = policy["slots"]
    nonces = [s["nonce"] for s in slots]
    require(slots and len(nonces) == len(set(nonces)), "empty or repeated challenges")
    require(all(re.fullmatch("[a-f0-9]{64}", n) for n in nonces), "invalid challenge")
    files = {p.stem: p for p in Path(directory).glob("*.json")}
    require(set(files) <= set(nonces), "unscheduled receipt")
    print("FUNCTION", policy["function"])
    if verbose:
        print("COLLECTOR SOURCE SHA-256", evidence.source_hash())
    print("Signed snapshots only. Independently review CloudTrail, scope and time.")
    result = 0
    for slot in slots:
        nonce = slot["nonce"]
        if nonce not in files:
            print("MISSING", slot["from"], nonce)
            result = 1
            continue
        body = verify(read(files[nonce]), policy, public, slot)
        print("SIGNATURE VALID", body["procedure"], body["start"], body["end"])
        if verbose:
            print("REQUEST", body["request"], "NONCE", nonce)
        if body["procedure"] == evidence.ORG_PROCEDURE:
            status, gaps, failures, rows = evaluate_accounts(body, slot)
            report_accounts(body, status, gaps, failures, rows, verbose)
        else:
            status, gaps, failures, rows = evaluate(body, slot["scope"])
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

    slot = next((s for s in policy["slots"] if s["nonce"] == nonce), None)
    require(slot is not None, "unscheduled challenge")
    procedure = slot.get("procedure", "default_group")
    require(procedure in evidence.PROCEDURES, "unknown procedure")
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
    event = {"nonce": nonce}
    if procedure != "default_group":
        event["procedure"] = procedure
    reply = api.invoke(FunctionName=arn, Payload=evidence.encode(event))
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
        if action == "review":
            cmd.add_argument(
                "-v", "--verbose", action="store_true", help="show digests and request IDs"
            )
    args = parser.parse_args()
    if args.action == "package":
        Path("runner.zip").write_bytes(package())
        print(base64.b64encode(hashlib.sha256(package()).digest()).decode())
    elif args.action == "collect":
        collect(read(args.policy), args.nonce, args.directory)
    else:
        return review(read(args.policy), args.public, args.directory, args.verbose)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, TypeError, KeyError, OSError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        sys.exit(2)
