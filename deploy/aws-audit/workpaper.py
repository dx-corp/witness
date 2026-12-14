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


LAMBDA_CHANGES = (
    "UpdateFunctionCode",
    "UpdateFunctionConfiguration",
    "PublishVersion",
    "UpdateAlias",
    "CreateAlias",
)
NOT_PROVEN = (
    "The signature alone proves only that a holder of Sign on this key produced "
    "the body. The key lets any version of this function sign, so the signature "
    "does not prove which code version ran, that the collection happened at the "
    "signed time, that AWS returned what the body reports, or that CloudTrail "
    "was recording."
)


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
        body.get("invoked_function_arn") == body["function"]
        and body.get("aws_request_id") == body["request"],
        "invocation fields differ",
    )
    expected = evidence.PROCEDURES.get(slot.get("procedure", "default_group"))
    require(
        expected is not None
        and body["procedure"] == expected
        and body["source"] == evidence.source_hash(),
        "unreviewed procedure",
    )
    require(body["nonce"] == slot["nonce"], "challenge mismatch")
    if expected == evidence.ORG_PROCEDURE:
        require(policy.get("organization_id"), "policy must pin organization_id")
        require(
            body["organization"]["id"] == policy["organization_id"],
            "unexpected organization",
        )
    times = [
        datetime.fromisoformat(s)
        for s in (slot["from"], body["start"], body["end"], slot["until"])
    ]
    require(
        all(t.tzinfo for t in times) and times == sorted(times),
        "outside expected window",
    )
    return body


def trail_gaps(policy, slot):
    """CloudTrail must already be logging when the challenge window opens."""
    since = policy.get("trail_logging_since")
    if since is None:
        return ["CloudTrail start not checked"]
    started = datetime.fromisoformat(since)
    opened = datetime.fromisoformat(slot["from"])
    require(started.tzinfo, "trail_logging_since needs a timezone")
    if started >= opened:
        return [f"CloudTrail logging began {since}, not before the window opened {slot['from']}"]
    return []


def log_integrity(policy, body):
    """Report an auditor-recorded validate-logs result; never assume one."""
    record = policy.get("log_validation")
    if isinstance(record, dict) and record.get("result") == "valid" and record.get("through"):
        through = datetime.fromisoformat(record["through"])
        require(through.tzinfo, "log_validation.through needs a timezone")
        if through >= datetime.fromisoformat(body["end"]):
            return (
                f"log integrity: validate-logs recorded valid through {record['through']}"
                " (auditor-supplied; not rerun by this tool)"
            )
    return "log integrity: pending until digest delivered"


def overall(gaps, failures, rows=True):
    return "INCOMPLETE" if gaps else "FAIL" if failures else "PASS" if rows else "EMPTY"


def evaluate(body, scope):
    """Default security groups. Returns status, gaps, failures, rows, states."""
    enumeration, reconciliation, failures, rows = [], [], [], []
    regions = body["regions"]
    scope = scope or {}
    if not scope:
        reconciliation.append("no independent inventory supplied")
    elif sorted(scope) != sorted(regions):
        reconciliation.append("enabled regions differ from independent inventory")
    if sorted(r["region"] for r in body["observations"]) != sorted(regions):
        enumeration.append("regional observations missing or duplicated")
    for r in body["observations"]:
        region = r["region"]
        if r["complete"] is not True or "error" in r:
            enumeration.append(f"{region} incomplete read {r.get('error', '')}")
        vpcs = r["vpcs"]
        if len(set(vpcs)) != len(vpcs):
            enumeration.append(f"{region} duplicate VPC")
        if scope and sorted(vpcs) != sorted(scope.get(region, [])):
            reconciliation.append(
                f"{region} VPC difference {sorted(set(vpcs) ^ set(scope.get(region, [])))}"
            )
        groups = r["groups"]
        if sorted(g["vpc"] for g in groups) != sorted(vpcs) or len(
            {g["id"] for g in groups}
        ) != len(groups):
            enumeration.append(f"{region} expected one distinct default group per VPC")
        for g in groups:
            counts = [g["IpPermissions"], g["IpPermissionsEgress"]]
            require(all(type(n) is int and n >= 0 for n in counts), "invalid counts")
            line = (
                f"{region} {g['vpc']} {g['id']} ingress={counts[0]} egress={counts[1]}"
            )
            rows.append(line)
            if any(counts):
                failures.append(line)
    states = states_for(enumeration, reconciliation, scope, failures)
    gaps = enumeration + reconciliation
    return overall(gaps, failures, rows), gaps, failures, rows, states


def states_for(enumeration, reconciliation, scope, failures):
    """Enumeration, reconciliation and control are reported separately."""
    complete = not enumeration
    return {
        "enumeration": "COMPLETE" if complete else "INCOMPLETE",
        "reconciliation": (
            "UNRECONCILED" if not scope else "DIFFERS" if reconciliation else "VERIFIED"
        ),
        "control": (
            "NOT_EVALUATED" if not complete else "FAIL" if failures else "PASS"
        ),
        # The control result covers only the observed population. Assurance
        # that the population is the right one needs a complete listing that
        # matches the auditor's own inventory, account by account.
        "population_assurance": (
            "ESTABLISHED" if complete and scope and not reconciliation else "NOT_ESTABLISHED"
        ),
    }


def evaluate_accounts(body, slot):
    """Recompute the organizations_accounts census and test from signed pages."""
    enumeration, reconciliation = list(body["gaps"]), []
    organization, pages, census = body["organization"], body["pages"], body["census"]
    members = census["members"]
    for page in pages:
        require(
            re.fullmatch("[0-9a-f]{64}", page["response_body_sha256"])
            and type(page["next_token"]) is bool,
            "invalid page record",
        )
    if [a for page in pages for a in page["accounts"]] != members:
        enumeration.append("page members differ from the census")
    ids = [m["id"] for m in members]
    if len(set(ids)) != len(ids):
        enumeration.append("duplicate account in the census")
    terminal = (
        bool(pages)
        and pages[-1]["next_token"] is False
        and all(page["next_token"] for page in pages[:-1])
    )
    if census["complete"] is not True:
        enumeration.append("census incomplete: " + census.get("error", "no terminal page"))
    elif not terminal or "error" in census:
        enumeration.append("census marked complete without reaching the terminal page")
    if organization["caller_role"] not in ("management", "delegated_administrator"):
        enumeration.append(
            "caller is not the organization management account or a delegated administrator"
        )
    if census["complete"] is True and not members:
        enumeration.append("census is empty")
    # Without an independently sourced inventory the census cannot be shown
    # to cover the population, so the result can never be PASS.
    scope = slot.get("scope")
    if not scope:
        reconciliation.append("no independent inventory supplied")
    else:
        names = {m["id"]: m["name"] for m in members}
        for account in sorted(set(ids) - set(scope)):
            reconciliation.append(
                f"in census, not in independent inventory: {names[account]} {account}"
            )
        for account in sorted(set(scope) - set(ids)):
            reconciliation.append(f"in independent inventory, not in census: {account}")
    failing = [m for m in members if m["status"] != "ACTIVE"]
    test = body["test"]
    require(test["id"] == evidence.ORG_TEST, "unreviewed test")
    if test["failing"] != failing:
        enumeration.append("signed failing list differs from the census")
    enumeration = list(dict.fromkeys(enumeration))
    gaps = enumeration + reconciliation
    status = overall(gaps, failing)
    if test["result"] != status and not gaps:
        enumeration.append(f"signed result {test['result']} differs from recomputed {status}")
        gaps = enumeration + reconciliation
        status = "INCOMPLETE"
    states = states_for(enumeration, reconciliation, scope, failing)
    rows = [f"{m['name']} {m['id']} {m['status']}" for m in members]
    failures = [f"{m['name']} {m['id']} {m['status']}" for m in failing]
    return status, gaps, failures, rows, states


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
                page["response_body_sha256"],
                len(page["accounts"]),
                "accounts",
                "next_token" if page["next_token"] else "terminal",
            )


def stored_copy(directory, nonce, body):
    """The S3 object version Object Lock retains, from the collect sidecar."""
    if "output" not in body:
        return None, []
    path = Path(directory) / (nonce + SIDECAR)
    if not path.exists():
        return None, ["receipt bucket object version not recorded"]
    stored = read(path)
    require(
        set(stored) == {"bucket", "key", "version_id"}
        and f"s3://{stored['bucket']}/{stored['key']}" == body["output"]
        and isinstance(stored["version_id"], str)
        and stored["version_id"],
        "sidecar differs from the signed output location",
    )
    return stored, []


def corroborate(body):
    name = body["function"].split(":")[6]
    print(
        "CORROBORATE Invoke data event with requestID",
        body["aws_request_id"],
        "on the qualified version ARN",
        body["invoked_function_arn"],
    )
    print(
        "CORROBORATE no",
        "*/".join(LAMBDA_CHANGES) + "*",
        "events on function",
        name,
        "between deployment and",
        body["end"],
    )


SIDECAR = ".s3.json"


def review(policy, public, directory, verbose=False):
    slots = policy["slots"]
    nonces = [s["nonce"] for s in slots]
    require(slots and len(nonces) == len(set(nonces)), "empty or repeated challenges")
    require(all(re.fullmatch("[a-f0-9]{64}", n) for n in nonces), "invalid challenge")
    found = list(Path(directory).glob("*.json"))
    files = {p.stem: p for p in found if not p.name.endswith(SIDECAR)}
    sidecars = {p.name[: -len(SIDECAR)] for p in found if p.name.endswith(SIDECAR)}
    require(set(files) | sidecars <= set(nonces), "unscheduled receipt")
    print("FUNCTION", policy["function"])
    if verbose:
        print("COLLECTOR SOURCE SHA-256", evidence.source_hash())
    print("NOT PROVEN BY SIGNATURE", NOT_PROVEN)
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
        stored, extra = stored_copy(directory, nonce, body)
        extra += trail_gaps(policy, slot)
        if body["procedure"] == evidence.ORG_PROCEDURE:
            status, gaps, failures, rows, states = evaluate_accounts(body, slot)
        else:
            status, gaps, failures, rows, states = evaluate(body, slot.get("scope"))
        if extra:
            gaps, status = gaps + extra, "INCOMPLETE"
        if body["procedure"] == evidence.ORG_PROCEDURE:
            report_accounts(body, status, gaps, failures, rows, verbose)
        else:
            print(status, len(rows), "groups,", len(failures), "exceptions")
            for gap in gaps:
                print("GAP", gap)
            for row in rows:
                print("EXCEPTION" if row in failures else "OBSERVED", row)
        print("STATES", " ".join(f"{k}={v}" for k, v in states.items()))
        print(log_integrity(policy, body))
        corroborate(body)
        if stored:
            print(
                "RETAINED",
                f"s3://{stored['bucket']}/{stored['key']}",
                "version",
                stored["version_id"],
                "- fetch by version id; list-object-versions must show only this"
                " version and no delete markers",
            )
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
    sidecar = Path(directory) / (nonce + SIDECAR)
    require(
        target.parent.is_dir() and not target.exists() and not sidecar.exists(),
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
    stored = receipt.pop("s3", None)
    require(receipt["body"]["nonce"] == nonce, "unexpected response")
    require(
        ("output" in receipt["body"]) == (stored is not None),
        "receipt bucket version missing from the response",
    )
    with target.open("xb") as out:
        out.write(evidence.encode(receipt))
    if stored is not None:
        require(
            f"s3://{stored['bucket']}/{stored['key']}" == receipt["body"]["output"]
            and stored.get("version_id"),
            "unexpected receipt location",
        )
        with sidecar.open("xb") as out:
            out.write(evidence.encode(stored))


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
