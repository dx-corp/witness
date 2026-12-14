import contextlib
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import workpaper
from runner import evidence

ARN = "arn:aws:lambda:us-east-1:111111111111:function:test:1"
META = {"ResponseMetadata": {"RequestId": "receipt"}}


class TestPackage(unittest.TestCase):
    def test_all_entries_are_world_readable(self):
        with zipfile.ZipFile(io.BytesIO(workpaper.package())) as archive:
            entries = archive.infolist()
            self.assertTrue(entries)
            for entry in entries:
                archive.read(entry)
                mode = entry.external_attr >> 16
                self.assertEqual(
                    mode & 0o444,
                    0o444,
                    f"{entry.filename} is not world-readable: {oct(mode)}",
                )


class TestDeploymentVersioning(unittest.TestCase):
    def test_lambda_version_tracks_collector_role_and_code(self):
        root = Path(__file__).resolve().parents[1]
        template = (root / "template.yaml").read_text()
        collector = template.split("\n  Collector:\n", 1)[1].split(
            "\n  Version:\n", 1
        )[0]
        version = template.split("\n  Version:\n", 1)[1].split(
            "\nOutputs:\n", 1
        )[0]
        self.assertIn(
            "Description: !Sub 'Role=${CollectorRoleName}; SHA256=${CodeDigest}'",
            collector,
        )
        self.assertIn(
            "Description: !Sub 'Role=${CollectorRoleName}; SHA256=${CodeDigest}'",
            version,
        )
        self.assertIn("CodeSha256: !Ref CodeDigest", version)

    def test_replaced_lambda_versions_are_retained_for_audit(self):
        root = Path(__file__).resolve().parents[1]
        template = (root / "template.yaml").read_text()
        version = template.split("\n  Version:\n", 1)[1].split(
            "\nOutputs:\n", 1
        )[0]
        self.assertIn("UpdateReplacePolicy: Retain", version)

    def test_deploy_artifact_key_contains_package_digest(self):
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        self.assertIn('key="audit/$STACK/$digest/runner.zip"', readme)


class Events:
    """Stands in for botocore's event system."""

    def __init__(self):
        self.handlers = {}

    def register(self, name, handler):
        self.handlers.setdefault(name, []).append(handler)

    def emit(self, name, **kwargs):
        for handler in self.handlers.get(name, []):
            handler(**kwargs)


class Harness:
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.private = self.path / "test.key"
        self.public = self.path / "test.pem"
        subprocess.run(
            [
                "openssl",
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                self.private,
            ],
            check=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", self.private, "-pubout", "-out", self.public],
            check=True,
        )
        self.slot = {
            "nonce": "a" * 64,
            "from": "2026-01-01T00:00:00+00:00",
            "until": "2026-01-02T00:00:00+00:00",
            "scope": {"east": ["v1", "v2"]},
        }
        self.policy = {
            "account": "111111111111",
            "function": ARN,
            "key": "test",
            "organization_id": "o-example",
            "trail_logging_since": "2025-12-31T00:00:00+00:00",
            "slots": [self.slot],
        }
        self.conditional_put = True
        self.meta = SimpleNamespace(
            events=Events(),
            service_model=SimpleNamespace(operation_model=self.operation_model),
        )
        self.context = SimpleNamespace(
            function_version="1", invoked_function_arn=ARN, aws_request_id="request"
        )
        self.rules = []
        self.vpcs = ["v1", "v2"]

    def operation_model(self, name):
        members = {"Bucket": None, "Key": None, "Body": None}
        if self.conditional_put:
            members["IfNoneMatch"] = None
        return SimpleNamespace(input_shape=SimpleNamespace(members=members))

    def get_caller_identity(self):
        return {"Account": self.policy["account"]}

    def describe_regions(self, **kwargs):
        return dict(META, Regions=[{"RegionName": "east"}])

    def describe_vpcs(self, **kwargs):
        if "NextToken" not in kwargs:
            return dict(META, Vpcs=[], NextToken="next")
        return dict(META, Vpcs=[{"VpcId": v} for v in self.vpcs])

    def describe_security_groups(self, **kwargs):
        return dict(
            META,
            SecurityGroups=[
                {
                    "VpcId": v,
                    "GroupName": "default",
                    "GroupId": "sg-" + v,
                    "IpPermissions": [],
                    "IpPermissionsEgress": self.rules,
                }
                for v in self.vpcs
            ],
        )

    def sign(self, **kwargs):
        sig = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                self.private,
                "-pkeyopt",
                "digest:sha256",
            ],
            input=kwargs["Message"],
            check=True,
            capture_output=True,
        ).stdout
        return {"Signature": sig, "KeyId": kwargs["KeyId"]}

    def run_once(self):
        with patch.object(evidence, "now", return_value="2026-01-01T01:00:00+00:00"):
            return evidence.execute(
                {"nonce": self.slot["nonce"]},
                self.context,
                lambda *a, **kw: self,
                "test",
            )

    def review(self, receipt):
        (self.path / ("a" * 64 + ".json")).write_text(json.dumps(receipt))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = workpaper.review(self.policy, self.public, self.path)
        return status, output.getvalue()


class TestEvidence(Harness, unittest.TestCase):
    def test_replay_offline(self):
        receipt = self.run_once()
        self.assertEqual(self.review(receipt)[0], 0)
        self.assertEqual(len(receipt["body"]["observations"][0]["pages"]), 3)
        receipt["body"]["observations"][0]["groups"].pop()
        with self.assertRaisesRegex(ValueError, "invalid signature"):
            self.review(receipt)

    def test_valid_failure(self):
        self.rules = [{}]
        status, report = self.review(self.run_once())
        self.assertEqual(status, 1)
        self.assertIn("EXCEPTION east v2", report)

    def test_missing_vpc(self):
        self.vpcs.pop()
        self.assertIn("INCOMPLETE", self.review(self.run_once())[1])

    def test_denied(self):
        with patch.object(
            self, "describe_vpcs", side_effect=PermissionError("private")
        ):
            report = self.review(self.run_once())[1]
        self.assertIn("INCOMPLETE", report)
        self.assertNotIn("private", report)

    def test_loop(self):
        with patch.object(
            self, "describe_vpcs", return_value=dict(META, Vpcs=[], NextToken="x")
        ):
            self.assertIn("INCOMPLETE", self.review(self.run_once())[1])

    def test_missing_run(self):
        self.policy["slots"].append(dict(self.slot, nonce="b" * 64))
        self.assertIn("MISSING", self.review(self.run_once())[1])

    def test_challenge(self):
        receipt = self.run_once()
        with self.assertRaisesRegex(ValueError, "challenge"):
            workpaper.verify(
                receipt, self.policy, self.public, dict(self.slot, nonce="b" * 64)
            )

    def test_scope_pin(self):
        receipt = self.run_once()
        self.policy["function"] += "2"
        with self.assertRaisesRegex(ValueError, "function"):
            self.review(receipt)

    def test_code(self):
        receipt = self.run_once()
        with (
            patch.object(evidence, "source_hash", return_value="different"),
            self.assertRaisesRegex(ValueError, "unreviewed"),
        ):
            self.review(receipt)

    def test_unpublished(self):
        self.context.function_version = "$LATEST"
        with self.assertRaises(ValueError):
            self.run_once()

    def test_missing_default_group(self):
        with patch.object(
            self, "describe_security_groups", return_value=dict(META, SecurityGroups=[])
        ):
            self.assertIn("INCOMPLETE", self.review(self.run_once())[1])

    def test_region_difference(self):
        self.slot["scope"]["west"] = []
        self.assertIn("INCOMPLETE", self.review(self.run_once())[1])

    def test_expired_window(self):
        self.slot["until"] = self.slot["from"]
        with self.assertRaisesRegex(ValueError, "window"):
            self.review(self.run_once())

    def test_collect(self):
        import base64
        import hashlib
        from unittest.mock import Mock

        api = Mock()
        config = {
            "CodeSha256": base64.b64encode(
                hashlib.sha256(workpaper.package()).digest()
            ).decode(),
            "FunctionArn": ARN,
            "Version": "1",
            "Handler": "evidence.handler",
        }
        api.get_function_configuration.return_value = config
        api.invoke.return_value = {
            "ExecutedVersion": "1",
            "Payload": io.BytesIO(evidence.encode(self.run_once())),
        }
        with patch.dict(
            "sys.modules",
            {
                "boto3": SimpleNamespace(client=lambda *a, **kw: api),
                "botocore.config": SimpleNamespace(Config=Mock()),
            },
        ):
            workpaper.collect(self.policy, self.slot["nonce"], self.path)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    workpaper.review(self.policy, self.public, self.path), 0
                )
            with self.assertRaisesRegex(ValueError, "used challenge"):
                workpaper.collect(self.policy, self.slot["nonce"], self.path)
            (self.path / ("a" * 64 + ".json")).unlink()
            config["CodeSha256"] = "unapproved"
            with self.assertRaisesRegex(ValueError, "deployment"):
                workpaper.collect(self.policy, self.slot["nonce"], self.path)
            api.invoke.assert_called_once()


class AccessDenied(Exception):
    response = {"Error": {"Code": "AccessDeniedException", "Message": "private"}}


def account(ident, name, status="ACTIVE"):
    return {"Id": ident, "Name": name, "Status": status, "Email": name + "@example.com"}


class TestOrganizationsAccounts(Harness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.slot["procedure"] = "organizations_accounts"
        self.slot["scope"] = ["111111111111", "222222222222", "333333333333"]
        self.management = "111111111111"
        self.denied = False
        self.stored = []
        self.versions = []
        self.raw_bodies = []
        self.drop_raw = False
        # Three pages: two members, an empty page that still has a cursor, a last member.
        self.account_pages = [
            ([account("111111111111", "Management"), account("222222222222", "Production")], "t1"),
            ([], "t2"),
            ([account("333333333333", "Staging")], None),
        ]

    def describe_organization(self):
        return {"Organization": {"Id": "o-example", "MasterAccountId": self.management}}

    def list_accounts(self, **kwargs):
        if self.denied:
            raise AccessDenied("private")
        index = {None: 0, "t1": 1, "t2": 2}[kwargs.get("NextToken")]
        accounts, token = self.account_pages[index]
        page = {"Accounts": accounts}
        if token is not None:
            page["NextToken"] = token
        # The wire bytes differ from any canonical re-serialization.
        raw = json.dumps(page, indent=1).encode() + b"\n"
        self.raw_bodies.append(raw)
        page["ResponseMetadata"] = {"RequestId": f"accounts-{len(self.raw_bodies)}"}
        if not self.drop_raw:
            self.meta.events.emit(
                "after-call.organizations.ListAccounts",
                http_response=SimpleNamespace(content=raw),
                parsed=page,
                model=None,
                context={},
            )
        return page

    def put_object(self, **kwargs):
        self.stored.append(kwargs)
        return {"VersionId": "v-1", "ETag": "etag"}

    def list_object_versions(self, **kwargs):
        return {"Versions": self.versions}

    def run_once(self, output=None):
        with patch.object(evidence, "now", return_value="2026-01-01T01:00:00+00:00"):
            return evidence.execute(
                {"nonce": self.slot["nonce"], "procedure": "organizations_accounts"},
                self.context,
                lambda *a, **kw: self,
                "test",
                output,
            )

    def review(self, receipt, verbose=False):
        receipt = dict(receipt)
        stored = receipt.pop("s3", None)
        if stored is not None:
            (self.path / ("a" * 64 + ".s3.json")).write_text(json.dumps(stored))
        (self.path / ("a" * 64 + ".json")).write_text(json.dumps(receipt))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = workpaper.review(self.policy, self.public, self.path, verbose)
        return status, output.getvalue()

    def test_happy_path(self):
        receipt = self.run_once(output="evidence-bucket")
        body = receipt["body"]
        self.assertEqual(body["procedure"], "aws.organizations.accounts/v1")
        self.assertEqual(body["test"], {"id": "all_accounts_active", "result": "PASS", "failing": []})
        self.assertTrue(body["census"]["complete"])
        self.assertEqual([p["next_token"] for p in body["pages"]], [True, True, False])
        self.assertEqual(body["organization"]["caller_role"], "management")
        self.assertNotIn("Email", json.dumps(body["census"]))
        self.assertEqual(
            body["output"], "s3://evidence-bucket/receipts/organizations_accounts/" + "a" * 64 + ".json"
        )
        self.assertEqual(
            self.stored[0]["Body"], evidence.encode({k: receipt[k] for k in ("body", "signature")})
        )
        self.assertEqual(
            receipt["s3"],
            {
                "bucket": "evidence-bucket",
                "key": "receipts/organizations_accounts/" + "a" * 64 + ".json",
                "version_id": "v-1",
            },
        )
        self.assertEqual(self.stored[0]["IfNoneMatch"], "*")
        status, report = self.review(receipt)
        self.assertEqual(status, 0, report)
        self.assertIn("TEST all_accounts_active PASS - 3 accounts", report)
        self.assertIn("STATES enumeration=COMPLETE reconciliation=VERIFIED control=PASS"
            " population_assurance=ESTABLISHED", report)
        self.assertIn("RETAINED s3://evidence-bucket/receipts/organizations_accounts/", report)
        self.assertIn("version v-1", report)
        self.assertIn("ACCOUNT Production 222222222222 ACTIVE", report)
        self.assertNotIn(body["pages"][0]["response_body_sha256"], report)
        verbose = self.review(receipt, verbose=True)[1]
        self.assertIn(body["pages"][0]["response_body_sha256"], verbose)

    def test_suspended_account_fails_by_name(self):
        self.account_pages[2] = ([account("333333333333", "George", "SUSPENDED")], None)
        receipt = self.run_once()
        self.assertEqual(receipt["body"]["test"]["result"], "FAIL")
        self.assertEqual(
            receipt["body"]["test"]["failing"],
            [{"id": "333333333333", "name": "George", "status": "SUSPENDED"}],
        )
        status, report = self.review(receipt)
        self.assertEqual(status, 1)
        self.assertIn("EXCEPTION George 333333333333 SUSPENDED", report)

    def test_independent_inventory_difference(self):
        self.slot["scope"] = ["111111111111", "222222222222", "333333333333", "444444444444"]
        status, report = self.review(self.run_once())
        self.assertEqual(status, 1)
        self.assertIn("in independent inventory, not in census: 444444444444", report)

    def test_tampered_page_hash(self):
        receipt = self.run_once()
        receipt["body"]["pages"][1]["response_body_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "invalid signature"):
            self.review(receipt)

    def test_tampered_page_members(self):
        receipt = self.run_once()
        receipt["body"]["pages"][0]["accounts"].pop()
        with self.assertRaisesRegex(ValueError, "invalid signature"):
            self.review(receipt)

    def test_challenge_mismatch(self):
        receipt = self.run_once()
        with self.assertRaisesRegex(ValueError, "challenge mismatch"):
            workpaper.verify(receipt, self.policy, self.public, dict(self.slot, nonce="b" * 64))

    def test_wrong_procedure_slot(self):
        receipt = self.run_once()
        self.slot["procedure"] = "default_group"
        with self.assertRaisesRegex(ValueError, "unreviewed procedure"):
            self.review(receipt)

    def test_stale_collector_digest(self):
        with patch.object(evidence, "source_hash", return_value="0" * 64):
            receipt = self.run_once()
        with self.assertRaisesRegex(ValueError, "unreviewed procedure"):
            self.review(receipt)

    def test_repeated_cursor_is_incomplete(self):
        self.account_pages[1] = ([], "t1")
        receipt = self.run_once()
        census = receipt["body"]["census"]
        self.assertFalse(census["complete"])
        self.assertEqual(census["error"], "repeated cursor")
        self.assertEqual(receipt["body"]["test"]["result"], "INCOMPLETE")
        status, report = self.review(receipt)
        self.assertEqual(status, 1)
        self.assertIn("GAP census incomplete: repeated cursor", report)

    def test_member_account_is_a_gap(self):
        self.management = "999999999999"
        self.denied = True
        receipt = self.run_once()
        body = receipt["body"]
        self.assertEqual(body["organization"]["caller_role"], "member")
        self.assertEqual(body["test"]["result"], "INCOMPLETE")
        status, report = self.review(receipt)
        self.assertEqual(status, 1)
        self.assertIn("TEST all_accounts_active INCOMPLETE", report)
        self.assertIn("GAP caller is not the organization management account", report)
        self.assertNotIn("private", report)

    def test_delegated_administrator(self):
        self.management = "999999999999"
        receipt = self.run_once()
        self.assertEqual(receipt["body"]["organization"]["caller_role"], "delegated_administrator")
        self.assertEqual(self.review(receipt)[0], 0)

    def test_unknown_procedure(self):
        with self.assertRaisesRegex(ValueError, "known procedure"):
            evidence.execute(
                {"nonce": "a" * 64, "procedure": "anything"},
                self.context,
                lambda *a, **kw: self,
                "test",
            )

    def test_collect_sends_procedure(self):
        import base64
        import hashlib
        from unittest.mock import Mock

        api = Mock()
        api.get_function_configuration.return_value = {
            "CodeSha256": base64.b64encode(hashlib.sha256(workpaper.package()).digest()).decode(),
            "FunctionArn": ARN,
            "Version": "1",
            "Handler": "evidence.handler",
        }
        api.invoke.return_value = {
            "ExecutedVersion": "1",
            "Payload": io.BytesIO(evidence.encode(self.run_once())),
        }
        with patch.dict(
            "sys.modules",
            {
                "boto3": SimpleNamespace(client=lambda *a, **kw: api),
                "botocore.config": SimpleNamespace(Config=Mock()),
            },
        ):
            workpaper.collect(self.policy, self.slot["nonce"], self.path)
        sent = json.loads(api.invoke.call_args.kwargs["Payload"])
        self.assertEqual(sent, {"nonce": "a" * 64, "procedure": "organizations_accounts"})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(workpaper.review(self.policy, self.public, self.path), 0)

    # Finding 1 / review (a): no independent inventory never passes.
    def test_no_inventory_is_never_pass(self):
        receipt = self.run_once()
        for scope in (None, []):
            if scope is None:
                self.slot.pop("scope", None)
            else:
                self.slot["scope"] = scope
            status, report = self.review(receipt)
            self.assertEqual(status, 1, report)
            self.assertIn("TEST all_accounts_active INCOMPLETE", report)
            self.assertIn("GAP no independent inventory supplied", report)
            self.assertIn(
                "STATES enumeration=COMPLETE reconciliation=UNRECONCILED control=PASS"
                " population_assurance=NOT_ESTABLISHED",
                report,
            )

    # Finding 2: the Lambda's own invocation identity is signed.
    def test_body_carries_invocation(self):
        body = self.run_once()["body"]
        self.assertEqual(body["invoked_function_arn"], ARN)
        self.assertEqual(body["aws_request_id"], "request")
        report = self.review(self.run_once())[1]
        self.assertIn(
            "CORROBORATE Invoke data event with requestID request on the qualified version ARN "
            + ARN,
            report,
        )
        self.assertIn("UpdateFunctionCode*/UpdateFunctionConfiguration*/PublishVersion*", report)
        self.assertIn("NOT PROVEN BY SIGNATURE", report)

    def test_body_without_invocation_is_rejected(self):
        real = evidence.execute

        def legacy(*args, **kwargs):
            with patch.object(evidence, "encode", side_effect=strip_invocation):
                return real(*args, **kwargs)

        with patch.object(evidence, "execute", legacy):
            receipt = self.run_once()
        receipt["body"].pop("invoked_function_arn")
        receipt["body"].pop("aws_request_id")
        with self.assertRaisesRegex(ValueError, "invocation fields differ"):
            self.review(receipt)

    # Finding 3: CloudTrail must be logging before the window opens.
    def test_trail_start_not_checked(self):
        del self.policy["trail_logging_since"]
        status, report = self.review(self.run_once())
        self.assertEqual(status, 1)
        self.assertIn("GAP CloudTrail start not checked", report)

    def test_trail_started_after_window(self):
        self.policy["trail_logging_since"] = "2026-01-01T00:30:00+00:00"
        status, report = self.review(self.run_once())
        self.assertEqual(status, 1)
        self.assertIn("GAP CloudTrail logging began 2026-01-01T00:30:00+00:00", report)

    # Review (d): log integrity is never implied.
    def test_log_integrity_pending_unless_recorded(self):
        report = self.review(self.run_once())[1]
        self.assertIn("log integrity: pending until digest delivered", report)
        self.policy["log_validation"] = {"result": "valid", "through": "2026-01-01T03:00:00+00:00"}
        report = self.review(self.run_once())[1]
        self.assertIn("log integrity: validate-logs recorded valid through", report)

    # Review (b): the organization is pinned.
    def test_organization_pinned(self):
        receipt = self.run_once()
        self.policy["organization_id"] = "o-other"
        with self.assertRaisesRegex(ValueError, "unexpected organization"):
            self.review(receipt)
        del self.policy["organization_id"]
        with self.assertRaisesRegex(ValueError, "must pin organization_id"):
            self.review(receipt)

    # Finding 4: the page hash covers the raw HTTP response body.
    def test_page_hash_is_raw_body(self):
        pages = self.run_once()["body"]["pages"]
        self.assertEqual(
            [p["response_body_sha256"] for p in pages],
            [hashlib.sha256(raw).hexdigest() for raw in self.raw_bodies],
        )
        self.assertEqual([p["request"] for p in pages], ["accounts-1", "accounts-2", "accounts-3"])

    def test_missing_raw_body_is_incomplete(self):
        self.drop_raw = True
        receipt = self.run_once()
        self.assertEqual(receipt["body"]["census"]["error"], "raw response not captured")
        self.assertEqual(receipt["body"]["test"]["result"], "INCOMPLETE")
        self.assertEqual(self.review(receipt)[0], 1)

    # Finding 5: the retained object version is returned and recorded.
    def test_missing_version_sidecar_is_a_gap(self):
        receipt = self.run_once(output="evidence-bucket")
        receipt.pop("s3")
        status, report = self.review(receipt)
        self.assertEqual(status, 1)
        self.assertIn("GAP receipt bucket object version not recorded", report)

    def test_sidecar_must_match_signed_output(self):
        receipt = self.run_once(output="evidence-bucket")
        receipt["s3"] = dict(receipt["s3"], key="receipts/other.json")
        with self.assertRaisesRegex(ValueError, "sidecar differs"):
            self.review(receipt)

    def test_fallback_refuses_existing_receipt(self):
        self.conditional_put = False
        receipt = self.run_once(output="evidence-bucket")
        self.assertNotIn("IfNoneMatch", self.stored[0])
        self.assertEqual(receipt["s3"]["version_id"], "v-1")
        self.versions = [{"Key": receipt["s3"]["key"], "VersionId": "v-1"}]
        with self.assertRaisesRegex(ValueError, "receipt already exists"):
            self.run_once(output="evidence-bucket")

    def test_collect_writes_version_sidecar(self):
        import base64
        from unittest.mock import Mock

        api = Mock()
        api.get_function_configuration.return_value = {
            "CodeSha256": base64.b64encode(hashlib.sha256(workpaper.package()).digest()).decode(),
            "FunctionArn": ARN,
            "Version": "1",
            "Handler": "evidence.handler",
        }
        api.invoke.return_value = {
            "ExecutedVersion": "1",
            "Payload": io.BytesIO(evidence.encode(self.run_once(output="evidence-bucket"))),
        }
        with patch.dict(
            "sys.modules",
            {
                "boto3": SimpleNamespace(client=lambda *a, **kw: api),
                "botocore.config": SimpleNamespace(Config=Mock()),
            },
        ):
            workpaper.collect(self.policy, self.slot["nonce"], self.path)
        receipt = json.loads((self.path / ("a" * 64 + ".json")).read_text())
        self.assertNotIn("s3", receipt)
        sidecar = json.loads((self.path / ("a" * 64 + ".s3.json")).read_text())
        self.assertEqual(
            sidecar,
            {
                "bucket": "evidence-bucket",
                "key": "receipts/organizations_accounts/" + "a" * 64 + ".json",
                "version_id": "v-1",
            },
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(workpaper.review(self.policy, self.public, self.path), 0)
        self.assertIn("RETAINED", output.getvalue())

    # Finding 7: State is read first, Status is the fallback.
    def test_state_read_before_status(self):
        self.account_pages[2] = (
            [{"Id": "333333333333", "Name": "George", "State": "SUSPENDED", "Status": "ACTIVE"}],
            None,
        )
        receipt = self.run_once()
        self.assertEqual(
            receipt["body"]["test"]["failing"],
            [{"id": "333333333333", "name": "George", "status": "SUSPENDED"}],
        )
        status, report = self.review(receipt)
        self.assertEqual(status, 1)
        self.assertIn("EXCEPTION George 333333333333 SUSPENDED", report)

    def test_status_fallback_and_state_only(self):
        self.account_pages[0] = (
            [
                {"Id": "111111111111", "Name": "Management", "State": "ACTIVE"},
                {"Id": "222222222222", "Name": "Production", "Status": "ACTIVE"},
            ],
            "t1",
        )
        receipt = self.run_once()
        self.assertEqual(
            [m["status"] for m in receipt["body"]["census"]["members"]],
            ["ACTIVE", "ACTIVE", "ACTIVE"],
        )
        self.assertEqual(self.review(receipt)[0], 0)


def strip_invocation(obj):
    return json.dumps(
        {k: v for k, v in obj.items() if k not in ("invoked_function_arn", "aws_request_id")}
        if isinstance(obj, dict) and "procedure" in obj
        else obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()
