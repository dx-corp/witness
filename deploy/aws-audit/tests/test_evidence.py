import contextlib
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


class TestEvidence(unittest.TestCase):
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
            "slots": [self.slot],
        }
        self.context = SimpleNamespace(
            function_version="1", invoked_function_arn=ARN, aws_request_id="request"
        )
        self.rules = []
        self.vpcs = ["v1", "v2"]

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
