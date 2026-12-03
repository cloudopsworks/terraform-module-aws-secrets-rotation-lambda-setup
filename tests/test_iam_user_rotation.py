"""Offline tests for the IAM user access key rotation Lambda."""

import importlib.util
import json
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "lambda_code/iam_user/single/lambda_function.py"
sys.modules.setdefault("boto3", types.SimpleNamespace(client=lambda *args, **kwargs: None))
spec = importlib.util.spec_from_file_location("iam_user_rotation", SOURCE)
rotation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rotation)

ARN = "arn:aws:secretsmanager:us-east-1:111122223333:secret:/platform/test/staging/iam-user/svc-AbCdEf"
TOKEN = "token-123456789"
OLD_SECRET = "o" * 40
NEW_SECRET = "n" * 40


class NotFound(Exception):
    pass


class ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeSecrets:
    exceptions = types.SimpleNamespace(ResourceNotFoundException=NotFound)

    def __init__(self, current, name="/platform/test/staging/iam-user/svc"):
        self.values = {"v-current": current}
        self.stages = {"v-current": ["AWSCURRENT"], TOKEN: ["AWSPENDING"]}
        self.name = name
        self.fail_put = False
        self.put_lands_then_fails = False

    def describe_secret(self, SecretId):
        return {"Name": self.name, "RotationEnabled": True, "VersionIdsToStages": {k: list(v) for k, v in self.stages.items()}}

    def list_secret_version_ids(self, SecretId, IncludeDeprecated, NextToken=None):
        return {"Versions": [{"VersionId": v} for v in self.values]}

    def get_secret_value(self, SecretId, VersionStage=None, VersionId=None):
        version = VersionId or next((v for v, s in self.stages.items() if VersionStage in s), None)
        if version not in self.values or (VersionStage and VersionStage not in self.stages.get(version, [])):
            raise NotFound()
        return {"SecretString": json.dumps(self.values[version]), "VersionId": version}

    def put_secret_value(self, SecretId, ClientRequestToken, SecretString, VersionStages):
        if self.fail_put:
            raise RuntimeError("put failed")
        self.values[ClientRequestToken] = json.loads(SecretString)
        if self.put_lands_then_fails:
            raise RuntimeError("read timeout after write")
        self.stages[ClientRequestToken] = list(VersionStages)

    def update_secret_version_stage(self, SecretId, VersionStage, MoveToVersionId, RemoveFromVersionId):
        assert VersionStage == "AWSCURRENT"
        self.stages[RemoveFromVersionId] = [s for s in self.stages[RemoveFromVersionId] if s != "AWSCURRENT"] + ["AWSPREVIOUS"]
        for version, stages in self.stages.items():
            if version != RemoveFromVersionId and "AWSPREVIOUS" in stages:
                stages.remove("AWSPREVIOUS")
        self.stages[MoveToVersionId] = [s for s in self.stages[MoveToVersionId] if s != "AWSPENDING"] + ["AWSCURRENT"]


class FakeIAM:
    def __init__(self, keys):
        self.keys = {k["AccessKeyId"]: dict(k) for k in keys}
        self.deleted = []
        self.counter = 0

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": [dict(k) for k in self.keys.values()]}

    def create_access_key(self, UserName):
        if len(self.keys) >= 2:
            raise RuntimeError("LimitExceeded")
        self.counter += 1
        key_id = "AKIANEW%013d" % self.counter
        self.keys[key_id] = {"AccessKeyId": key_id, "Status": "Active", "CreateDate": "2026-12-03"}
        return {"AccessKey": {"AccessKeyId": key_id, "SecretAccessKey": NEW_SECRET}}

    def delete_access_key(self, UserName, AccessKeyId):
        self.deleted.append(AccessKeyId)
        self.keys.pop(AccessKeyId)

    def update_access_key(self, UserName, AccessKeyId, Status):
        self.keys[AccessKeyId]["Status"] = Status


class FakeSTS:
    def __init__(self, arn="arn:aws:iam::111122223333:user/service/svc", failures=0):
        self.arn = arn
        self.failures = failures

    def get_caller_identity(self):
        if self.failures:
            self.failures -= 1
            raise ClientError("InvalidClientTokenId")
        return {"Arn": self.arn}


def current_secret(**overrides):
    value = {"user_name": "svc", "access_key_id": "AKIAOLD0000000000001", "access_key_secret": OLD_SECRET,
             "ses_smtp_password": "x", "pgp": "no"}
    value.update(overrides)
    return value


def run_step(step, secrets, iam, sts=None):
    clients = {"secretsmanager": secrets, "iam": iam, "sts_factory": lambda key_id, secret: sts or FakeSTS()}
    rotation.rotate_secret({"SecretId": ARN, "ClientRequestToken": TOKEN, "Step": step}, None, clients)


@patch.dict(os.environ, {"AWS_REGION": "us-east-1", "TEST_DELAY_SECONDS": "0"})
class IamUserRotationTest(unittest.TestCase):
    def test_full_rotation_deactivates_previous_key(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active", "CreateDate": "2026-01-01"}])
        for step in ("createSecret", "setSecret", "testSecret", "finishSecret"):
            run_step(step, secrets, iam)
        pending = secrets.values[TOKEN]
        self.assertEqual(pending["user_name"], "svc")
        self.assertEqual(pending["access_key_secret"], NEW_SECRET)
        self.assertEqual(pending["pgp"], "no")
        self.assertIn("AWSCURRENT", secrets.stages[TOKEN])
        self.assertEqual(iam.keys["AKIAOLD0000000000001"]["Status"], "Inactive")

    def test_bootstrap_secret_creates_first_key(self):
        secrets = FakeSecrets(current_secret(access_key_id=None, access_key_secret=None))
        iam = FakeIAM([])
        for step in ("createSecret", "testSecret", "finishSecret"):
            run_step(step, secrets, iam)
        self.assertEqual(len(iam.keys), 1)
        self.assertEqual(secrets.values[TOKEN]["access_key_id"], next(iter(iam.keys)))

    def test_create_deletes_inactive_key_recorded_in_history(self):
        secrets = FakeSecrets(current_secret())
        secrets.values["v-deprecated"] = current_secret(access_key_id="AKIALEFTOVER00000001")
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"},
                       {"AccessKeyId": "AKIALEFTOVER00000001", "Status": "Inactive"}])
        run_step("createSecret", secrets, iam)
        self.assertEqual(iam.deleted, ["AKIALEFTOVER00000001"])
        self.assertIn("AKIAOLD0000000000001", iam.keys)

    def test_create_refuses_to_delete_unowned_inactive_key(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"},
                       {"AccessKeyId": "AKIAFORENSIC00000001", "Status": "Inactive"}])
        with self.assertRaises(ValueError):
            run_step("createSecret", secrets, iam)
        self.assertEqual(iam.deleted, [])

    def test_create_recovers_abandoned_pending_key(self):
        secrets = FakeSecrets(current_secret())
        secrets.values["v-abandoned"] = current_secret(access_key_id="AKIAABANDONED0000001")
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"},
                       {"AccessKeyId": "AKIAABANDONED0000001", "Status": "Active"}])
        run_step("createSecret", secrets, iam)
        self.assertEqual(iam.deleted, ["AKIAABANDONED0000001"])

    def test_secret_name_selects_user_not_value(self):
        secrets = FakeSecrets(current_secret(user_name="admin"))
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        with self.assertRaises(ValueError):
            run_step("createSecret", secrets, iam)
        self.assertEqual(len(iam.keys), 1)

    def test_rejects_secret_not_named_for_a_user(self):
        for name in ("/platform/test/staging/iam-user/console-password/svc", "app/svc", "/x/iam-user/"):
            secrets = FakeSecrets(current_secret(), name=name)
            with self.assertRaises(ValueError):
                run_step("createSecret", secrets, FakeIAM([]))

    def test_create_refuses_to_delete_unmanaged_active_key(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"},
                       {"AccessKeyId": "AKIAHUMAN00000000001", "Status": "Active"}])
        with self.assertRaises(ValueError):
            run_step("createSecret", secrets, iam)
        self.assertEqual(iam.deleted, [])

    def test_create_deletes_active_previous_key_when_kept(self):
        secrets = FakeSecrets(current_secret())
        secrets.values["v-prev"] = current_secret(access_key_id="AKIAPREV000000000001")
        secrets.stages["v-prev"] = ["AWSPREVIOUS"]
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"},
                       {"AccessKeyId": "AKIAPREV000000000001", "Status": "Active"}])
        run_step("createSecret", secrets, iam)
        self.assertEqual(iam.deleted, ["AKIAPREV000000000001"])

    def test_create_is_idempotent(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        run_step("createSecret", secrets, iam)
        run_step("createSecret", secrets, iam)
        self.assertEqual(len(iam.keys), 2)

    def test_create_keeps_key_when_put_landed_despite_error(self):
        secrets = FakeSecrets(current_secret())
        secrets.put_lands_then_fails = True
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        with self.assertRaises(RuntimeError):
            run_step("createSecret", secrets, iam)
        self.assertEqual(len(iam.keys), 2)
        self.assertEqual(iam.deleted, [])

    def test_create_removes_orphan_key_when_put_fails(self):
        secrets = FakeSecrets(current_secret())
        secrets.fail_put = True
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        with self.assertRaises(RuntimeError):
            run_step("createSecret", secrets, iam)
        self.assertEqual(list(iam.keys), ["AKIAOLD0000000000001"])

    def test_test_secret_waits_for_propagation(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        run_step("createSecret", secrets, iam)
        run_step("testSecret", secrets, iam, FakeSTS(failures=3))

    def test_test_secret_rejects_other_principal(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        run_step("createSecret", secrets, iam)
        with self.assertRaises(ValueError):
            run_step("testSecret", secrets, iam, FakeSTS(arn="arn:aws:iam::111122223333:user/service/other"))

    def test_finish_delete_action(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        with patch.dict(os.environ, {"PREVIOUS_KEY_ACTION": "delete"}):
            for step in ("createSecret", "testSecret", "finishSecret"):
                run_step(step, secrets, iam)
        self.assertEqual(iam.deleted, ["AKIAOLD0000000000001"])

    def test_finish_keep_action(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        with patch.dict(os.environ, {"PREVIOUS_KEY_ACTION": "keep"}):
            for step in ("createSecret", "testSecret", "finishSecret"):
                run_step(step, secrets, iam)
        self.assertEqual(iam.keys["AKIAOLD0000000000001"]["Status"], "Active")

    def test_finish_retry_after_promotion_still_deactivates(self):
        secrets = FakeSecrets(current_secret())
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        for step in ("createSecret", "testSecret"):
            run_step(step, secrets, iam)
        secrets.update_secret_version_stage(ARN, "AWSCURRENT", TOKEN, "v-current")
        run_step("finishSecret", secrets, iam)
        self.assertEqual(iam.keys["AKIAOLD0000000000001"]["Status"], "Inactive")

    def test_user_taken_from_name_when_value_has_no_user_name(self):
        secrets = FakeSecrets(current_secret(user_name=None))
        iam = FakeIAM([{"AccessKeyId": "AKIAOLD0000000000001", "Status": "Active"}])
        run_step("createSecret", secrets, iam)
        self.assertEqual(secrets.values[TOKEN]["user_name"], "svc")

    def test_invalid_previous_key_action(self):
        with patch.dict(os.environ, {"PREVIOUS_KEY_ACTION": "purge"}):
            with self.assertRaises(ValueError):
                run_step("createSecret", FakeSecrets(current_secret()), FakeIAM([]))

    def test_ses_smtp_password_follows_aws_algorithm(self):
        # Independent transcription of the SES developer guide script (smtp_credentials_generate.py).
        import base64, hashlib, hmac
        def sign(key, msg):
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()
        secret, region = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "eu-west-1"
        signature = sign(("AWS4" + secret).encode("utf-8"), "11111111")
        signature = sign(signature, region)
        signature = sign(signature, "ses")
        signature = sign(signature, "aws4_request")
        signature = sign(signature, "SendRawEmail")
        expected = base64.b64encode(bytes([0x04]) + signature).decode("utf-8")
        actual = rotation.ses_smtp_password(secret, region)
        self.assertEqual(actual, expected)
        self.assertEqual(len(base64.b64decode(actual)), 33)
        self.assertNotEqual(actual, rotation.ses_smtp_password(secret, "us-east-1"))

    def test_scrub_masks_secret_keys(self):
        self.assertNotIn(NEW_SECRET, rotation.scrub("value %s here" % NEW_SECRET))


if __name__ == "__main__":
    unittest.main()
