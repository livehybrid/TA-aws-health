"""
healthapi.authenticate, every credential combination, against the mock AWS.

Runs on the CI host with real boto3/botocore, pointed at docker/mock/mock_aws.py
(the same mock Splunk uses). No Splunk needed, so the two combinations that use
boto3's default credential chain (an instance profile in production) can be
driven here with AWS_ACCESS_KEY_ID in the environment, which a Splunk modular
input would never see.

The assertions read the mock's request log: which key id signed each call,
for which signing service, with which session token, and which temporary
credentials each AssumeRole issued. The collector consults none of that, so a
client built from the wrong credentials cannot agree with the test by accident.
The mock also refuses a temporary key id that arrives without its own session
token.

Each case uses its own key ids and role name and filters the shared log by
them, so nothing here depends on the log being empty.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import urllib.request
import uuid

import pytest

boto3 = pytest.importorskip("boto3")

MOCK_URL = os.environ.get("MOCK_AWS_URL", "http://127.0.0.1:8080").rstrip("/")
BIN = os.path.join(os.path.dirname(__file__), os.pardir, "package", "bin")


def _mock(path):
    with urllib.request.urlopen(MOCK_URL + path, timeout=30) as r:
        return json.loads(r.read())


@pytest.fixture(scope="module")
def healthapi_module():
    try:
        _mock("/_mock/health")
    except Exception as exc:  # pragma: no cover - harness problem, not a test result
        pytest.fail(f"mock AWS not reachable at {MOCK_URL}: {exc}")
    home = tempfile.mkdtemp(prefix="splunk_home_")
    os.makedirs(os.path.join(home, "var", "log", "splunk"))
    os.environ.setdefault("SPLUNK_HOME", home)
    sys.dont_write_bytecode = True  # never leave .pyc under package/bin
    sys.path.insert(0, os.path.abspath(BIN))
    import healthapi
    healthapi.endpoint_url = lambda service: MOCK_URL
    return healthapi


class FakeHelper:
    """The input helper healthapi takes (aws_health_helper.HealthInput), with
    the Proxy tab's Enable unticked (healthapi refuses to call AWS when it
    cannot read the settings)."""

    def __init__(self, **args):
        self.args = {"name": "auth_combinations", **args}

    def get_arg(self, name):
        return self.args.get(name)

    def proxy_settings(self):
        return {"proxy_enabled": "0", "proxy_url": "", "proxy_port": "", "proxy_type": "http"}

    def get_global_setting(self, name):
        return None


@pytest.fixture()
def env(monkeypatch):
    """A clean default chain: nothing from the host, no instance metadata."""
    for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
                "AWS_DEFAULT_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent/aws-config")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/aws-credentials")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    # boto3's default session caches the credentials it first resolved; each
    # modular input run is a new process, so give each case a new session too.
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    return monkeypatch


def _key(tag):
    # 20 chars like a real AKIA id, unique per case so the log can be filtered.
    return ("AKIA" + tag.upper() + uuid.uuid4().hex.upper())[:20]


def _role(tag):
    return f"arn:aws:iam::111111111111:role/mock-{tag}-{uuid.uuid4().hex[:8]}"


def _run(healthapi_module, helper):
    """Authenticate, then make one Health call through the returned client."""
    api = healthapi_module.healthapi(helper)
    api.get_org_events({})
    return _mock("/_mock/requests")


def _health_calls(log, key):
    return [r for r in log if r["service"] == "AWSHealth_20160804" and r["access_key_id"] == key]


def _assume_calls(log, role):
    return [r for r in log if r["operation"] == "AssumeRole" and r["params"].get("RoleArn") == role]


def test_access_keys_only_sign_health_directly(healthapi_module, env):
    key = _key("keys")
    log = _run(healthapi_module, FakeHelper(aws_access_key=key, aws_secret_key="mock-secret"))
    calls = _health_calls(log, key)
    assert calls, f"no Health call signed with the input's key {key}"
    assert all(c["signing_service"] == "health" and not c.get("error") for c in calls), calls
    # The mock verifies the signature: signed with the input's secret, not just its key id.
    assert all(c.get("signed_with") == "mock-secret" for c in calls), [c.get("signed_with") for c in calls]
    assert not [r for r in log if r["service"] == "sts" and r["access_key_id"] == key], "unexpected STS call"


def test_mock_signature_check_tells_secrets_apart(healthapi_module, env):
    # Positive and negative control for `signed_with`: the same key id with a
    # secret the mock does not know must not verify.
    key = _key("sig")
    log = _run(healthapi_module, FakeHelper(aws_access_key=key, aws_secret_key="not-a-mock-secret"))
    calls = _health_calls(log, key)
    assert calls and all(c.get("signed_with") is None for c in calls), [c.get("signed_with") for c in calls]


def test_access_keys_and_role_assume_through_sts(healthapi_module, env):
    key, role = _key("kr"), _role("kr")
    log = _run(healthapi_module, FakeHelper(aws_access_key=key, aws_secret_key="mock-secret", role_arn=role))
    assumes = _assume_calls(log, role)
    assert len(assumes) == 1, f"AssumeRole calls for {role}: {assumes}"
    a = assumes[0]
    assert a["access_key_id"] == key and a["signing_service"] == "sts" and not a.get("error"), a
    issued = a["issued"]
    calls = _health_calls(log, issued["AccessKeyId"])
    assert calls, "no Health call signed with the role's temporary key"
    assert all(c["session_token"] == issued["SessionToken"] and not c.get("error") for c in calls), calls
    assert not _health_calls(log, key), "a Health call was signed with the base keys, not the role"


def test_role_with_default_credentials(healthapi_module, env):
    key, role = _key("dr"), _role("dr")
    env.setenv("AWS_ACCESS_KEY_ID", key)
    env.setenv("AWS_SECRET_ACCESS_KEY", "mock-default-secret")
    log = _run(healthapi_module, FakeHelper(role_arn=role))
    assumes = _assume_calls(log, role)
    assert len(assumes) == 1 and assumes[0]["access_key_id"] == key, assumes
    issued = assumes[0]["issued"]
    calls = _health_calls(log, issued["AccessKeyId"])
    assert calls and all(c["session_token"] == issued["SessionToken"] for c in calls), calls
    assert not _health_calls(log, key), "Health was called with the default credentials, not the role"


def test_neither_keys_nor_role_uses_default_credentials(healthapi_module, env):
    key = _key("dc")
    env.setenv("AWS_ACCESS_KEY_ID", key)
    env.setenv("AWS_SECRET_ACCESS_KEY", "mock-default-secret")
    log = _run(healthapi_module, FakeHelper())
    calls = _health_calls(log, key)
    assert calls, "no Health call signed with the default-chain key"
    assert all(c["signing_service"] == "health" and not c.get("error") for c in calls), calls
    assert not [r for r in log if r["service"] == "sts" and r["access_key_id"] == key], "unexpected STS call"


def test_denied_role_raises_and_never_falls_back(healthapi_module, env):
    key = _key("dn")
    role = f"arn:aws:iam::111111111111:role/mock-denied-{uuid.uuid4().hex[:8]}"
    with pytest.raises(Exception) as info:
        _run(healthapi_module, FakeHelper(aws_access_key=key, aws_secret_key="mock-secret", role_arn=role))
    assert role in str(info.value), info.value
    log = _mock("/_mock/requests")
    assumes = _assume_calls(log, role)
    assert assumes and assumes[0].get("error") == "AccessDenied", assumes
    assert not _health_calls(log, key), "fell back to the base keys after AssumeRole failed"
