"""Reading the Proxy tab: solnlib's get_proxy_dict, and every way it fails, refuses.

No Splunk. The solnlib and splunklib used here are the copies the build
bundled (NEW_BUILD/lib: CI's untouched unpack of the shipped tarball, default
output/<app>/lib after a local ucc-gen build), so this runs the get_proxy_dict the add-on ships.
Only the conf transport is faked: solnlib.conf_manager.ConfManager is replaced
by a stub that answers or fails the way splunkd does (no such conf, no such
stanza, a password placeholder with no stored secret, an HTTP error, no
connection at all). get_proxy_dict turns each of these into its own
ConfManagerException or ConfStanzaNotExistException; the add-on must turn
every one into a refusal, never into "no proxy".

The input's helper (aws_health_helper.HealthInput) is what healthapi reads the
proxy through, so the refusals are driven through healthapi with boto3.client
recorded: a refusal must raise ProxySettingsError and build no client at all.
Each refusal has a positive control (same stub, readable settings, a client is
built) and a spy proves the read went through get_proxy_dict, so "no client"
cannot pass because the stub never answers or something else did the reading.
tests/test_proxy_fail_closed.py proves the decrypt failure end to end.
"""
from __future__ import annotations

import importlib
import os
import sys
import tempfile

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
BIN = os.path.abspath(os.path.join(ROOT, "package", "bin"))
APP = "TA-aws-health"
CONF = "ta_aws_health_settings"
REALM = f"__REST_CREDENTIAL__#{APP}#configs/conf-{CONF}"
INPUT_REALM = f"__REST_CREDENTIAL__#{APP}#data/inputs/aws_health"
LIB = os.path.join(os.path.abspath(os.environ.get("NEW_BUILD", os.path.join(ROOT, "output", APP))), "lib")
AS_SHIPPED = {"proxy_enabled": "", "proxy_type": "http", "proxy_url": "", "proxy_port": "",
              "proxy_username": "", "proxy_password": "", "proxy_rdns": ""}
FAILURES = ["connect", "conf", "stanza", "decrypt", "http"]
CAUSES = {"connect": "ConnectionRefusedError", "conf": "Config file", "stanza": "does not exist",
          "decrypt": "CredentialNotExistException", "http": "splunkd returned 503"}
METADATA = {"session_key": "the-session-key", "server_uri": "https://127.0.0.1:8089"}


class _World:
    failure = None
    stanza = None
    realms = []
    clients = []
    calls = []


@pytest.fixture(scope="module")
def mods():
    pytest.importorskip("boto3")
    if not os.path.isdir(os.path.join(LIB, "solnlib")):
        if os.environ.get("CI"):
            pytest.fail(f"no bundled solnlib at {LIB}: set NEW_BUILD to the unpacked package")
        pytest.skip(f"no bundled solnlib at {LIB} (build the add-on first)")
    home = tempfile.mkdtemp(prefix="splunk_home_")
    os.makedirs(os.path.join(home, "var", "log", "splunk"))
    os.environ.setdefault("SPLUNK_HOME", home)
    sys.dont_write_bytecode = True  # never leave .pyc in the build or under package/bin
    sys.path[:0] = [BIN, LIB]
    try:
        yield {name: importlib.import_module(name) for name in (
            "solnlib.conf_manager", "solnlib.credentials", "aws_proxy", "healthapi", "aws_health_helper")}
    finally:
        for p in (BIN, LIB):
            sys.path.remove(p)
        for name in ("aws_health_helper", "healthapi", "aws_proxy", "aws_endpoint", "botocore_socks"):
            sys.modules.pop(name, None)


@pytest.fixture(autouse=True)
def world(mods, monkeypatch):
    cm, creds = mods["solnlib.conf_manager"], mods["solnlib.credentials"]
    _World.failure, _World.stanza, _World.realms, _World.clients, _World.calls = None, dict(AS_SHIPPED), [], [], []

    class ConfFile:
        def get(self, name, only_current_app=False):
            if _World.failure == "stanza":
                raise cm.ConfStanzaNotExistException(f"Stanza: {name} does not exist in {CONF}.conf")
            if _World.failure == "decrypt":
                raise creds.CredentialNotExistException(f"Failed to get password of realm={REALM}, user={name}.")
            return dict(_World.stanza)

    class ConfManager:
        def __init__(self, session_key, app, realm=None, **kw):
            if _World.failure == "connect":
                raise ConnectionRefusedError(111, "Connection refused")
            _World.realms.append((session_key, app, realm))

        def get_conf(self, name, refresh=False):
            assert name == CONF, name
            if _World.failure == "conf":
                raise cm.ConfManagerException(f"Config file: {name} does not exist.")
            if _World.failure == "http":
                raise OSError("splunkd returned 503")
            return ConfFile()

    monkeypatch.setattr(cm, "ConfManager", ConfManager)
    real = cm.get_proxy_dict

    def spy(*args, **kwargs):
        _World.calls.append((args[1:], kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(cm, "get_proxy_dict", spy)

    healthapi = mods["healthapi"]

    def client(service, **kw):
        _World.clients.append(service)
        raise _Built(service)

    monkeypatch.setattr(healthapi.boto3, "client", client)
    yield _World


class _Built(Exception):
    """Stops healthapi once it asks for a client (so no network is needed)."""


def _helper(mods, **item):
    return mods["aws_health_helper"].HealthInput(
        "aws_health://unit", {"aws_access_key": "AKIAUNIT", "aws_secret_key": "plain-secret", **item}, METADATA)


@pytest.mark.parametrize("failure", FAILURES)
def test_unreadable_settings_refuse_before_any_client(mods, world, failure):
    world.failure = failure
    with pytest.raises(mods["aws_proxy"].ProxySettingsError) as e:
        mods["healthapi"].healthapi(_helper(mods))
    assert "cannot read the [proxy] stanza" in str(e.value)
    assert world.calls, "the settings were not read through get_proxy_dict"
    assert world.clients == [], f"an AWS client was asked for after a {failure} failure: {world.clients}"


@pytest.mark.parametrize("failure", FAILURES)
def test_read_failures_are_errors_not_no_proxy(mods, world, failure):
    world.failure = failure
    with pytest.raises(mods["aws_proxy"].ProxySettingsError) as e:
        _helper(mods).proxy_settings()
    # The underlying failure, which get_proxy_dict replaces with its own, is in the reason.
    assert CAUSES[failure] in str(e.value), str(e.value)


def test_enabled_but_unusable_refuses_before_any_client(mods, world):
    world.stanza = {**AS_SHIPPED, "proxy_enabled": "1", "proxy_port": "3128"}  # no host
    with pytest.raises(mods["aws_proxy"].ProxySettingsError) as e:
        mods["healthapi"].healthapi(_helper(mods))
    assert "no host" in str(e.value)
    assert world.clients == []


def test_never_configured_builds_the_client_direct(mods, world):
    # Positive control for the refusals above: the same stubs, readable settings.
    assert _helper(mods).proxy_settings() == AS_SHIPPED
    with pytest.raises(_Built):
        mods["healthapi"].healthapi(_helper(mods))
    assert world.clients == ["health"]


def test_reads_through_get_proxy_dict_with_the_settings_realm(mods, world):
    _helper(mods).proxy_settings()
    assert world.calls == [(("the-session-key", APP, CONF), {})], world.calls
    # The realm the Proxy tab's handler stores the password under, so it decrypts.
    assert world.realms == [("the-session-key", APP, REALM)], world.realms


def test_disabled_flag_and_eai_keys_dropped_enable_kept(mods, world):
    world.stanza = {**AS_SHIPPED, "proxy_enabled": "0", "disabled": "1", "eai:access": {"app": APP},
                    "eai:appName": APP, "eai:userName": "nobody"}
    assert _helper(mods).proxy_settings() == {**AS_SHIPPED, "proxy_enabled": "0"}


class _Creds:
    stored = {}
    asked = []

    def __init__(self, session_key, app, realm=None, **kw):
        self.where = (session_key, app, realm)

    def get_password(self, user):
        _Creds.asked.append((*self.where, user))
        if user not in _Creds.stored:
            from solnlib.credentials import CredentialNotExistException
            raise CredentialNotExistException(f"Failed to get password of realm={self.where[2]}, user={user}.")
        return _Creds.stored[user]


@pytest.mark.parametrize("placeholder", ["******", "********"])
def test_secret_key_is_read_from_the_inputs_realm(mods, monkeypatch, placeholder):
    # The UCC handler writes a placeholder in inputs.conf and the secret, as
    # JSON, under the input's name in this realm (current and older placeholder).
    monkeypatch.setattr(mods["aws_health_helper"], "CredentialManager", _Creds)
    _Creds.stored, _Creds.asked = {"unit": '{"aws_secret_key": "the-real-secret"}'}, []
    assert _helper(mods, aws_secret_key=placeholder).get_arg("aws_secret_key") == "the-real-secret"
    assert _Creds.asked == [("the-session-key", APP, INPUT_REALM, "unit")], _Creds.asked


def test_secret_key_that_cannot_be_read_stops_the_run(mods, monkeypatch):
    # Never the placeholder as a secret, and never boto3's default chain instead.
    monkeypatch.setattr(mods["aws_health_helper"], "CredentialManager", _Creds)
    _Creds.stored, _Creds.asked = {}, []
    with pytest.raises(mods["aws_health_helper"].InputSecretUnreadable):
        _helper(mods, aws_secret_key="********").get_arg("aws_secret_key")


def test_secret_key_in_clear_or_empty_is_taken_as_is(mods, monkeypatch):
    monkeypatch.setattr(mods["aws_health_helper"], "CredentialManager", _Creds)
    _Creds.stored, _Creds.asked = {}, []
    assert _helper(mods, aws_secret_key="typed-in-clear").get_arg("aws_secret_key") == "typed-in-clear"
    assert _helper(mods, aws_secret_key="").get_arg("aws_secret_key") is None
    assert _Creds.asked == []


def test_input_name_is_the_short_name(mods):
    # Checkpoint keys, event source and log lines all use it, as before.
    assert _helper(mods).get_arg("name") == "unit"
