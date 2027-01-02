"""
The SOCKS types on the Proxy tab carry the collector's AWS calls through a real
SOCKS server.

botocore has no SOCKS support; package/bin/botocore_socks.py gives each client
urllib3's SOCKS proxy manager. docker-compose.yml runs Dante (docker/socks)
beside Splunk and the mock AWS with three listeners: 1080 SOCKS5, 1081 SOCKS5
with user name and password, 1082 SOCKS4. Each accepts only its own protocol
version, so getting through one proves which version the collector spoke.

Phases, one after the other (the proxy and the endpoint override are global):
  socks5_https        socks5 on 1080, https endpoint (as real AWS)
  socks5h_https_auth  socks5 with "Remote DNS resolution", 1081 with user and
                      password, and a role so STS AssumeRole goes through too.
                      The endpoint is https://mockaws-socks-only:8443, a name
                      only the SOCKS container can resolve: Splunk cannot, so
                      this works only if the proxy did the lookup (socks5h).
  socks4_http         socks4 on 1082, http endpoint
  wrong_password      socks5 on 1081 with a bad password: nothing may reach
                      the mock, by the proxy or around it.

What a call did is read from two places the collector never consults: Dante's
own log (`docker logs`, SOCKSLOG lines: listener, client, destination, user)
and the address the mock recorded each call arriving from.

Dante 1.4.3 has no SOCKS4a, so socks4 with remote DNS (socks4a) is proved by
tests/test_botocore_socks.py against a local server instead.
"""
from __future__ import annotations

import os
import re
import subprocess
import time

import pytest

from conftest import CONTAINER, docker_exec
from test_proxy import HANDLER, INPUTS, ROLE, SETTINGS, _calls, _endpoint, _ip, _mock, _wait

SOCKS_CONTAINER = os.environ.get("SOCKS_CONTAINER", "ta_aws_health_socks")
MOCK_CONTAINER = os.environ.get("MOCK_CONTAINER", "ta_aws_health_mockaws")
SOCKS_HOST = "socks"
OPEN5, AUTH5, OPEN4 = "1080", "1081", "1082"
LISTENER = {OPEN5: "open5", AUTH5: "auth5", OPEN4: "open4"}
# Matches docker/socks/Dockerfile. '@' and ':' must survive the proxy URL.
SOCKS_USER, SOCKS_PASSWORD = "e2euser", "e2e-p@ss:word"
SOCKS_ONLY = "mockaws-socks-only"


def _socks(ptype, port, rdns=False, user="", password=""):
    return {"proxy_enabled": "1", "proxy_type": ptype, "proxy_url": SOCKS_HOST, "proxy_port": port,
            "proxy_username": user, "proxy_password": password, "proxy_rdns": "1" if rdns else "0"}


# name -> (endpoint, proxy settings, access key, role, mock port, tls)
PHASES = {
    "socks5_https": ("https://mockaws:8443", _socks("socks5", OPEN5), "AKIASOCKS5TLSOPEN01", "", 8443, True),
    "socks5h_https_auth": (f"https://{SOCKS_ONLY}:8443",
                           _socks("socks5", AUTH5, True, SOCKS_USER, SOCKS_PASSWORD),
                           "AKIASOCKS5HTLSAUTH1", ROLE, 8443, True),
    "socks4_http": ("http://mockaws:8080", _socks("socks4", OPEN4), "AKIASOCKS4HTTPOPEN1", "", 8080, False),
    "wrong_password": ("https://mockaws:8443", _socks("socks5", AUTH5, False, SOCKS_USER, "not-the-password"),
                       "AKIASOCKSBADPASSWD1", "", 8443, True),
}

# Dante: "pass(1): tcp/connect [: [username%USER@]CLIENT.PORT INTERNAL.PORT -> EXTERNAL.PORT DEST.PORT"
_LINE = re.compile(r"^SOCKSLOG listener=(?P<listener>\S+) .*?: info: (?P<verdict>pass|block)\(\d+\): "
                   r"tcp/connect \[: (?:\S+?%(?P<user>[^@\s]+)@)?(?P<client>\d+\.\d+\.\d+\.\d+)\.\d+ "
                   r"\S+ -> \S+ (?P<dest>\d+\.\d+\.\d+\.\d+)\.(?P<dport>\d+)")


def socks_log():
    """(parsed session-start lines, every SOCKSLOG line) from Dante, in order."""
    out = subprocess.run(["docker", "logs", SOCKS_CONTAINER], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, f"docker logs {SOCKS_CONTAINER}: {out.stderr[-300:]}"
    raw = [ln for ln in (out.stdout + "\n" + out.stderr).splitlines() if ln.startswith("SOCKSLOG ")]
    rows = [m.groupdict() for m in map(_LINE.match, raw) if m]
    return rows, raw


def _through_socks(url, proxy, user=None):
    """curl from the Splunk container through the SOCKS server; the HTTP code ('000' = failed)."""
    cmd = ["curl", "-s", "-k", "-m", "20", "-o", "/dev/null", "-w", "%{http_code}", "-x", proxy]
    if user:
        cmd += ["-U", user]
    rc, out, err = docker_exec(*cmd, url, timeout=60)
    return out.strip() or "000"


def _run_phase(splunk, name):
    endpoint, proxy, key, role, _, _ = PHASES[name]
    index = f"aws_sx_{name}"
    st, body = splunk.request("POST", "/services/data/indexes", data={"name": index})
    assert st in (200, 201, 409), f"create index {index} -> {st}: {body[:300]}"
    _endpoint(splunk, endpoint)
    st, body = splunk.request("POST", SETTINGS, data=proxy, params={"output_mode": "json"})
    assert st == 200, f"save Proxy tab -> {st}: {body[:400]}"
    rows_from, raw_from = (len(x) for x in socks_log())
    input_name = f"sx_{name}"
    data = {"name": input_name, "interval": "3600", "index": index, "aws_access_key": key,
            "aws_secret_key": "mock-secret-not-real", "start_days_ago": "1"}
    if role:
        data["role_arn"] = role
    st, body = splunk.request("POST", HANDLER, data=data)
    assert st in (200, 201), f"create {input_name} -> {st}: {body[:400]}"
    try:
        st, body = splunk.request("POST", f"{INPUTS}/{input_name}/enable")
        assert st == 200, f"enable {input_name} -> {st}: {body[:300]}"
        if name == "wrong_password":
            # Wait for the collector to try the proxy, then give a direct call
            # time to land if one were going to.
            _wait(lambda: len(socks_log()[1]) > raw_from, 180, 5)
            time.sleep(30)
            events = splunk.search(f"search index={index} earliest=0 | head 5", earliest="0", count=5)
        else:
            events = _wait(lambda: splunk.search(f"search index={index} earliest=0 | head 5",
                                                 earliest="0", count=5), 180, 10)
            time.sleep(5)
    finally:
        splunk.request("POST", f"{INPUTS}/{input_name}/disable")
        splunk.request("DELETE", f"{HANDLER}/{input_name}")
    rows, raw = socks_log()
    return {"events": events, "socks": rows[rows_from:], "raw": raw[raw_from:],
            "calls": _calls(_mock("/_mock/requests"), key), "endpoint": endpoint}


@pytest.fixture(scope="module")
def phases(splunk):
    ips = {"socks": _ip(SOCKS_CONTAINER), "splunk": _ip(CONTAINER), "mock": _ip(MOCK_CONTAINER)}
    try:
        yield {"ips": ips, **{name: _run_phase(splunk, name) for name in PHASES}}
    finally:
        splunk.request("POST", SETTINGS, params={"output_mode": "json"},
                       data={"proxy_enabled": "0", "proxy_type": "http", "proxy_url": "", "proxy_port": "",
                             "proxy_username": "", "proxy_password": "", "proxy_rdns": "0"})
        for stanza in ("health", "sts"):
            splunk.request("DELETE", f"/servicesNS/nobody/TA-aws-health/configs/conf-ta_aws_health_endpoints/{stanza}")


def _diag(phase, splunk=None):
    calls = [(r.get("operation"), r.get("client"), "tls" if r.get("tls") else "plain", r.get("error"))
             for r in phase["calls"][:10]]
    text = (f"\nendpoint {phase['endpoint']}\nSOCKS log in this phase ({len(phase['raw'])} lines, last 15):\n"
            + "\n".join("  " + ln[:260] for ln in phase["raw"][-15:])
            + f"\nmock calls for this key (op, client, tls, error): {calls}")
    if splunk is not None:
        hits = splunk.search("search index=_internal earliest=-20m source=*ta_aws_health* | head 15 | table _raw",
                             earliest="-20m", count=15)
        text += "\ncollector log:\n" + "\n".join("  " + h.get("_raw", "")[:300] for h in hits)
    return text


@pytest.mark.parametrize("name", ["socks5_https", "socks5h_https_auth", "socks4_http"])
def test_calls_go_through_the_socks_proxy(phases, splunk, name):
    endpoint, proxy, _, _, mock_port, tls = PHASES[name]
    p, ips = phases[name], phases["ips"]
    port = proxy["proxy_port"]
    assert p["events"], f"phase {name} indexed nothing" + _diag(p, splunk)
    assert p["calls"], "the mock received no call signed with this phase's key" + _diag(p, splunk)
    want_user = SOCKS_USER if proxy["proxy_username"] else None
    relayed = [r for r in p["socks"] if r["verdict"] == "pass" and r["listener"] == LISTENER[port]
               and r["client"] == ips["splunk"] and r["dest"] == ips["mock"] and r["dport"] == str(mock_port)
               and r["user"] == want_user]
    assert relayed, (f"no session from Splunk {ips['splunk']} to the mock {ips['mock']}:{mock_port} on the "
                     f"{LISTENER[port]} listener as {want_user}" + _diag(p, splunk))
    direct = [r for r in p["calls"] if r.get("client") != ips["socks"] or bool(r.get("tls")) != tls]
    assert not direct, (f"{len(direct)} of {len(p['calls'])} calls did not come from the SOCKS server "
                        f"{ips['socks']} (tls={tls})" + _diag(p))


def test_assume_role_goes_through_the_socks_proxy_too(phases):
    p = phases["socks5h_https_auth"]
    assumes = [r for r in p["calls"] if r.get("operation") == "AssumeRole"]
    signed = [r for r in p["calls"] if r.get("operation") not in (None, "AssumeRole")]
    assert assumes and signed, f"expected AssumeRole and calls with its credentials, got {p['calls']}" + _diag(p)
    direct = [r for r in assumes if r.get("client") != phases["ips"]["socks"] or not r.get("tls")]
    assert not direct, f"STS AssumeRole did not go through the SOCKS server: {direct}" + _diag(p)


def test_a_refused_socks_proxy_is_not_bypassed(phases, splunk):
    p = phases["wrong_password"]
    assert p["raw"], "the collector never contacted the SOCKS server, so this proves nothing" + _diag(p, splunk)
    assert not p["calls"] and not p["events"], (
        f"with the proxy refusing it, {len(p['calls'])} calls still reached the mock" + _diag(p, splunk))


def test_remote_dns_name_is_only_resolvable_by_the_proxy():
    # Without this the socks5h phase could pass on a name Splunk resolves itself.
    rc, out, err = docker_exec("getent", "hosts", SOCKS_ONLY, timeout=30)
    assert rc != 0 and not out.strip(), f"Splunk resolves {SOCKS_ONLY}: {out!r}"
    assert _through_socks(f"http://{SOCKS_ONLY}:8080/_mock/health", f"socks5h://{SOCKS_HOST}:{OPEN5}") == "200"


def test_socks_listeners_enforce_auth_and_version():
    # Each listener refuses what it should, so getting through one means
    # something: no credentials, wrong ones, or the other SOCKS version.
    url = "http://mockaws:8080/_mock/health"
    auth = f"socks5h://{SOCKS_HOST}:{AUTH5}"
    assert _through_socks(url, auth) == "000"
    assert _through_socks(url, auth, user=f"{SOCKS_USER}:wrong") == "000"
    assert _through_socks(url, auth, user=f"{SOCKS_USER}:{SOCKS_PASSWORD}") == "200"
    assert _through_socks(url, f"socks4://{SOCKS_HOST}:{OPEN5}") == "000"
    assert _through_socks(url, f"socks5://{SOCKS_HOST}:{OPEN4}") == "000"
    assert _through_socks(url, f"socks4://{SOCKS_HOST}:{OPEN4}") == "200"


def test_socks_log_check_can_see_a_session():
    # Positive control for the parser: a session that does go through Dante
    # from Splunk shows up to the same reader.
    ips = {"splunk": _ip(CONTAINER), "mock": _ip(MOCK_CONTAINER)}
    before = len(socks_log()[0])
    assert _through_socks("http://mockaws:8080/_mock/health", f"socks5://{SOCKS_HOST}:{OPEN5}") == "200"
    seen = _wait(lambda: [r for r in socks_log()[0][before:] if r["client"] == ips["splunk"]
                          and r["dest"] == ips["mock"] and r["listener"] == "open5"], 20, 2)
    assert seen, "the SOCKS log reader did not see a known session:\n" + "\n".join(socks_log()[1][-10:])


def test_splunk_botocore_takes_the_socks_hook(capsys):
    # Splunk's own botocore (not vendored) under the Python the add-on runs on:
    # botocore_socks must adapt a client there, and the versions are printed.
    # Only 3.13: every stanza sets python.required = 3.13, and the vendored
    # urllib3 2.8 needs 3.10 or later, so it cannot load in Splunk's 3.9.
    app = "/opt/splunk/etc/apps/TA-aws-health"
    script = ("import sys; sys.path[:0] = ['%s/bin', '%s/lib']; import botocore, urllib3, socks, boto3; "
              "from botocore.config import Config; import botocore_socks; "
              "c = boto3.client('sts', region_name='us-east-1', aws_access_key_id='x', aws_secret_access_key='y', "
              "config=Config(proxies={'https': 'socks5h://socks:1080'})); "
              "assert botocore_socks.enable_socks(c); "
              "print(sys.version.split()[0], 'botocore', botocore.__version__, 'urllib3', urllib3.__version__, "
              "'socks from', socks.__file__)") % (app, app)
    own = "import sys; sys.path[:] = [p for p in sys.path if 'etc/apps' not in p]; import socks; print(socks.__file__)"
    pythons = [p for p in ("python3.13",) if docker_exec("test", "-x", f"/opt/splunk/bin/{p}")[0] == 0]
    assert pythons, "Splunk has no Python 3.13"
    for py in pythons:
        rc, out, err = docker_exec("/opt/splunk/bin/splunk", "cmd", py, "-c", script, timeout=120)
        assert rc == 0, f"{py}: {err[-1500:]}"
        orc, oout, _ = docker_exec("/opt/splunk/bin/splunk", "cmd", py, "-c", own, timeout=60)
        with capsys.disabled():
            print(f"\n[socks probe] {out.strip()}; Splunk's own PySocks: {oout.strip() if orc == 0 else 'none'}")
