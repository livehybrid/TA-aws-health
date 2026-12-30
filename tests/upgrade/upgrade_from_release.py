"""
Upgrade from the latest GitHub release to this build, on the running Splunk.

Not collected by `pytest tests/` (the file name does not start with test_):
CI runs it on its own, last, because it swaps the add-on under Splunk and
restarts it twice.

  1. Install the release tarball over the app directory (local/ and
     metadata/local.meta kept, as an upgrade keeps them) and restart.
  2. With the released code: save the Proxy tab (auth proxy and its password,
     Enable unticked) and create an input with keys through the Inputs page's
     handler; let it run once. That stores the secret key, the proxy password
     and a checkpoint exactly the way the release stores them.
  3. Install this build the same way and restart. Tick Enable on the Proxy
     tab's stanza (nothing else, so the stored password stays the release's)
     and let the same input run again.

The new code must then use everything the release left: the input's stored
secret (the mock verifies the SigV4 signature, so a placeholder or a wrong
secret shows), the proxy password the release stored (Squid's log shows the
authenticated CONNECT and the mock sees the proxy's address), and the
checkpoint (the first Health call asks from the release's checkpoint, and no
event is indexed twice). Every oracle is outside the add-on: the mock's
request log, Squid's log, the checkpoint collection over REST and the index.

Environment: UPGRADE_FROM (a release tarball) or GITHUB_REPOSITORY and
GITHUB_TOKEN (the latest release's tarball is downloaded); NEW_BUILD (this
build's app directory: in CI an untouched unpack of the shipped dist tarball,
default output/TA-aws-health after a local ucc-gen build).
"""
from __future__ import annotations

import datetime
import glob
import json
import os
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.error
import urllib.request

import pytest

import release_skip

from conftest import CONTAINER

APP = "TA-aws-health"
NS = f"/servicesNS/nobody/{APP}"
HANDLER = f"{NS}/TA_aws_health_aws_health"
INPUTS = f"{NS}/data/inputs/aws_health"
SETTINGS = f"{NS}/TA_aws_health_settings/proxy"
SETTINGS_CONF = f"{NS}/configs/conf-ta_aws_health_settings/proxy"
ENDPOINTS = f"{NS}/configs/conf-ta_aws_health_endpoints"
COLL = "TA_aws_health_checkpointer"
KV = f"{NS}/storage/collections/data/{COLL}"
APP_DIR = f"/opt/splunk/etc/apps/{APP}"
PROXY_CONTAINER = os.environ.get("PROXY_CONTAINER", "ta_aws_health_proxy")
MOCK_URL = os.environ.get("MOCK_AWS_URL", "http://127.0.0.1:8080").rstrip("/")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
NEW_BUILD = os.path.abspath(os.environ.get("NEW_BUILD", os.path.join(ROOT, "output", APP)))
INPUT = "upgrade_keys"
KEY = "AKIAHEALTHUPGRADE001"
SECRET = "mock-secret-not-real"
INDEX = "aws_health_upgrade"
MOCK_CERT = "/tmp/mockaws.pem"  # put in the container by CI's "Trust the mock's TLS certificate" step


def _docker(*args, user="root", timeout=600):
    p = subprocess.run(["docker", "exec", "-u", user, CONTAINER, *args], capture_output=True, text=True,
                       timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def _release_tarball(workdir):
    local = os.environ.get("UPGRADE_FROM")
    if local:
        return local
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo:
        pytest.fail("set UPGRADE_FROM, or GITHUB_REPOSITORY (and GITHUB_TOKEN) to fetch the latest release")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ta-upgrade-test"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            release = json.loads(r.read())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:  # the repository has no release yet: nothing to upgrade from
            pytest.skip(f"{repo} has no release yet; nothing to upgrade from")
        raise
    assets = [a for a in release["assets"] if a["name"].startswith(APP + "-") and a["name"].endswith(".tar.gz")]
    assert assets, f"release {release.get('tag_name')} has no {APP} tarball"
    path = os.path.join(workdir, assets[0]["name"])
    req = urllib.request.Request(assets[0]["url"], headers={**headers, "Accept": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=300) as r, open(path, "wb") as f:
        f.write(r.read())
    return path


def _extract(tarball, workdir):
    dest = os.path.join(workdir, "release")
    os.makedirs(dest)
    with tarfile.open(tarball) as t:
        for m in t.getmembers():
            assert not (m.name.startswith("/") or ".." in m.name.split("/")), f"unsafe member {m.name}"
        t.extractall(dest)
    app = os.path.join(dest, APP)
    assert os.path.isfile(os.path.join(app, "default", "app.conf")), f"{tarball} holds no {APP}/default/app.conf"
    return app


def _version(app_dir):
    """[launcher] version from an app directory's default/app.conf."""
    section = None
    for line in open(os.path.join(app_dir, "default", "app.conf")):
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[launcher]" and line.replace(" ", "").startswith("version="):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"no [launcher] version in {app_dir}")


def _wait_ready(splunk, timeout=600):
    """Three management API answers in a row, then the KV store ready."""
    deadline, good = time.time() + timeout, 0
    while time.time() < deadline and good < 3:
        try:
            st, _ = splunk.request("GET", "/services/server/info", params={"output_mode": "json"})
            good = good + 1 if st == 200 else 0
        except Exception:
            good = 0
        time.sleep(5)
    assert good >= 3, "Splunk did not come back after the restart"
    while time.time() < deadline:
        st, body = splunk.request("GET", "/services/kvstore/status", params={"output_mode": "json"})
        if st == 200 and json.loads(body)["entry"][0]["content"]["current"]["status"] == "ready":
            return
        time.sleep(5)
    raise AssertionError("KV store not ready after the restart")


def install(splunk, app_dir):
    """Replace the add-on with app_dir as an upgrade does (local/ and
    metadata/local.meta kept), trust the mock's certificate again (the app's
    certifi bundle is replaced), restart Splunk and wait for it."""
    rc, out = _docker("sh", "-c", "rm -r -f /tmp/upgrade-src && mkdir -p /tmp/upgrade-src")
    assert rc == 0, out
    p = subprocess.run(["docker", "cp", app_dir, f"{CONTAINER}:/tmp/upgrade-src/{APP}"], capture_output=True,
                       text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    script = f"""
set -e
cd {APP_DIR}
find . -mindepth 1 -maxdepth 1 ! -name local ! -name metadata -exec rm -r {{}} +
find metadata -mindepth 1 ! -name local.meta -exec rm -r {{}} + 2>/dev/null || true
cp -R /tmp/upgrade-src/{APP}/. .
for f in $(find . -name cacert.pem); do cat {MOCK_CERT} >> "$f"; done
chown -R splunk:splunk .
chmod -R a+rwX .
"""
    rc, out = _docker("sh", "-c", script)
    assert rc == 0, f"installing {app_dir} failed: {out[-2000:]}"
    rc, out = _docker("/opt/splunk/bin/splunk", "restart", "--accept-license", "--answer-yes", "--no-prompt",
                      user="splunk", timeout=900)
    assert rc == 0, f"splunk restart failed: {out[-2000:]}"
    _wait_ready(splunk)
    st, body = splunk.request("GET", f"/services/apps/local/{APP}", params={"output_mode": "json"})
    assert st == 200, f"{APP} not installed after the swap: {st} {body[:300]}"
    return json.loads(body)["entry"][0]["content"].get("version")


def _calls():
    with urllib.request.urlopen(MOCK_URL + "/_mock/requests", timeout=30) as r:
        return [x for x in json.loads(r.read()) if x.get("access_key_id") == KEY]


def proxy_log():
    out = subprocess.run(["docker", "logs", PROXY_CONTAINER], capture_output=True, text=True, timeout=60)
    rows = []
    for line in (out.stdout + "\n" + out.stderr).splitlines():
        if line.startswith("PROXYLOG "):
            rows.append(dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv))
    return rows


def _ip(container):
    out = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                          container], capture_output=True, text=True, timeout=30)
    return out.stdout.split()[0]


def _checkpoints(splunk):
    st, body = splunk.request("GET", KV, params={"output_mode": "json"})
    assert st in (200, 404), f"read {COLL} -> {st}: {body[:300]}"
    return {d["_key"]: json.loads(d["state"]) for d in json.loads(body)} if st == 200 else {}


def _events(splunk):
    return splunk.search(f"search index={INDEX} earliest=0 | table _raw", earliest="0", count=1000)


def _wait(cond, timeout, step=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        got = cond()
        if got:
            return got
        time.sleep(step)
    return cond()


def _run_once(splunk, calls_before):
    """Enable the input (interval 3600: it runs once, now), wait for its run
    to finish (a checkpoint newer than before, after its calls), disable it."""
    st, body = splunk.request("POST", f"{INPUTS}/{INPUT}/enable")
    assert st == 200, f"enable {INPUT} -> {st}: {body[:300]}"
    _wait(lambda: len(_calls()) > calls_before, 240)
    time.sleep(30)  # the rest of the run: details, entities, the checkpoint
    splunk.request("POST", f"{INPUTS}/{INPUT}/disable")
    return _calls()[calls_before:]


def _log(splunk):
    hits = splunk.search(f'search index=_internal earliest=-30m source=*ta_aws_health* | head 30 | table _raw source',
                         earliest="-30m", count=30)
    return "\n".join("  {} {}".format(h.get("source", ""), h.get("_raw", "")[:300]) for h in hits)


@pytest.fixture(scope="module")
def upgrade(splunk):
    release_skip.skip_if_build_is_release()  # this build IS the latest release: nothing to upgrade from
    assert os.path.isfile(os.path.join(NEW_BUILD, "default", "app.conf")), f"no build at {NEW_BUILD}"
    work = tempfile.mkdtemp(prefix="upgrade_")
    release_dir = _extract(_release_tarball(work), work)
    out = {"release_version": _version(release_dir), "new_version": _version(NEW_BUILD)}

    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (200, 201, 409), f"create index -> {st}: {body[:300]}"
    try:
        # 1-2: the release, configured through its own handlers.
        out["installed_release"] = install(splunk, release_dir)
        for stanza in ("health", "sts"):
            st, body = splunk.request("POST", ENDPOINTS, data={"name": stanza, "endpoint_url": "https://mockaws:8443"})
            if st == 409:
                st, body = splunk.request("POST", f"{ENDPOINTS}/{stanza}", data={"endpoint_url": "https://mockaws:8443"})
            assert st in (200, 201), f"endpoint override [{stanza}] -> {st}: {body[:300]}"
        st, body = splunk.request("POST", SETTINGS, params={"output_mode": "json"}, data={
            "proxy_enabled": "0", "proxy_type": "http", "proxy_url": "proxy", "proxy_port": "3129",
            "proxy_username": "e2euser", "proxy_password": "e2e-p@ss:word", "proxy_rdns": "0"})
        assert st == 200, f"save the Proxy tab with the release -> {st}: {body[:400]}"
        st, body = splunk.request("POST", HANDLER, data={
            "name": INPUT, "interval": "3600", "index": INDEX, "aws_access_key": KEY,
            "aws_secret_key": SECRET, "start_days_ago": "1"})
        assert st in (200, 201), f"create {INPUT} with the release -> {st}: {body[:400]}"
        out["release_calls"] = _run_once(splunk, len(_calls()))
        out["release_events"] = _events(splunk)
        out["release_checkpoints"] = _checkpoints(splunk)
        out["release_log"] = _log(splunk)

        # 3: this build over it.
        out["installed_new"] = install(splunk, NEW_BUILD)
        st, body = splunk.request("POST", SETTINGS_CONF, data={"proxy_enabled": "1"})
        assert st == 200, f"tick Enable -> {st}: {body[:300]}"
        log_from = len(proxy_log())
        out["new_calls"] = _run_once(splunk, len(_calls()))
        out["proxy_log"] = [r for r in proxy_log()[log_from:] if "mockaws" in r.get("url", "")]
        out["new_events"] = _events(splunk)
        out["new_checkpoints"] = _checkpoints(splunk)
        out["new_log"] = _log(splunk)
        out["input"] = splunk.get_json(f"{HANDLER}/{INPUT}")["entry"][0]["content"]
        out["ips"] = {"splunk": _ip(CONTAINER), "proxy": _ip(PROXY_CONTAINER)}
        yield out
    finally:
        splunk.request("POST", f"{INPUTS}/{INPUT}/disable")
        splunk.request("DELETE", f"{HANDLER}/{INPUT}")
        splunk.request("POST", SETTINGS, params={"output_mode": "json"}, data={
            "proxy_enabled": "0", "proxy_type": "http", "proxy_url": "", "proxy_port": "",
            "proxy_username": "", "proxy_password": "", "proxy_rdns": "0"})
        for stanza in ("health", "sts"):
            splunk.request("DELETE", f"{ENDPOINTS}/{stanza}")
        if _version(NEW_BUILD) != (out.get("installed_new") or ""):
            install(splunk, NEW_BUILD)  # never leave the release installed


def _diag(u):
    return (f"\nrelease {u['release_version']} -> build {u['new_version']}"
            f"\nrelease calls: {[(c.get('operation'), c.get('client'), c.get('signed_with')) for c in u.get('release_calls', [])][:6]}"
            f"\nnew calls: {[(c.get('operation'), c.get('client'), c.get('signed_with')) for c in u.get('new_calls', [])][:6]}"
            f"\nproxy log: {[(r.get('status'), r.get('method'), r.get('url'), r.get('user')) for r in u.get('proxy_log', [])][:6]}"
            f"\ncheckpoints: release {u.get('release_checkpoints')} new {u.get('new_checkpoints')}"
            f"\nrelease log:\n{u.get('release_log', '')}\nnew log:\n{u.get('new_log', '')}")


def _key():
    return "lastdate_" + INPUT


def test_each_version_was_really_installed(upgrade):
    assert upgrade["installed_release"] == upgrade["release_version"], _diag(upgrade)
    assert upgrade["installed_new"] == upgrade["new_version"], _diag(upgrade)
    assert upgrade["release_version"] != upgrade["new_version"], "release and build have the same version"


def test_the_release_collected_and_checkpointed(upgrade):
    # Precondition for everything below: the release really stored a secret,
    # ran and saved its checkpoint.
    calls = upgrade["release_calls"]
    assert calls and upgrade["release_events"], "the release collected nothing" + _diag(upgrade)
    assert {c.get("signed_with") for c in calls} == {SECRET}, _diag(upgrade)
    assert _key() in upgrade["release_checkpoints"], _diag(upgrade)


def test_new_code_signs_with_the_secret_the_release_stored(upgrade):
    calls = upgrade["new_calls"]
    assert calls, "the upgraded input made no AWS call" + _diag(upgrade)
    assert {c.get("signed_with") for c in calls} == {SECRET}, _diag(upgrade)
    assert not [c for c in calls if c.get("error")], _diag(upgrade)


def test_new_code_uses_the_proxy_password_the_release_stored(upgrade):
    calls = upgrade["new_calls"]
    assert {c.get("client") for c in calls} == {upgrade["ips"]["proxy"]}, (
        f"expected every call from the proxy {upgrade['ips']['proxy']}" + _diag(upgrade))
    tunnels = [r for r in upgrade["proxy_log"] if r.get("method") == "CONNECT" and r.get("user") == "e2euser"]
    assert tunnels and all(r.get("status", "").endswith("/200") for r in tunnels), _diag(upgrade)


def test_new_code_resumes_from_the_release_checkpoint(upgrade):
    checkpoint = upgrade["release_checkpoints"][_key()]
    want = datetime.datetime.strptime(checkpoint, "%Y-%m-%dT%H:%M:%S").replace(
        tzinfo=datetime.timezone.utc).timestamp()
    first = [c for c in upgrade["new_calls"] if c.get("operation") == "DescribeEventsForOrganization"]
    assert first, _diag(upgrade)
    got = ((first[0]["params"].get("filter") or {}).get("lastUpdatedTime") or {}).get("from")
    assert got is not None and int(float(got)) == int(want), f"asked from {got}, checkpoint {checkpoint}" + _diag(upgrade)
    assert _key() in upgrade["new_checkpoints"], _diag(upgrade)


def test_no_event_is_indexed_twice(upgrade):
    arns = []
    for e in upgrade["new_events"]:
        body = json.loads(e["_raw"])
        arns.append((body.get("event") or {}).get("arn") or body.get("eventArn"))
    dupes = sorted({a for a in arns if arns.count(a) > 1})
    assert len(arns) == len(upgrade["release_events"]) and not dupes, f"dupes {dupes}" + _diag(upgrade)


def test_input_kept_its_name_and_fields(upgrade):
    content = upgrade["input"]
    assert content.get("aws_access_key") == KEY and content.get("index") == INDEX, content
    assert content.get("start_days_ago") == "1", content


def test_new_code_logs_to_the_same_file(upgrade):
    assert "ta_aws_health_aws_health.log" in upgrade["new_log"], _diag(upgrade)
