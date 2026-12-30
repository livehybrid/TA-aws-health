"""
Several aws_health inputs on one Splunk, against the mock AWS: credentials
through an assumed role, per-input checkpoints and their migration from the
old shared one, host, and the time zone splunkd runs in.

splunkd runs in Asia/Kolkata (+05:30) in the CI compose file, so a window or a
checkpoint computed from local wall time is visibly wrong here.

Sequence (each input has interval 3600, so it runs exactly once, on enable):
  1. Seed the shared checkpoint `lastdate` that releases up to 1.1 used, at L
     (between the mock's 2nd and 3rd newest events), as an upgraded install
     would have it. Create inputs A (keys + role) and B (keys, host set on the
     stanza), both disabled: two inputs that existed before the upgrade.
  2. Enable A, wait for its run to finish; then enable B, the same.
     Both must adopt L: each indexes exactly the events newer than L. With a
     shared checkpoint B would see A's and index nothing.
  3. The shared key must then be gone, since every configured input has its
     own. Create C (keys) and D (keys + a role the mock refuses) after that.
     C is new, so it starts from start_days_ago=1 and must index the whole
     one-day window, including the event 22 hours old that a local-time
     window misses. D must fail with a logged error and never fall back to
     its base keys.

Expectations come from the mock's dataset and request log, the checkpointer
KV collection read over REST, and the inputs' own REST entries: none of them
is what the collector reads to decide what to do.
"""
from __future__ import annotations

import collections
import datetime
import json
import os
import time
import urllib.request

import pytest

from conftest import MGMT, _AUTH, _CTX, docker_exec

APP = "TA-aws-health"
NS = f"/servicesNS/nobody/{APP}"
HANDLER = f"{NS}/TA_aws_health_aws_health"
INPUTS = f"{NS}/data/inputs/aws_health"
CONF = f"{NS}/configs/conf-ta_aws_health_endpoints"
# solnlib's KVStoreCheckpointer uses "<app>_checkpointer" with non-word
# characters replaced by "_" (and default/collections.conf declares it).
COLL = "TA_aws_health_checkpointer"
KV = f"{NS}/storage/collections/data/{COLL}"
LEGACY = "lastdate"
ROLE = "arn:aws:iam::111111111111:role/mock-health-reader"
DENIED_ROLE = "arn:aws:iam::111111111111:role/mock-denied-health"
B_HOST = "health-collector-b"

MOCK_URL = os.environ.get("MOCK_AWS_URL", "http://127.0.0.1:8080").rstrip("/")
MOCK_URL_FROM_SPLUNK = os.environ.get("MOCK_AWS_URL_FROM_SPLUNK", "http://mockaws:8080")

# name -> (access key, role, index)
A, B, C, D = "health_role", "health_keys", "health_new", "health_denied"
SPEC = {
    A: ("AKIAMOCKHEALTHROLE01", ROLE, "aws_health_a"),
    B: ("AKIAMOCKHEALTHKEYS01", "", "aws_health_b"),
    C: ("AKIAMOCKHEALTHNEW001", "", "aws_health_c"),
    D: ("AKIAMOCKHEALTHDENY01", DENIED_ROLE, "aws_health_d"),
}


def _mock(path, method="GET"):
    req = urllib.request.Request(MOCK_URL + path, method=method, data=b"" if method == "POST" else None)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def _post_json(path, obj):
    req = urllib.request.Request(MGMT + path, data=json.dumps(obj).encode(), method="POST")
    req.add_header("Authorization", _AUTH)
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, context=_CTX, timeout=60) as r:
        return r.status


def _utc_string(epoch):
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _kv(splunk):
    """Every checkpoint document, read by listing the collection over REST."""
    st, body = splunk.request("GET", KV, params={"output_mode": "json"})
    if st == 404:
        return {}
    assert st == 200, f"read {COLL} -> {st}: {body[:300]}"
    return {d["_key"]: json.loads(d["state"]) for d in json.loads(body)}


def _wait(cond, timeout, step=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return True
        time.sleep(step)
    return False


def _create(splunk, name, start_days_ago="1"):
    key, role, index = SPEC[name]
    data = {"name": name, "interval": "3600", "index": index, "aws_access_key": key,
            "aws_secret_key": "mock-secret-not-real", "start_days_ago": start_days_ago}
    if role:
        data["role_arn"] = role
    st, body = splunk.request("POST", HANDLER, data=data)
    assert st in (200, 201), f"create {name} via UCC handler -> {st}: {body[:400]}"


def _enable(splunk, name):
    st, body = splunk.request("POST", f"{INPUTS}/{name}/enable")
    assert st == 200, f"enable {name} -> {st}: {body[:300]}"


def _indexed(splunk, index):
    rows = splunk.search(f"search index={index} earliest=0 | table _raw host", earliest="0", count=1000)
    out = []
    for r in rows:
        body = json.loads(r["_raw"])
        arn = (body.get("event") or {}).get("arn") or body.get("eventArn")
        out.append({"arn": arn, "host": r.get("host")})
    return out


def _collector_log(splunk):
    hits = splunk.search(
        "search index=_internal earliest=-30m "
        f'(source=*ta_aws_health* OR (sourcetype=splunkd component=ExecProcessor "{APP}")) '
        "| head 60 | table _raw",
        earliest="-30m",
        count=60,
    )
    return [h.get("_raw", "")[:300] for h in hits]


@pytest.fixture(scope="module")
def run(splunk):
    for _, _, index in SPEC.values():
        st, body = splunk.request("POST", "/services/data/indexes", data={"name": index})
        assert st in (200, 201, 409), f"create index {index} -> {st}: {body[:300]}"
    for stanza in ("health", "sts"):
        st, body = splunk.request("POST", CONF, data={"name": stanza, "endpoint_url": MOCK_URL_FROM_SPLUNK})
        if st == 409:
            st, body = splunk.request("POST", f"{CONF}/{stanza}", data={"endpoint_url": MOCK_URL_FROM_SPLUNK})
        assert st in (200, 201), f"write endpoint override [{stanza}] -> {st}: {body[:300]}"

    _mock("/_mock/reset", "POST")
    dataset = _mock("/_mock/dataset")["health"]
    events = dataset["events"]
    # L: between the 2nd and 3rd newest events, whole seconds, as stored.
    legacy_epoch = int((events[1]["lastUpdatedTime"] + events[2]["lastUpdatedTime"]) / 2)
    legacy = _utc_string(legacy_epoch)

    # The upgraded install: the shared checkpoint, then two existing inputs.
    st, body = splunk.request("GET", f"{NS}/storage/collections/config/{COLL}", params={"output_mode": "json"})
    if st == 404:
        st, body = splunk.request("POST", f"{NS}/storage/collections/config",
                                  data={"name": COLL, "field.state": "string"})
        assert st in (200, 201), f"create {COLL} -> {st}: {body[:300]}"
    assert _post_json(f"{KV}/batch_save", [{"_key": LEGACY, "state": json.dumps(legacy)}]) == 200
    assert _kv(splunk).get(LEGACY) == legacy, "could not seed the shared checkpoint"

    created = []
    try:
        for name in (A, B):
            _create(splunk, name)
            created.append(name)
        st, body = splunk.request("POST", f"{INPUTS}/{B}", data={"host": B_HOST})
        assert st == 200, f"set host on {B} -> {st}: {body[:300]}"

        def ran(name):
            # The run's last act is saving its checkpoint past L.
            return lambda: _kv(splunk).get(f"{LEGACY}_{name}") not in (None, legacy)

        _enable(splunk, A)
        _wait(ran(A), 120)
        time.sleep(5)
        _enable(splunk, B)
        _wait(ran(B), 120)
        _wait(lambda: LEGACY not in _kv(splunk), 30)
        kv_after_migration = _kv(splunk)

        for name in (C, D):
            _create(splunk, name)
            created.append(name)
            _enable(splunk, name)

        def c_and_d_done():
            reqs = _mock("/_mock/requests")
            d_failed = any(r["operation"] == "AssumeRole" and r["params"].get("RoleArn") == DENIED_ROLE
                           and r.get("error") for r in reqs)
            return d_failed and f"{LEGACY}_{C}" in _kv(splunk)

        _wait(c_and_d_done, 120)

        in_window = {e["arn"] for e in events if e["lastUpdatedTime"] > time.time() - 86400 + 3600}
        newer = {e["arn"] for e in events if int(e["lastUpdatedTime"]) > legacy_epoch}
        expected = {A: newer, B: newer, C: in_window, D: set()}

        def all_indexed():
            return all(want <= {e["arn"] for e in _indexed(splunk, SPEC[n][2])} for n, want in expected.items())

        _wait(all_indexed, 90)
        time.sleep(10)
        # The host splunkd gives an input's events: the stanza's host, where
        # $decideOnStartup (the default) means this server's host name.
        server_host = splunk.entries("/services/server/info")[0]["content"].get("host")
        hosts = {}
        for name in (A, B, C):
            entry = splunk.entries(f"{INPUTS}/{name}")
            h = entry[0]["content"].get("host") if entry else None
            hosts[name] = server_host if h == "$decideOnStartup" else h
        yield {
            "dataset": dataset,
            "legacy": legacy,
            "expected": expected,
            "events": {n: _indexed(splunk, SPEC[n][2]) for n in SPEC},
            "kv_after_migration": kv_after_migration,
            "kv": _kv(splunk),
            "hosts": hosts,
            "requests": _mock("/_mock/requests"),
            "log": _collector_log(splunk),
        }
    finally:
        for name in created:
            splunk.request("POST", f"{INPUTS}/{name}/disable")
            splunk.request("DELETE", f"{HANDLER}/{name}")
        for stanza in ("health", "sts"):
            splunk.request("DELETE", f"{CONF}/{stanza}")


def _diag(run):
    calls = [(r["operation"], r["access_key_id"], r.get("error")) for r in run["requests"]]
    return (f"\nkv: {run['kv']}\nmock calls: {calls[:60]}\n"
            f"collector log: {run['log']}")


def _health(run, key):
    return [r for r in run["requests"] if r["service"] == "AWSHealth_20160804" and r["access_key_id"] == key]


def test_splunkd_runs_east_of_utc():
    # Precondition for the time-zone guards below: they prove nothing in UTC.
    rc, out, err = docker_exec("date", "+%z")
    assert rc == 0 and out.strip() == "+0530", f"container TZ offset {out!r} {err!r}"


def test_role_input_signs_health_with_the_assumed_role(run):
    key = SPEC[A][0]
    assumes = [r for r in run["requests"] if r["operation"] == "AssumeRole" and r["params"].get("RoleArn") == ROLE]
    assert assumes, "input with a role never called STS AssumeRole" + _diag(run)
    assert all(a["access_key_id"] == key and a["signing_service"] == "sts" and not a.get("error")
               for a in assumes), f"AssumeRole calls: {assumes}" + _diag(run)
    issued = {a["issued"]["AccessKeyId"]: a["issued"]["SessionToken"] for a in assumes}
    calls = [r for r in run["requests"] if r["service"] == "AWSHealth_20160804" and r["access_key_id"] in issued]
    assert calls, "no Health call signed with the role's temporary key" + _diag(run)
    bad = [c for c in calls if c.get("error") or c["session_token"] != issued[c["access_key_id"]]]
    assert not bad, f"temporary credentials rejected or token mismatched: {bad[:3]}" + _diag(run)
    assert not _health(run, key), "Health was called with the base keys, not the role" + _diag(run)
    assert run["events"][A], "the role input indexed nothing" + _diag(run)


def test_denied_role_fails_cleanly_without_fallback(run, splunk):
    key = SPEC[D][0]
    assumes = [r for r in run["requests"] if r["operation"] == "AssumeRole"
               and r["params"].get("RoleArn") == DENIED_ROLE]
    assert assumes and all(a.get("error") == "AccessDenied" for a in assumes), assumes
    assert not _health(run, key), "fell back to the base keys after AssumeRole failed" + _diag(run)
    assert not run["events"][D], f"denied input indexed {len(run['events'][D])} events"
    logged = splunk.search(
        f'search index=_internal earliest=-30m "Could not assume role_arn={DENIED_ROLE}" | head 3',
        earliest="-30m",
    )
    assert logged, "AssumeRole failure was not logged" + _diag(run)


def test_upgraded_inputs_adopt_the_shared_checkpoint(run):
    for name in (A, B):
        got = collections.Counter(e["arn"] for e in run["events"][name])
        want = run["expected"][name]
        assert want, "dataset has nothing newer than the seeded checkpoint; the guard tests nothing"
        assert set(got) == want and set(got.values()) == {1}, (
            f"{name} indexed {dict(got)}, expected each of {sorted(want)} once "
            f"(events newer than the shared checkpoint {run['legacy']})" + _diag(run))


def test_each_input_keeps_its_own_checkpoint(run):
    kv = run["kv"]
    assert LEGACY not in run["kv_after_migration"], (
        "shared checkpoint not retired once every input had its own" + _diag(run))
    assert not [k for k in kv if "/" in k], f"checkpoint keys with '/': {list(kv)}"
    by_arn = {e["arn"]: e for e in run["dataset"]["events"]}
    for name in (A, B, C):
        key = f"{LEGACY}_{name}"
        assert key in kv, f"no checkpoint {key}" + _diag(run)
        newest = max(by_arn[a]["lastUpdatedTime"] for a in run["expected"][name])
        assert kv[key] == _utc_string(newest), (
            f"{key}={kv[key]}, expected the newest collected event in UTC {_utc_string(newest)}" + _diag(run))


def test_new_input_starts_from_start_days_ago(run):
    got = collections.Counter(e["arn"] for e in run["events"][C])
    want = run["expected"][C]
    edge = [e["arn"] for e in run["dataset"]["events"]
            if 20 * 3600 < time.time() - e["lastUpdatedTime"] < 23 * 3600]
    assert edge and set(edge) <= want, "dataset has no event near the window edge; the guard tests nothing"
    assert set(got) == want and set(got.values()) == {1}, (
        f"{C} indexed {dict(got)}, expected each of {sorted(want)} once" + _diag(run))


def test_host_is_the_inputs_own_not_hard_coded(run):
    assert run["hosts"][A] and run["hosts"][C], f"input REST entries have no host: {run['hosts']}"
    for name, want in ((A, run["hosts"][A]), (B, B_HOST), (C, run["hosts"][C])):
        hosts = {e["host"] for e in run["events"][name]}
        assert hosts == {want}, f"{name} events have host {hosts}, expected {want!r}" + _diag(run)
