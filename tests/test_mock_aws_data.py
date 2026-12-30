"""
End-to-end data path: the aws_health input collects from a mock AWS Health
API and its events are INDEXED.

docker/mock/mock_aws.py runs beside Splunk in the CI compose file. The add-on
reaches it through its optional endpoint override, written here as
local/ta_aws_health_endpoints.conf through splunkd's configs/conf-* endpoint
(modular inputs do not inherit the container environment, so an env var would
never reach the collector).

The expected data comes from the mock's own /_mock/dataset and the calls the
collector made from /_mock/requests. Neither is something the collector
consults, so a broken collector cannot move the expectation with it.

What is held shut:
  * every Health event in the one-day window is indexed with sourcetype
    aws:health, including those on pages 2 and 3 (nextToken pagination);
  * affected entities from page 2 of that call are in the event;
  * fields map from the API response, and _time is the event's lastUpdatedTime;
  * the public event (no affected accounts) takes the account-free path;
  * the second run does not re-index the newest event of the first (the
    checkpoint keeps whole seconds and the lastUpdatedTime filter is inclusive).

Assertion messages carry the collector's own _internal lines and the mock's
request log, so a red run says why.
"""
from __future__ import annotations

import collections
import json
import os
import time
import urllib.parse
import urllib.request
import warnings

import pytest

APP = "TA-aws-health"
NS = f"/servicesNS/nobody/{APP}"
HANDLER = f"{NS}/TA_aws_health_aws_health"
CONF = f"{NS}/configs/conf-ta_aws_health_endpoints"
STANZA = "mock_health"
INDEX = "aws_health_mock"
ACCESS_KEY = "AKIAMOCKHEALTH000001"
INTERVAL = 30

MOCK_URL = os.environ.get("MOCK_AWS_URL", "http://127.0.0.1:8080").rstrip("/")
MOCK_URL_FROM_SPLUNK = os.environ.get("MOCK_AWS_URL_FROM_SPLUNK", "http://mockaws:8080")


def _mock(path, method="GET"):
    req = urllib.request.Request(MOCK_URL + path, method=method, data=b"" if method == "POST" else None)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def _collector_log(splunk):
    hits = splunk.search(
        "search index=_internal earliest=-30m "
        f'(source=*ta_aws_health* OR (sourcetype=splunkd component=ExecProcessor "{APP}")) '
        "| head 40 | table _raw",
        earliest="-30m",
        count=40,
    )
    return [h.get("_raw", "")[:300] for h in hits]


def _first_page_calls(requests):
    return [r for r in requests
            if r["operation"] == "DescribeEventsForOrganization" and not r["params"].get("nextToken")]


def _indexed(splunk):
    rows = splunk.search(
        f"search index={INDEX} earliest=0 | eval epoch=_time | table _raw sourcetype source epoch",
        earliest="0",
        count=1000,
    )
    out = []
    for r in rows:
        out.append({"body": json.loads(r["_raw"]), "sourcetype": r.get("sourcetype"),
                    "source": r.get("source"), "epoch": float(r["epoch"])})
    return out


@pytest.fixture(scope="module")
def run(splunk):
    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (200, 201, 409), f"create index -> {st}: {body[:300]}"

    st, body = splunk.request("POST", CONF, data={"name": "health", "endpoint_url": MOCK_URL_FROM_SPLUNK})
    if st == 409:
        st, body = splunk.request("POST", f"{CONF}/health", data={"endpoint_url": MOCK_URL_FROM_SPLUNK})
    assert st in (200, 201), f"write endpoint override -> {st}: {body[:300]}"

    _mock("/_mock/reset", "POST")
    dataset = _mock("/_mock/dataset")["health"]

    st, body = splunk.request("POST", HANDLER, data={
        "name": STANZA, "interval": str(INTERVAL), "index": INDEX,
        "aws_access_key": ACCESS_KEY, "aws_secret_key": "mock-secret-not-real",
        "start_days_ago": "1",
    })
    assert st in (200, 201), f"create input via UCC handler -> {st}: {body[:400]}"
    # [aws_health] in default/inputs.conf ships disabled = 1.
    splunk.request("POST", f"{NS}/data/inputs/aws_health/{STANZA}/enable")

    try:
        # Two complete runs: the third first-page call proves the second ended.
        deadline = time.time() + 360
        requests = []
        while time.time() < deadline:
            requests = _mock("/_mock/requests")
            if len(_first_page_calls(requests)) >= 3:
                break
            time.sleep(5)

        # Then wait for indexing to catch up with what was written.
        expected = {e["arn"] for e in dataset["events"] if e["lastUpdatedTime"] > time.time() - 86400 + 3600}
        events = []
        deadline = time.time() + 120
        while time.time() < deadline:
            events = _indexed(splunk)
            if expected <= {_arn(e) for e in events}:
                break
            time.sleep(5)
        time.sleep(10)
        events = _indexed(splunk)
        yield {
            "dataset": dataset,
            "expected": expected,
            "requests": _mock("/_mock/requests"),
            "events": events,
            "log": _collector_log(splunk),
        }
    finally:
        splunk.request("POST", f"{NS}/data/inputs/aws_health/{STANZA}/disable")
        splunk.request("DELETE", f"{HANDLER}/{STANZA}")
        splunk.request("DELETE", f"{CONF}/health")


def _diag(run):
    calls = [(r["operation"], r["params"].get("nextToken"), r.get("error")) for r in run["requests"]]
    return f"\nmock calls: {calls[:40]}\ncollector log: {run['log']}"


def _arn(e):
    # A failedSet event has eventArn at the top level and no "event" key.
    return (e["body"].get("event") or {}).get("arn") or e["body"].get("eventArn")


def _by_arn(run):
    return {_arn(e): e for e in run["events"]}


def test_collector_called_the_mock_with_the_configured_key(run):
    reqs = run["requests"]
    assert reqs, "the collector never reached the mock AWS endpoint" + _diag(run)
    keys = {r["access_key_id"] for r in reqs}
    assert keys == {ACCESS_KEY}, f"requests signed with {keys}, expected the input's key" + _diag(run)
    errors = [r for r in reqs if r.get("error")]
    assert not errors, f"mock rejected calls: {errors[:3]}" + _diag(run)
    # Which wire protocol Splunk's bundled botocore chose (JSON 1.1 or CBOR).
    warnings.warn(f"wire protocol(s): {sorted({r['protocol'] for r in reqs})}")


def test_collector_signed_with_the_stored_secret_key(run):
    # The mock verifies each SigV4 signature: the collector must have read the
    # secret the Inputs page stored for the input, not the placeholder
    # inputs.conf holds, and not anything else.
    signed = {r.get("signed_with") for r in run["requests"]}
    assert signed == {"mock-secret-not-real"}, f"signatures verify with {signed}" + _diag(run)


def test_every_event_in_the_window_is_indexed(run):
    got = {_arn(e) for e in run["events"]}
    missing = sorted(run["expected"] - got)
    extra = sorted(got - run["expected"])
    assert not missing and not extra, f"missing={missing} unexpected={extra}" + _diag(run)
    assert len(run["expected"]) == 6, "mock dataset changed shape; update this test"


def test_events_have_the_add_on_sourcetype_and_source(run):
    assert run["events"], "nothing indexed" + _diag(run)
    bad = [(e["sourcetype"], e["source"]) for e in run["events"]
           if e["sourcetype"] != "aws:health" or e["source"] != STANZA]
    assert not bad, f"wrong sourcetype/source: {bad[:3]}" + _diag(run)


def test_pagination_brought_in_later_pages(run):
    page = run["dataset"]["page_sizes"]["events"]
    in_window = [e["arn"] for e in run["dataset"]["events"] if e["arn"] in run["expected"]]
    later = set(in_window[page:])
    assert later, "dataset has a single page; the guard would test nothing"
    tokens = [r for r in run["requests"]
              if r["operation"] == "DescribeEventsForOrganization" and r["params"].get("nextToken")]
    assert tokens, "collector never asked for page 2" + _diag(run)
    got = set(_by_arn(run))
    assert later <= got, f"events from page 2+ not indexed: {sorted(later - got)}" + _diag(run)


def test_entities_include_page_two(run):
    arn = run["dataset"]["events"][0]["arn"]
    want = run["dataset"]["entities"][arn]
    assert len(want) > run["dataset"]["page_sizes"]["entities"], "entities fit one page; nothing to guard"
    ev = _by_arn(run).get(arn)
    assert ev, f"{arn} not indexed" + _diag(run)
    assert ev["body"].get("entities") == want, f"entities={ev['body'].get('entities')}" + _diag(run)


def test_fields_map_from_the_api_response(run):
    ds = run["dataset"]
    src = {e["arn"]: e for e in ds["events"]}
    assert run["events"], "nothing indexed" + _diag(run)
    for arn, ev in _by_arn(run).items():
        body, want = ev["body"], src[arn]
        for k in ("service", "eventTypeCode", "eventTypeCategory", "region", "statusCode", "eventScopeCode"):
            assert body["event"].get(k) == want[k], f"{arn} event.{k}={body['event'].get(k)!r}"
        assert body["eventDescription"]["latestDescription"] == ds["descriptions"][arn], arn
        accounts = ds["accounts"][arn]
        assert body.get("awsAccountId") == (accounts[0] if accounts else None), f"{arn} awsAccountId"
        assert abs(ev["epoch"] - want["lastUpdatedTime"]) < 0.01, (
            f"{arn} _time={ev['epoch']} lastUpdatedTime={want['lastUpdatedTime']}")


def test_public_event_takes_the_account_free_path(run):
    public = [e["arn"] for e in run["dataset"]["events"]
              if not run["dataset"]["accounts"][e["arn"]] and e["arn"] in run["expected"]]
    assert public, "dataset has no public event"
    arn = public[0]
    ev = _by_arn(run).get(arn)
    assert ev, f"public event {arn} not indexed" + _diag(run)
    assert ev["body"].get("entities") == "", f"entities={ev['body'].get('entities')!r}"
    calls = [r for r in run["requests"] if r["operation"] == "DescribeEventDetails"
             and r["params"].get("eventArns") == [arn]]
    assert calls, "public event detail not fetched with DescribeEventDetails" + _diag(run)


def test_second_run_does_not_index_the_same_event_again(run):
    runs = len(_first_page_calls(run["requests"]))
    assert runs >= 2, f"input ran {runs} time(s); need two to test the checkpoint" + _diag(run)
    counts = collections.Counter(_arn(e) for e in run["events"])
    dupes = {a: n for a, n in counts.items() if n > 1}
    assert not dupes, f"indexed more than once over {runs} runs: {dupes}" + _diag(run)


def test_event_outside_the_window_is_not_collected(run):
    old = [e["arn"] for e in run["dataset"]["events"] if e["arn"] not in run["expected"]]
    assert old, "dataset has no out-of-window event"
    # Positive control: something was collected, so an absence means something.
    assert run["events"], "nothing indexed at all" + _diag(run)
    leaked = set(old) & set(_by_arn(run))
    assert not leaked, f"collected events older than start_days_ago: {leaked}" + _diag(run)


def test_dashboard_macro_follows_an_index_override(run, splunk):
    """The dashboard searches through `aws_health`; pointing `aws_health_index`
    at the input's index must make the macro return exactly the indexed events.
    Expected arns come from the raw index search, not from the macro."""
    path = "/servicesNS/nobody/TA-aws-health/configs/conf-macros/aws_health_index"
    st, body = splunk.request("POST", path, data={"definition": f"index={INDEX}"})
    assert st in (200, 201), f"override aws_health_index -> {st}: {body[:300]}"
    rows = splunk.search("search `aws_health` earliest=0 | table _raw", earliest="0", count=1000)
    got = {_arn({"body": json.loads(r["_raw"])}) for r in rows}
    want = {_arn(e) for e in run["events"]}
    assert want and got == want, f"macro returned {len(got)}, index has {len(want)}"
