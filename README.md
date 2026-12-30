# AWS Health Collector

A Splunk modular-input add-on that pulls the [AWS Health API](https://docs.aws.amazon.com/health/latest/ug/health-api.html)
(scheduled changes, open issues and account notifications) into Splunk, so you
can alert on and dashboard AWS-side events affecting your accounts.

## Compatibility

| Attribute | Value |
|-----------|-------|
| **Python runtime** | 3.13 |
| **Supported** | Splunk Enterprise and Cloud 10.4 and later |
| **Tested in CI** | Real-Splunk harness (Splunk 10.4 and the newest 10.6 in Docker) + AppInspect `cloud`, `future`, `private_victoria` on every push |
| **Deployment roles** | Standalone, Distributed, Search Head Clustering |

The add-on sets `python.required = 3.13`, which every supported Splunk honours,
so it runs on Python 3.13; CI checks that splunkd launched every input on 3.13.
New releases support Splunk 10.4 and later. For an older Splunk, use the last
release that supported it.

`boto3` / `botocore` are **not** vendored: they are supplied by Splunk's own
bundled Python runtime, which keeps the package lean.

## Input configuration

Configure inputs under the add-on's **Inputs** menu (or in `inputs.conf`):

| Field | Required | Description |
|-------|----------|-------------|
| `aws_access_key` / `aws_secret_key` | No | Optional when Splunk runs on AWS with an instance profile |
| `role_arn` | No | Assume this role to collect the data |
| `start_days_ago` | No | Days of history to pull on first run (default 7) |
| `interval` | Yes | Poll interval in seconds |
| `index` | Yes | Destination index |

The dashboard searches through the `aws_health` macro, which reads the index from
`aws_health_index` (default `index=main`). If your inputs write elsewhere, set
`definition = index=<yours>` for `[aws_health_index]` in `local/macros.conf`.

Collected events are written with `sourcetype = aws:health` and
`source = <input name>`. The add-on does not set `host`, so events take the
input's `host` setting, which defaults to the Splunk instance running the input
(as for any other input). Releases up to 1.1 hard-coded `host = will6`.

### Credentials

| Access keys | Role ARN | What the input does |
|-------------|----------|---------------------|
| set | empty | Calls AWS Health with the access keys |
| set | set | Assumes the role through STS with the access keys, then calls Health with the role's temporary credentials |
| empty | set | Assumes the role with boto3's default credentials (environment, shared config or instance profile) |
| empty | empty | Calls Health with boto3's default credentials |

If the role cannot be assumed the run fails with an error in
`ta_aws_health*.log`; it never falls back to the base credentials.

### Checkpoints and time

Each input keeps its own checkpoint (`lastdate_<input name>` in the
`TA_aws_health_checkpointer` KV store collection), so several inputs no longer
overwrite one another. Releases up to 1.1 shared a single `lastdate`
checkpoint: on upgrade, every input that has no checkpoint of its own adopts
that value once, and the shared key is deleted when every configured
`aws_health` input has its own. Inputs created after that start from
`start_days_ago`.

All collection windows and checkpoints are UTC, whatever time zone splunkd
runs in.

### Proxy

Configuration > Proxy sends every AWS call (STS and Health) through an HTTP,
SOCKS4 or SOCKS5 proxy. Tick "Remote DNS resolution" to have a SOCKS proxy
resolve the AWS host names.

Proxy handling fails closed. The input connects directly only when Enable is
unticked (or the Proxy tab has never been saved). When Enable is ticked but the
settings are incomplete or invalid (no host or port, a port outside 1 to 65535,
an unsupported type, a user name without a password or the reverse), or when
the proxy settings cannot be read at all (for example a stored proxy
password that cannot be decrypted), the input makes no AWS call at all,
not even a direct one, and logs
`input=<name> Proxy settings unusable: <reason>` to `ta_aws_health*.log`.

### Custom AWS endpoint (advanced, optional)

By default the add-on calls the public AWS endpoints. To route it through a VPC
interface endpoint or an internal gateway, create
`local/ta_aws_health_endpoints.conf`:

```ini
[health]
endpoint_url = https://vpce-0123abcd.health.us-east-1.vpce.amazonaws.com
```

Stanzas are boto3 service names (`health`, `sts`). This is a conf file rather
than an environment variable because Splunk modular inputs do not inherit
splunkd's environment. See `README/ta_aws_health_endpoints.conf.spec`.

## Building from source

```bash
pip install -r requirements.txt
ucc-gen build --source package --ta-version 1.1.0
# packaged add-on is written to output/TA-aws-health
```

## Testing

A backend-agnostic integration suite (`tests/`) installs the built add-on into a
real Splunk and asserts the app is enabled, the `aws_health` modular input is
registered, its scheme introspects (which also proves `boto3` is importable on
the target runtime) and nothing failed to import at startup.

`tests/test_mock_aws_data.py` runs the real collector end to end against a mock
AWS Health API (`docker/mock/mock_aws.py`, stdlib only, started beside Splunk by
the compose file). It configures an input through the add-on's REST handler,
points the add-on at the mock with the endpoint override above, and asserts on
the indexed events: count, sourcetype, field mapping, `_time`, `nextToken`
pagination of events and entities, and that the checkpoint stops a second run
re-indexing anything. The mock speaks both AWS JSON 1.1 and Smithy RPC v2 CBOR,
whichever the bundled botocore chooses. The mock also checks each SigV4
signature against the secrets the tests hand out, so a test can prove which
secret key the collector signed with.

`tests/upgrade/upgrade_from_release.py` (run separately, last, by CI) installs
the latest GitHub release, configures it through its own handlers (an input
with keys, the Proxy tab with a password), lets it collect, then installs the
build over it and checks that the same input carries on with the stored secret,
the stored proxy password and the release's checkpoint.

```bash
cd docker && make cycle     # build -> start Splunk 10 -> run suite -> tear down
```

Point the suite at an existing Splunk instead of Docker by setting
`SPLUNK_MGMT_URL`, `SPLUNK_USER` and `SPLUNK_PASSWORD`.
