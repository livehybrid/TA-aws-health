"""botocore_socks against the botocore installed here, through a local SOCKS server.

Host-side, no Splunk. CI installs the newest boto3 for this job, so a botocore
release that moves the internals botocore_socks relies on turns these red
before it reaches a Splunk image. tests/test_socks.py proves the same against
Splunk's own botocore and a real SOCKS server (Dante).
"""
from __future__ import annotations

import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse

import pytest

sys.dont_write_bytecode = True  # never leave .pyc under package/bin
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "package", "bin"))

boto3 = pytest.importorskip("boto3")
from botocore.config import Config  # noqa: E402
from botocore.exceptions import BotoCoreError, ClientError  # noqa: E402

import botocore_socks  # noqa: E402
from socks_server import SocksServer  # noqa: E402

USER, PASSWORD = "e2euser", "e2e-p@ss:word"
IDENTITY = (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
            b"<GetCallerIdentityResult><Arn>arn:aws:iam::111111111111:user/socks</Arn>"
            b"<UserId>AIDASOCKS</UserId><Account>111111111111</Account></GetCallerIdentityResult>"
            b"<ResponseMetadata><RequestId>socks</RequestId></ResponseMetadata></GetCallerIdentityResponse>")


class _Sts(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.paths.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(IDENTITY)))
        self.end_headers()
        self.wfile.write(IDENTITY)

    def log_message(self, *args):
        pass


class _DualStack(http.server.ThreadingHTTPServer):
    # "localhost" may resolve to ::1 or 127.0.0.1 depending on the host; take both.
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def _serve(tls_files=None):
    srv = _DualStack(("::", 0), _Sts)
    srv.paths = []
    if tls_files:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls_files)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def sts_http():
    srv = _serve()
    yield srv
    srv.shutdown()


@pytest.fixture(scope="module")
def tls_pair():
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    d = tempfile.mkdtemp()
    cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    yield cert, key
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def socks():
    servers = []

    def make(auth=None):
        s = SocksServer(auth)
        servers.append(s)
        return s
    yield make
    for s in servers:
        s.close()


def _proxy(scheme, port, auth=False):
    cred = ""
    if auth:
        cred = "{}:{}@".format(urllib.parse.quote(USER, safe=""), urllib.parse.quote(PASSWORD, safe=""))
    url = "{}://{}127.0.0.1:{}".format(scheme, cred, port)
    return {"http": url, "https": url}


def _client(endpoint, proxies, verify=None):
    return boto3.client("sts", region_name="us-east-1", endpoint_url=endpoint, verify=verify,
                        aws_access_key_id="AKIASOCKSUNIT000001", aws_secret_access_key="x",
                        config=Config(proxies=proxies, retries={"max_attempts": 1},
                                      connect_timeout=5, read_timeout=5))


# The target is named "localhost" so the SOCKS server's record shows who
# resolved it: the name itself (remote DNS) or the address (client side).
# Client-side resolution gives an address (IPv4 only for SOCKS4).
@pytest.mark.parametrize("scheme,version,host", [("socks5", 5, ("127.0.0.1", "::1")), ("socks5h", 5, ("localhost",)),
                                                 ("socks4", 4, ("127.0.0.1",)), ("socks4a", 4, ("localhost",))])
def test_http_endpoint_through_socks(socks, sts_http, scheme, version, host):
    s = socks()
    client = _client("http://localhost:{}".format(sts_http.server_address[1]), _proxy(scheme, s.port))
    assert botocore_socks.enable_socks(client) is True
    assert client.get_caller_identity()["Account"] == "111111111111"
    assert [(r["version"], r["host"] in host, r["port"]) for r in s.log] == [(version, True, sts_http.server_address[1])], s.log
    assert sts_http.paths == ["/"], "a SOCKS proxy must get an origin-form request target"


def test_https_endpoint_through_socks5_with_credentials(socks, tls_pair):
    srv = _serve(tls_pair)
    try:
        s = socks(auth=(USER, PASSWORD))
        client = _client("https://localhost:{}".format(srv.server_address[1]), _proxy("socks5h", s.port, True),
                         verify=tls_pair[0])
        botocore_socks.enable_socks(client)
        assert client.get_caller_identity()["Account"] == "111111111111"
        assert [(r["host"], r["user"]) for r in s.log] == [("localhost", USER)]
        assert not s.refused
    finally:
        srv.shutdown()


def test_wrong_password_is_refused_not_bypassed(socks, sts_http):
    s = socks(auth=(USER, "something else"))
    client = _client("http://localhost:{}".format(sts_http.server_address[1]), _proxy("socks5", s.port, True))
    botocore_socks.enable_socks(client)
    with pytest.raises((BotoCoreError, ClientError)):
        client.get_caller_identity()
    assert s.refused and set(s.refused) == {"bad-credentials:" + USER} and not sts_http.paths


def test_without_the_hook_botocore_cannot_use_socks(socks, sts_http):
    # The reason the module exists. If a botocore release adds SOCKS support
    # this goes red, and botocore_socks can probably be retired.
    s = socks()
    client = _client("http://localhost:{}".format(sts_http.server_address[1]), _proxy("socks5", s.port))
    with pytest.raises(BotoCoreError):
        client.get_caller_identity()
    assert not s.log and not sts_http.paths


def test_http_proxies_and_no_proxy_are_left_alone(sts_http):
    for proxies in ({}, {"http": "http://127.0.0.1:1", "https": "http://127.0.0.1:1"}):
        client = _client("http://localhost:{}".format(sts_http.server_address[1]), proxies)
        before = type(client._endpoint.http_session)
        assert botocore_socks.enable_socks(client) is False
        assert type(client._endpoint.http_session) is before


def test_enable_is_idempotent_and_reuses_one_manager(socks, sts_http):
    s = socks()
    client = _client("http://localhost:{}".format(sts_http.server_address[1]), _proxy("socks5", s.port))
    assert botocore_socks.enable_socks(client) and botocore_socks.enable_socks(client)
    client.get_caller_identity()
    client.get_caller_identity()
    assert len(client._endpoint.http_session._proxy_managers) == 1
    assert len(s.log) >= 1 and len(sts_http.paths) == 2


def test_unknown_session_fails_closed(socks):
    s = socks()
    client = _client("http://localhost:1", _proxy("socks5", s.port))

    class Other:
        _proxy_config = object()
        _proxy_managers = {}
    client._endpoint.http_session = Other()
    with pytest.raises(botocore_socks.BotocoreSocksError):
        botocore_socks.enable_socks(client)


def test_is_socks_url():
    assert all(botocore_socks.is_socks_url(s + "://h:1") for s in ("socks4", "socks4a", "socks5", "SOCKS5H"))
    assert not any(botocore_socks.is_socks_url(u) for u in ("http://h:1", "https://h", "h:1", None, ""))
