"""botocore_proxies: the Proxy tab's stanza as botocore's Config(proxies=...).

Pure function, no Splunk. The end-to-end proofs are tests/test_proxy.py,
tests/test_socks.py and tests/test_proxy_fail_closed.py; this pins the cases
they do not run (remote DNS, every refusal reason, every way of saying "off").

Fails closed: {} (no proxy) only when Enable is explicitly off. Everything
else that does not give a usable proxy raises ProxySettingsError.
"""
from __future__ import annotations

import os
import sys
import urllib.parse

import pytest

sys.dont_write_bytecode = True  # never leave .pyc under package/bin
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "package", "bin"))

from aws_proxy import ProxySettingsError, botocore_proxies  # noqa: E402

ON = {"proxy_enabled": "1", "proxy_type": "http", "proxy_url": "proxy.corp.example", "proxy_port": "3128",
      "proxy_username": "", "proxy_password": "", "proxy_rdns": ""}
# The stanza exactly as ucc-gen writes it to default/ta_aws_health_settings.conf.
AS_SHIPPED = {"proxy_enabled": "", "proxy_type": "http", "proxy_url": "", "proxy_port": "",
              "proxy_username": "", "proxy_password": "", "proxy_rdns": ""}


def test_both_schemes_point_at_the_proxy():
    got = botocore_proxies({"proxy_url": "proxy.corp.example", "proxy_port": "3128", "proxy_type": "http"})
    assert got == {"http": "http://proxy.corp.example:3128", "https": "http://proxy.corp.example:3128"}


def test_credentials_are_quoted_and_round_trip():
    got = botocore_proxies({"proxy_enabled": "1", "proxy_url": "p", "proxy_port": "1",
                            "proxy_username": "a b", "proxy_password": "x@y:z/%"})
    parts = urllib.parse.urlsplit(got["https"])
    assert (urllib.parse.unquote(parts.username), urllib.parse.unquote(parts.password)) == ("a b", "x@y:z/%")
    assert parts.hostname == "p" and parts.port == 1


@pytest.mark.parametrize("enabled", ["", "0", "false", "False", "no", "off", False, None])
def test_explicitly_off_means_no_proxy(enabled):
    # Host and port still filled in, as after unticking Enable on the tab.
    assert botocore_proxies({**ON, "proxy_enabled": enabled}) == {}


def test_never_configured_means_no_proxy():
    assert botocore_proxies(AS_SHIPPED) == {}


@pytest.mark.parametrize("settings,reason", [
    (None, "no proxy settings"),
    ({}, "no host"),  # no proxy_enabled counts as enabled
    ({**ON, "proxy_url": ""}, "no host"),
    ({**ON, "proxy_url": "  "}, "no host"),
    ({**ON, "proxy_url": "http://proxy"}, "not a host"),
    ({**ON, "proxy_url": "user@proxy"}, "not a host"),
    ({**ON, "proxy_port": ""}, "no port"),
    ({**ON, "proxy_port": "abc"}, "1 to 65535"),
    ({**ON, "proxy_port": "0"}, "1 to 65535"),
    ({**ON, "proxy_port": "65536"}, "1 to 65535"),
    ({**ON, "proxy_type": "ftp"}, "'ftp' is not supported"),
    ({**ON, "proxy_username": "u"}, "user name but no password"),
    ({**ON, "proxy_password": "p"}, "password but no user name"),
    ({**ON, "proxy_enabled": "maybe"}, "neither on nor off"),
])
def test_enabled_but_unusable_refuses(settings, reason):
    with pytest.raises(ProxySettingsError) as e:
        botocore_proxies(settings)
    assert reason in str(e.value) and "Proxy settings unusable" in str(e.value)


@pytest.mark.parametrize("ptype,rdns,scheme", [
    ("socks5", "0", "socks5"), ("socks5", "1", "socks5h"),
    ("socks4", "0", "socks4"), ("socks4", "1", "socks4a"),
    ("http", "1", "http"), ("https", "0", "https"),
])
def test_type_and_remote_dns_pick_the_scheme(ptype, rdns, scheme):
    got = botocore_proxies({"proxy_url": "p", "proxy_port": "1080", "proxy_type": ptype, "proxy_rdns": rdns,
                            "proxy_username": "u", "proxy_password": "x@y:z"})
    assert got["http"] == got["https"]
    parts = urllib.parse.urlsplit(got["https"])
    assert parts.scheme == scheme and parts.hostname == "p" and parts.port == 1080
    assert urllib.parse.unquote(parts.password) == "x@y:z"
