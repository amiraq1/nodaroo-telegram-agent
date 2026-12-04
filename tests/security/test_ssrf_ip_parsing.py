"""Adversarial ambiguous IPv4, IPv6 transition, userinfo, and port SSRF tests."""

from __future__ import annotations

import pytest

from nodaroo.mcp import validate_mcp_destination


@pytest.mark.parametrize(
    "ambiguous_url",
    [
        "http://127.0.0.1/mcp",
        "http://2130706433/mcp",
        "http://0x7f.1/mcp",
        "http://0x7f000001/mcp",
        "http://0177.0.0.1/mcp",
        "http://127.1/mcp",
        "http://0.0.0.0/mcp",
        "http://[::1]/mcp",
        "http://[::ffff:127.0.0.1]/mcp",
        "http://[::ffff:0:127.0.0.1]/mcp",
        "http://[64:ff9b::127.0.0.1]/mcp",
        "http://[2002:7f00:1::]/mcp",
        "http://[fe80::1%eth0]/mcp",
        "http://[fe80::1%25eth0]/mcp",
        "http://[fc00::1]/mcp",
        "http://[::]/mcp",
        "https://user:pass@93.184.216.34/mcp",
        "https://93.184.216.34:99999/mcp",
        "https://93.184.216.34:abc/mcp",
        "https://evil..example/mcp",
        "ftp://93.184.216.34/mcp",
    ],
)
def test_ambiguous_and_malformed_destinations_rejected(ambiguous_url):
    with pytest.raises(ValueError):
        validate_mcp_destination(ambiguous_url, allow_private=False, resolve_dns=False)


def test_public_canonical_ips_allowed():
    validate_mcp_destination("https://93.184.216.34/mcp", allow_private=False, resolve_dns=False)
    validate_mcp_destination(
        "https://[2606:2800:220:1:248:1893:25c8:1946]/mcp",
        allow_private=False,
        resolve_dns=False,
    )
