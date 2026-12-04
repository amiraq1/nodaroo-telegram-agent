"""Adversarial redirect SSRF, downgrade, and header-leak tests."""

from __future__ import annotations

import socket
import urllib.parse
import urllib.request

import pytest

from nodaroo.mcp import _ValidatingRedirectHandler


def _mock_public_dns(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0, proto=0, flags=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )


@pytest.mark.parametrize(
    "redirect_target",
    [
        "http://127.0.0.1/admin",
        "http://10.0.0.1/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.1/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/admin",
        "http://2130706433/admin",
        "http://0x7f.1/admin",
        "file:///etc/passwd",
        "/relative/../../secret",
    ],
)
def test_redirect_handler_blocks_restricted_and_relative_hops(
    monkeypatch, redirect_target
):
    _mock_public_dns(monkeypatch)
    handler = _ValidatingRedirectHandler(allow_private=False)
    req = urllib.request.Request(
        "https://mcp.example/mcp",
        headers={
            "Authorization": "Bearer super-secret-token",
            "Mcp-Session-Id": "sess-secret-123",
        },
    )
    resolved_target = urllib.parse.urljoin(req.full_url, redirect_target)
    if resolved_target == "https://mcp.example/secret":
        # Same-origin relative path to public host is allowed
        hop = handler.redirect_request(req, None, 307, "Temp", {}, resolved_target)
        assert hop is not None
    else:
        with pytest.raises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, resolved_target)


def test_redirect_blocks_https_to_http_downgrade(monkeypatch):
    _mock_public_dns(monkeypatch)
    handler = _ValidatingRedirectHandler(allow_private=False)
    req = urllib.request.Request(
        "https://mcp.example/mcp",
        headers={"Authorization": "Bearer secret"},
    )
    with pytest.raises(ValueError, match="downgrade"):
        handler.redirect_request(
            req, None, 302, "Found", {}, "http://mcp.example/mcp"
        )


def test_redirect_strips_auth_and_session_across_origins(monkeypatch):
    _mock_public_dns(monkeypatch)
    handler = _ValidatingRedirectHandler(allow_private=False)
    req = urllib.request.Request(
        "https://mcp.example/mcp",
        headers={
            "Authorization": "Bearer secret-token",
            "Mcp-Session-Id": "sess-12345",
        },
    )
    hop = handler.redirect_request(
        req, None, 307, "Temp", {}, "https://cdn.other.example/mcp"
    )
    assert hop is not None
    assert not hop.has_header("Authorization")
    assert not hop.has_header("Mcp-Session-Id")


def test_redirect_rejects_embedded_credentials(monkeypatch):
    _mock_public_dns(monkeypatch)
    handler = _ValidatingRedirectHandler(allow_private=False)
    req = urllib.request.Request("https://mcp.example/mcp")
    with pytest.raises(ValueError, match="credentials"):
        handler.redirect_request(
            req, None, 302, "Found", {}, "https://admin:pass@other.example/mcp"
        )


def test_live_local_redirect_to_loopback_blocked_end_to_end(monkeypatch):
    """End-to-end transport test: a server returning 302 -> 127.0.0.1 is blocked
    before any socket connection to the redirect target occurs."""
    import io

    connected: list[tuple[str, int]] = []

    class RedirectSock:
        def settimeout(self, t):
            pass

        def setsockopt(self, level, optname, value):
            pass

        def sendall(self, data):
            pass

        def makefile(self, mode="r", buffering=None):
            if "r" in mode:
                return io.BytesIO(
                    b"HTTP/1.1 302 Found\r\n"
                    b"Location: http://127.0.0.1:9999/secret\r\n"
                    b"Content-Length: 0\r\n\r\n"
                )
            return io.BytesIO()

        def close(self):
            pass

    _mock_public_dns(monkeypatch)
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda addr, timeout=None, source_address=None: (
            connected.append(addr) or RedirectSock()
        ),
    )

    from nodaroo.mcp import McpServer

    srv = McpServer({"name": "redir", "url": "http://mcp.example/mcp", "tools": ["t"]})
    with pytest.raises(ValueError, match="restricted"):
        srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert connected == [("93.184.216.34", 80)]
