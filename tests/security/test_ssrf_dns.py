"""Adversarial DNS rebinding, mixed-record, and transport-pinning SSRF tests."""

from __future__ import annotations

import http.server
import socket
import threading

import pytest

from nodaroo.mcp import McpServer, validate_mcp_destination


def test_dns_rebinding_cannot_redirect_socket_to_loopback(monkeypatch):
    """Even if a hostile DNS server flips to 127.0.0.1 on a second lookup,
    transport must pin and connect only to the originally validated IP."""
    lookups = {"n": 0}
    connected_targets: list[tuple[str, int]] = []

    def rebinding_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        lookups["n"] += 1
        ip = "93.184.216.34" if lookups["n"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    class FakeSocket:
        def settimeout(self, t):
            pass

        def setsockopt(self, level, optname, value):
            pass

        def sendall(self, data):
            pass

        def makefile(self, mode="r", buffering=None):
            import io

            if "r" in mode:
                payload = b'{"jsonrpc":"2.0","result":{}}'
                return io.BytesIO(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
                    + payload
                )
            return io.BytesIO()

        def close(self):
            pass

    def fake_create_connection(address, timeout=None, source_address=None):
        connected_targets.append(address)
        return FakeSocket()

    monkeypatch.setattr(socket, "getaddrinfo", rebinding_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", fake_create_connection)

    srv = McpServer({"name": "rebind", "url": "http://rebind.example/mcp", "tools": ["t"]})
    res = srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert res == {"jsonrpc": "2.0", "result": {}}
    # Crucial security invariant: only 1 DNS lookup occurred and socket connected
    # strictly to the validated public IP (never 127.0.0.1).
    assert lookups["n"] == 1
    assert connected_targets == [("93.184.216.34", 80)]


def test_https_pinned_connection_preserves_sni_and_host_header(monkeypatch):
    """HTTPS transport must connect TCP to pinned IP while verifying TLS SNI
    and sending HTTP Host header for the original hostname."""
    import io
    import ssl

    observed = {"connect_target": None, "sni": None, "sent": b""}

    class FakeWrappedSock:
        def settimeout(self, t):
            pass

        def sendall(self, data):
            observed["sent"] += data

        def makefile(self, mode="r", buffering=None):
            if "r" in mode:
                payload = b'{"jsonrpc":"2.0","result":{"ok":true}}'
                return io.BytesIO(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
                    + payload
                )
            return io.BytesIO()

        def close(self):
            pass

    class FakeContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, sock, server_hostname=None):
            observed["sni"] = server_hostname
            return FakeWrappedSock()

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0, proto=0, flags=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda addr, timeout=None, source_address=None: (
            observed.__setitem__("connect_target", addr) or FakeWrappedSock()
        ),
    )
    monkeypatch.setattr(ssl, "create_default_context", lambda: FakeContext())

    srv = McpServer(
        {"name": "tls", "url": "https://mcp.example/mcp", "tools": ["t"]}
    )
    res = srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert res == {"jsonrpc": "2.0", "result": {"ok": True}}
    assert observed["connect_target"] == ("93.184.216.34", 443)
    assert observed["sni"] == "mcp.example"
    assert b"Host: mcp.example\r\n" in observed["sent"]


def test_mixed_public_and_private_dns_records_rejected(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0, proto=0, flags=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
        ],
    )
    with pytest.raises(ValueError, match="restricted IP"):
        validate_mcp_destination(
            "https://dual-stack.example/mcp", allow_private=False, resolve_dns=True
        )


def test_dns_failure_raises_runtime_error(monkeypatch):
    def fail_dns(*args, **kwargs):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    with pytest.raises(RuntimeError, match="DNS resolution failed"):
        validate_mcp_destination(
            "https://nonexistent.example/mcp", allow_private=False, resolve_dns=True
        )


def test_controlled_local_server_allowed_only_with_explicit_opt_in():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"ping"}]}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/mcp"
        with pytest.raises(ValueError):
            McpServer({"name": "local", "url": url, "tools": ["ping"]})

        srv = McpServer(
            {"name": "local", "url": url, "tools": ["ping"], "allowPrivate": True}
        )
        tools = srv.connect()
        assert "ping" in tools
    finally:
        server.shutdown()
        server.server_close()
