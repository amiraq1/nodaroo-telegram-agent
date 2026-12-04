"""Real TCP, TLS/SNI, multi-record DNS, IPv6 fallback, redirect, and keep-alive tests."""

from __future__ import annotations

import datetime
import http.server
import io
import ipaddress
import socket
import ssl
import threading
import urllib.error
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import nodaroo.mcp as mcp_mod
from nodaroo.mcp import McpServer, validate_mcp_destination


def _build_ca_and_leaf(
    tmp_path: Path,
    dns_names: list[str],
    ip_addrs: list[str] = (),
) -> tuple[Path, Path, Path]:
    """Generate an ephemeral test CA and leaf cert signed by that CA."""
    now = datetime.datetime.now(datetime.UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Nodaroo Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    san_entries: list[x509.GeneralName] = [x509.DNSName(n) for n in dns_names]
    san_entries.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_addrs)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = tmp_path / "ca.pem"
    cert_pem = tmp_path / "leaf.pem"
    key_pem = tmp_path / "leaf.key"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, cert_pem, key_pem


class _FakeHttpSock:
    def __init__(self, body: bytes):
        self._body = body

    def settimeout(self, t):
        pass

    def setsockopt(self, level, optname, value):
        pass

    def sendall(self, data):
        pass

    def makefile(self, mode="r", buffering=None):
        if "r" in mode:
            return io.BytesIO(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(self._body)}\r\n\r\n".encode("ascii")
                + self._body
            )
        return io.BytesIO()

    def close(self):
        pass


# ----------------------------------------- Phase 1: Multiple DNS Records ---
@pytest.mark.parametrize(
    ("records", "expected_ok"),
    [
        (["93.184.216.34"], True),
        (["93.184.216.34", "93.184.216.35"], True),
        (["2606:2800:220:1:248:1893:25c8:1946"], True),
        (
            [
                "2606:2800:220:1:248:1893:25c8:1946",
                "2606:2800:220:1:248:1893:25c8:1947",
            ],
            True,
        ),
        (["93.184.216.34", "10.0.0.5"], False),
        (["93.184.216.34", "::1"], False),
        (["2606:2800:220:1:248:1893:25c8:1946", "169.254.169.254"], False),
        (["93.184.216.34", "93.184.216.34"], True),
    ],
)
def test_multiple_dns_record_policies(monkeypatch, records, expected_ok):
    def fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        out = []
        for addr in records:
            fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
            sa = (addr, port, 0, 0) if fam == socket.AF_INET6 else (addr, port)
            out.append((fam, socket.SOCK_STREAM, 6, "", sa))
        return out

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    if expected_ok:
        validate_mcp_destination(
            "https://multi.example/mcp", allow_private=False, resolve_dns=True
        )
    else:
        with pytest.raises(ValueError, match="restricted IP"):
            validate_mcp_destination(
                "https://multi.example/mcp", allow_private=False, resolve_dns=True
            )


def test_empty_dns_results_rejected(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [])
    with pytest.raises(RuntimeError, match="no usable IPs"):
        validate_mcp_destination(
            "https://empty.example/mcp", allow_private=False, resolve_dns=True
        )


def test_changing_dns_between_calls_blocks_subsequent_private_ip(monkeypatch):
    call = {"n": 0}

    def flipping_dns(host, port, family=0, type=0, proto=0, flags=0):
        call["n"] += 1
        ip = "93.184.216.34" if call["n"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", flipping_dns)
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda addr, timeout=None, source_address=None: _FakeHttpSock(
            b'{"jsonrpc":"2.0","result":{}}'
        ),
    )
    srv = McpServer({"name": "flip", "url": "http://flip.example/mcp", "tools": ["t"]})
    assert srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) == {
        "jsonrpc": "2.0",
        "result": {},
    }
    with pytest.raises(ValueError, match="restricted IP"):
        srv._post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})


# --------------------------- Phase 3: IPv6 & Validated Multi-IP Fallback ---
def test_ipv6_unreachable_falls_back_only_to_validated_ipv4_without_second_dns(
    monkeypatch,
):
    lookups = {"n": 0}
    attempts: list[tuple[str, int]] = []

    def dual_stack_dns(host, port, family=0, type=0, proto=0, flags=0):
        lookups["n"] += 1
        return [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2606:2800:220:1:248:1893:25c8:1946", port, 0, 0),
            ),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
        ]

    def fake_connect(addr, timeout=None, source_address=None):
        attempts.append(addr)
        if addr[0].startswith("2606:"):
            raise OSError("Network is unreachable")
        return _FakeHttpSock(b'{"jsonrpc":"2.0","result":{"ok":true}}')

    monkeypatch.setattr(socket, "getaddrinfo", dual_stack_dns)
    monkeypatch.setattr(socket, "create_connection", fake_connect)

    srv = McpServer({"name": "ds", "url": "http://ds.example/mcp", "tools": ["t"]})
    res = srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert res == {"jsonrpc": "2.0", "result": {"ok": True}}
    assert lookups["n"] == 1
    assert attempts == [
        ("2606:2800:220:1:248:1893:25c8:1946", 80),
        ("93.184.216.34", 80),
    ]


def test_all_validated_ips_refused_or_timed_out_never_falls_back_to_hostname(
    monkeypatch,
):
    attempts: list[tuple[str, int]] = []

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0, proto=0, flags=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port)),
        ],
    )

    def fail_connect(addr, timeout=None, source_address=None):
        attempts.append(addr)
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", fail_connect)
    srv = McpServer({"name": "down", "url": "http://down.example/mcp", "tools": ["t"]})
    with pytest.raises(urllib.error.URLError):
        srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert attempts == [("93.184.216.34", 80), ("93.184.216.35", 80)]
    assert all(host != "down.example" for host, _ in attempts)


# ------------------------------------ Phase 2: Real Local HTTPS & TLS/SNI ---
def test_real_https_pinned_transport_sni_host_and_cert_validation(
    tmp_path, monkeypatch
):
    """Spin up real local TLS servers with ephemeral CA-signed certs and verify
    pinned-IP TCP connect, SNI, Host header, valid cert pass, wrong-host reject,
    and untrusted-CA reject."""
    good_dir = tmp_path / "c_good"
    wrong_dir = tmp_path / "c_wrong"
    untrusted_dir = tmp_path / "c_untrusted"
    for d in (good_dir, wrong_dir, untrusted_dir):
        d.mkdir()
    ca_pem, good_cert, good_key = _build_ca_and_leaf(good_dir, ["mcp.example"])
    _, wrong_cert, wrong_key = _build_ca_and_leaf(wrong_dir, ["wrong.example"])
    _, untrusted_cert, untrusted_key = _build_ca_and_leaf(
        untrusted_dir, ["mcp.example"]
    )

    observed = {"sni": [], "hosts": [], "peers": []}

    class TlsHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            observed["hosts"].append(self.headers.get("Host"))
            observed["peers"].append(self.client_address[0])
            body = b'{"jsonrpc":"2.0","id":1,"result":{"tls":"ok"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    def start_tls_server(certfile: Path, keyfile: Path):
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
        srv_ctx.sni_callback = lambda sock, name, ctx: observed["sni"].append(name)
        httpd = http.server.HTTPServer(("127.0.0.1", 0), TlsHandler)
        httpd.socket = srv_ctx.wrap_socket(httpd.socket, server_side=True)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        return httpd, httpd.server_address[1]

    client_ctx = ssl.create_default_context(cafile=str(ca_pem))
    assert client_ctx.check_hostname is True
    assert client_ctx.verify_mode == ssl.CERT_REQUIRED

    # Reject insecure SSLContext attempts
    insecure_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    insecure_ctx.check_hostname = False
    insecure_ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="CERT_REQUIRED"):
        McpServer(
            {"name": "badctx", "url": "https://mcp.example/mcp", "tools": ["t"]},
            ssl_context=insecure_ctx,
        )

    good_srv, good_port = start_tls_server(good_cert, good_key)
    wrong_srv, wrong_port = start_tls_server(wrong_cert, wrong_key)
    untrusted_srv, untrusted_port = start_tls_server(untrusted_cert, untrusted_key)

    try:
        # Simulate public DNS returning 127.0.0.1 for local kernel TLS socket
        # while exercising the full pinning + validation code path.
        monkeypatch.setattr(mcp_mod, "_is_restricted_ip", lambda ip: False)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, family=0, type=0, proto=0, flags=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
            ],
        )

        # 1. Valid cert matching mcp.example passes with SNI + Host verified
        mcp_good = McpServer(
            {
                "name": "good",
                "url": f"https://mcp.example:{good_port}/mcp",
                "tools": ["t"],
            },
            ssl_context=client_ctx,
        )
        res = mcp_good._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert res == {"jsonrpc": "2.0", "id": 1, "result": {"tls": "ok"}}
        assert observed["sni"][-1] == "mcp.example"
        assert observed["hosts"][-1] == f"mcp.example:{good_port}"
        assert observed["peers"][-1] == "127.0.0.1"

        # 2. Wrong hostname cert (wrong.example) rejected
        mcp_wrong = McpServer(
            {
                "name": "wrong",
                "url": f"https://mcp.example:{wrong_port}/mcp",
                "tools": ["t"],
            },
            ssl_context=client_ctx,
        )
        with pytest.raises(urllib.error.URLError):
            mcp_wrong._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

        # 3. Untrusted CA cert rejected
        mcp_untrusted = McpServer(
            {
                "name": "untrusted",
                "url": f"https://mcp.example:{untrusted_port}/mcp",
                "tools": ["t"],
            },
            ssl_context=client_ctx,
        )
        with pytest.raises(urllib.error.URLError):
            mcp_untrusted._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    finally:
        for s in (good_srv, wrong_srv, untrusted_srv):
            s.shutdown()
            s.server_close()


# --------------------- Phase 4: Multi-Hop Redirects & Connection Non-Reuse ---
def test_live_multi_hop_redirect_strips_headers_and_closes_connections(monkeypatch):
    """Real two-server redirect chain across ports: verifies cross-origin
    Authorization and Mcp-Session-Id are stripped, each hop uses a fresh TCP
    connection, and loops beyond max_redirections=3 are rejected."""
    seen_b = {"headers": None, "connections": 0}
    seen_a = {"connections": 0}

    class ServerB(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen_b["connections"] += 1
            seen_b["headers"] = {k.lower(): v for k, v in self.headers.items()}
            body = b'{"jsonrpc":"2.0","id":1,"result":{"hop":"b"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    srv_b = http.server.HTTPServer(("127.0.0.1", 0), ServerB)
    port_b = srv_b.server_address[1]

    class ServerA(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            seen_a["connections"] += 1
            self.send_response(302)
            self.send_header("Location", f"http://b.example:{port_b}/final")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    srv_a = http.server.HTTPServer(("127.0.0.1", 0), ServerA)
    port_a = srv_a.server_address[1]

    ta = threading.Thread(target=srv_a.serve_forever, daemon=True)
    tb = threading.Thread(target=srv_b.serve_forever, daemon=True)
    ta.start()
    tb.start()

    try:
        monkeypatch.setattr(mcp_mod, "_is_restricted_ip", lambda ip: False)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, family=0, type=0, proto=0, flags=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
            ],
        )
        monkeypatch.setenv("MCP_TEST_SECRET", "super-secret-bearer-token")
        srv = McpServer(
            {
                "name": "redir",
                "url": f"http://a.example:{port_a}/start",
                "tools": ["t"],
                "auth_env": "MCP_TEST_SECRET",
            }
        )
        srv.session_id = "sess-origin-a"
        out = srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert out == {"jsonrpc": "2.0", "id": 1, "result": {"hop": "b"}}
        assert seen_a["connections"] == 1
        assert seen_b["connections"] == 1
        assert seen_b["headers"] is not None
        assert "authorization" not in seen_b["headers"]
        assert "mcp-session-id" not in seen_b["headers"]
        assert seen_b["headers"].get("connection") == "close"
    finally:
        srv_a.shutdown()
        srv_a.server_close()
        srv_b.shutdown()
        srv_b.server_close()


def test_redirect_loop_bounded_at_three_hops(monkeypatch):
    class LoopHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    srv_loop = http.server.HTTPServer(("127.0.0.1", 0), LoopHandler)
    port = srv_loop.server_address[1]
    t = threading.Thread(target=srv_loop.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setattr(mcp_mod, "_is_restricted_ip", lambda ip: False)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, family=0, type=0, proto=0, flags=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
            ],
        )
        srv = McpServer(
            {"name": "loop", "url": f"http://loop.example:{port}/loop", "tools": ["t"]}
        )
        with pytest.raises(urllib.error.HTTPError):
            srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    finally:
        srv_loop.shutdown()
        srv_loop.server_close()


def test_real_ipv6_loopback_pinned_transport(monkeypatch):
    """Verify actual IPv6 TCP socket transport when OS supports ::1."""
    if not socket.has_ipv6:
        pytest.skip("IPv6 not supported")

    class V6Server(http.server.HTTPServer):
        address_family = socket.AF_INET6

    class V6Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = b'{"jsonrpc":"2.0","id":1,"result":{"v6":true}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    try:
        srv6 = V6Server(("::1", 0), V6Handler)
    except OSError:
        pytest.skip("IPv6 loopback unavailable in this environment")
    port6 = srv6.server_address[1]
    t = threading.Thread(target=srv6.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setattr(mcp_mod, "_is_restricted_ip", lambda ip: False)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, family=0, type=0, proto=0, flags=0: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0))
            ],
        )
        srv = McpServer(
            {"name": "v6", "url": f"http://v6.example:{port6}/mcp", "tools": ["t"]}
        )
        out = srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert out == {"jsonrpc": "2.0", "id": 1, "result": {"v6": True}}
    finally:
        srv6.shutdown()
        srv6.server_close()
