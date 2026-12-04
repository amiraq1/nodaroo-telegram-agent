"""MCP client: config validation, bounded I/O, retry safety, allowlist."""

import json
import urllib.error

import pytest


def _write_config(m, servers):
    m.MCP_CONFIG_FILE.write_text(json.dumps({"servers": servers}), encoding="utf-8")


def _fake_urlopen(body=b"", session="sess-1", calls=None, exc=None):
    class Response:
        headers = {"Mcp-Session-Id": session}

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return False

        def read(self, amount=-1):
            return body

    def opener(request, timeout=None):
        if calls is not None:
            calls.append(request)
        if exc is not None:
            raise exc
        return Response()

    return opener


def test_rejects_non_http_scheme(bot_mod):
    m = bot_mod
    _write_config(m, [{"name": "bad", "url": "file:///etc/passwd",
                       "tools": ["read"]}])
    assert m.load_mcp_servers() == []


def test_rejects_missing_hostname(bot_mod):
    m = bot_mod
    _write_config(m, [{"name": "bad", "url": "https://", "tools": ["x"]}])
    assert m.load_mcp_servers() == []


def test_requires_tool_allowlist(bot_mod):
    m = bot_mod
    _write_config(m, [{"name": "open", "url": "https://mcp.example/mcp"}])
    assert m.load_mcp_servers() == []


def test_accepts_https_with_allowlist(bot_mod):
    m = bot_mod
    _write_config(m, [{"name": "ok", "url": "https://mcp.example/mcp",
                       "tools": ["web_search"]}])
    servers = m.load_mcp_servers()
    assert len(servers) == 1
    assert servers[0].allowed == ["web_search"]


def test_invalid_json_falls_back_to_default_server(bot_mod):
    m = bot_mod
    m.MCP_CONFIG_FILE.write_text("{oops", encoding="utf-8")
    servers = m.load_mcp_servers()
    assert [server.name for server in servers] == ["parallel"]


def test_non_allowlisted_tool_is_refused(bot_mod):
    m = bot_mod
    server = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                          "tools": ["allowed"]})
    server.tools = {"allowed": {}}
    with pytest.raises(RuntimeError):
        server.call_tool("other", {})


def test_timeout_is_not_retried(bot_mod, monkeypatch):
    """A timed-out tools/call may already have executed: never resend it."""
    m = bot_mod
    server = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                          "tools": ["t"]})
    server.tools = {"t": {}}
    calls = []
    monkeypatch.setattr(m.urllib.request, "urlopen",
                        _fake_urlopen(calls=calls, exc=TimeoutError("slow")))
    with pytest.raises(TimeoutError):
        server.call_tool("t", {})
    assert len(calls) == 1


def test_expired_session_reconnects_once(bot_mod, monkeypatch):
    m = bot_mod
    server = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                          "tools": ["t"]})
    server.tools = {"t": {}}
    calls = []
    state = {"first": True}

    def opener(request, timeout=None):
        calls.append(request)
        if state["first"]:
            state["first"] = False
            raise urllib.error.HTTPError(
                request.full_url, 404, "session expired", {}, None)
        body = (b'{"jsonrpc":"2.0","id":1,"result":{"content":'
                b'[{"type":"text","text":"done"}]}}')
        return _fake_urlopen(body=body, calls=None)(request, timeout)

    monkeypatch.setattr(m.urllib.request, "urlopen", opener)
    assert server.call_tool("t", {}) == "done"
    assert len(calls) >= 2


def test_oversized_response_is_rejected(bot_mod, monkeypatch):
    m = bot_mod
    server = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                          "tools": ["t"]})
    monkeypatch.setattr(m.urllib.request, "urlopen",
                        _fake_urlopen(body=b"x" * 2_500_000))
    with pytest.raises(RuntimeError):
        server._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})


def test_tool_output_is_capped(bot_mod, monkeypatch):
    m = bot_mod
    server = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                          "tools": ["t"]})
    server.tools = {"t": {}}
    body = json.dumps({"jsonrpc": "2.0", "id": 1,
                       "result": {"content": [{"type": "text",
                                               "text": "ط" * 30000}]}}).encode()
    monkeypatch.setattr(m.urllib.request, "urlopen", _fake_urlopen(body=body))
    assert len(server.call_tool("t", {})) <= m.MCP_MAX_RESULT_CHARS


def test_declaration_cache_not_poisoned_by_transient_failure(bot_mod, monkeypatch):
    """A failed connect must not permanently report 'MCP unavailable'."""
    m = bot_mod
    server = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                          "tools": ["t"]})
    monkeypatch.setattr(m, "MCP_SERVERS", [server])
    attempts = {"n": 0}

    def failing_connect():
        attempts["n"] += 1
        raise RuntimeError("connect failed")

    monkeypatch.setattr(server, "connect", failing_connect)
    assert m.mcp_declarations() == ([], {})
    assert m._mcp_declarations is None
    monkeypatch.setattr(server, "connect", lambda: {"t": {"name": "t"}})
    declarations, mapping = m.mcp_declarations()
    assert len(declarations) == 1 and "s__t" in mapping
