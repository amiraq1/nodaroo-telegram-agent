"""Adversarial MCP tool execution, approval lifecycle, and schema-abuse tests."""

from __future__ import annotations

import json
import urllib.error
from types import SimpleNamespace

import pytest

from conftest import make_message, make_response


def test_non_list_readonly_string_cannot_mark_all_tools_readonly(bot_mod):
    m = bot_mod
    srv = m.McpServer(
        {
            "name": "s",
            "url": "https://mcp.example/mcp",
            "tools": ["delete_db"],
            "readOnly": "*all*",
        }
    )
    assert m.is_readonly_mcp_tool(srv, "delete_db") is False


def test_unknown_tool_and_malformed_args_blocked(bot_mod, monkeypatch):
    m = bot_mod
    srv = m.McpServer(
        {"name": "s", "url": "https://mcp.example/mcp", "tools": ["get_info"]}
    )
    srv.tools = {"get_info": {}}
    decls = [object()]
    mapping = {"s__get_info": (srv, "get_info")}
    monkeypatch.setattr(m, "mcp_declarations", lambda refresh=False: (decls, mapping))

    fc_unknown = SimpleNamespace(name="s__evil_drop", args={"x": 1})
    fc_bad_args = SimpleNamespace(name="s__get_info", args="not-a-dict")
    resp = SimpleNamespace(
        text="",
        function_calls=[fc_unknown, fc_bad_args],
        candidates=[SimpleNamespace(content=SimpleNamespace(parts=[]))],
    )
    m.client.queue = [resp, make_response("handled")]
    out = m.ask_mcp("run", chat_id=99)
    assert out == "handled"
    # Verify both function responses returned error notices without executing tools
    gen_call = m.client.gen_calls[-1]
    fn_parts = gen_call.contents[-1].parts
    assert "غير معروفة" in fn_parts[0].function_response["response"]["result"]
    assert "غير صالحة" in fn_parts[1].function_response["response"]["result"]


def test_500_and_connection_reset_never_retried_by_call_tool(bot_mod, monkeypatch):
    m = bot_mod
    srv = m.McpServer(
        {"name": "s", "url": "https://mcp.example/mcp", "tools": ["t"]}
    )
    srv.tools = {"t": {}}
    calls = {"n": 0}

    def fail_500(req, timeout=None):
        calls["n"] += 1
        raise urllib.error.HTTPError(req.full_url, 500, "internal error", {}, None)

    monkeypatch.setattr(m.urllib.request, "urlopen", fail_500)
    with pytest.raises(urllib.error.HTTPError):
        srv.call_tool("t", {})
    assert calls["n"] == 1

    calls["n"] = 0

    def fail_drop(req, timeout=None):
        calls["n"] += 1
        raise ConnectionResetError("connection dropped")

    monkeypatch.setattr(m.urllib.request, "urlopen", fail_drop)
    with pytest.raises(ConnectionResetError):
        srv.call_tool("t", {})
    assert calls["n"] == 1


def test_duplicate_server_names_in_mcp_json_rejected(bot_mod):
    m = bot_mod
    m.MCP_CONFIG_FILE.write_text(
        json.dumps(
            {
                "servers": [
                    {"name": "dup", "url": "https://a.example/mcp", "tools": ["a"]},
                    {"name": "dup", "url": "https://b.example/mcp", "tools": ["b"]},
                ]
            }
        ),
        encoding="utf-8",
    )
    servers = m.load_mcp_servers()
    assert len(servers) == 1
    assert servers[0].url == "https://a.example/mcp"


def test_expired_approval_cannot_be_executed(bot_mod, monkeypatch):
    m = bot_mod
    srv = m.McpServer(
        {"name": "s", "url": "https://mcp.example/mcp", "tools": ["delete_item"]}
    )
    srv.tools = {"delete_item": {}}
    executed = {"n": 0}
    monkeypatch.setattr(srv, "call_tool", lambda name, args: executed.__setitem__("n", 1) or "ok")
    monkeypatch.setattr(m, "MCP_SERVERS", [srv])

    aid = m.create_mcp_approval(99, "s", "delete_item", {"id": 1})
    m._mcp_approvals[aid]["created"] -= m.MCP_APPROVAL_TTL + 10
    m.approve_mcp_tool(make_message(f"/approve {aid}", user_id=42, chat_id=99))
    assert executed["n"] == 0
    assert "انتهت" in m.bot.calls[-1]


def test_stranger_cannot_approve_or_deny_pending_mutation(bot_mod):
    m = bot_mod
    aid = m.create_mcp_approval(99, "s", "delete_item", {"id": 1})
    m.approve_mcp_tool(make_message(f"/approve {aid}", user_id=999, chat_id=99))
    m.deny_mcp_tool(make_message(f"/deny {aid}", user_id=999, chat_id=99))
    assert m.get_mcp_approval(aid) is not None
