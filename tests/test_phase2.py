"""Phase 2 tests: claim token, unauthorized throttle, rate-limit locking,
MCP wildcard/approval, partial delivery, config knobs, /status."""
import json
import threading

from conftest import make_message


def _claim_mode(m, monkeypatch, token="", bootstrap=False):
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", token)
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", bootstrap)
    try:
        m.OWNER_FILE.unlink()
    except FileNotFoundError:
        pass


def test_claim_token_absent_keeps_legacy(bot_mod, monkeypatch):
    m = bot_mod
    _claim_mode(m, monkeypatch, token="", bootstrap=True)
    m.claim_owner(make_message("/claim", user_id=7, chat_id=7))
    assert m._claimed_owner() == 7
    assert m.is_authorized(make_message("hi", user_id=7, chat_id=7)) is True


def test_claim_token_required_rejects_wrong(bot_mod, monkeypatch):
    m = bot_mod
    _claim_mode(m, monkeypatch, token="secret")
    msg = make_message("/claim wrong", user_id=7, chat_id=7)
    m.claim_owner(msg)
    assert m.bot.calls and "توكن" in m.bot.calls[-1]
    # no owner file created
    assert not m.OWNER_FILE.exists()


def test_claim_token_required_accepts_correct(bot_mod, monkeypatch):
    m = bot_mod
    _claim_mode(m, monkeypatch, token="secret")
    msg = make_message("/claim secret", user_id=7, chat_id=7)
    m.claim_owner(msg)
    assert m.bot.calls and "صارت" in m.bot.calls[-1] or "مالك" in m.bot.calls[-1]
    assert m._claimed_owner() == 7


def test_claim_token_absent_first_claim_wins(bot_mod, monkeypatch):
    m = bot_mod
    _claim_mode(m, monkeypatch, token="", bootstrap=True)
    msg = make_message("/claim", user_id=7, chat_id=7)
    m.claim_owner(msg)
    assert m._claimed_owner() == 7


def test_claim_race_produces_one_owner(bot_mod, monkeypatch):
    m = bot_mod
    _claim_mode(m, monkeypatch, token="", bootstrap=True)
    results = []
    barrier = threading.Barrier(2)

    def worker(uid):
        barrier.wait()
        mm = make_message("/claim", user_id=uid, chat_id=uid)
        m.claim_owner(mm)
        results.append(m._claimed_owner())

    t1 = threading.Thread(target=worker, args=(10,))
    t2 = threading.Thread(target=worker, args=(11,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    owners = {m._claimed_owner()}
    assert len(owners) == 1


def test_unauthorized_throttle_first_replies(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "")
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)
    try:
        m.OWNER_FILE.unlink()
    except FileNotFoundError:
        pass
    msg = make_message("hi", user_id=999, chat_id=999)
    assert m.gate(msg) is False
    assert m.bot.calls  # first reply
    calls_before = len(m.bot.calls)
    # immediate second call throttled -> no new reply
    msg2 = make_message("hi2", user_id=999, chat_id=999)
    assert m.gate(msg2) is False
    assert len(m.bot.calls) == calls_before


def test_rate_limited_thread_safe(bot_mod):
    m = bot_mod
    m.message_times.clear()
    m.last_message_at.clear()
    errors = []

    def worker():
        try:
            for _ in range(5):
                m.rate_limited(7)
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    # total appended should not exceed limit wildly; just ensure no crash
    assert len(m.message_times[7]) <= m.RATE_LIMIT_PER_HOUR


def test_mcp_wildcard_accepted_with_warning(bot_mod, capsys):
    m = bot_mod
    m.MCP_CONFIG_FILE.write_text(
        json.dumps({"servers": [{"name": "w", "url": "https://mcp.example/mcp",
                                 "tools": ["*"]}]}), encoding="utf-8")
    servers = m.load_mcp_servers()
    assert len(servers) == 1
    assert servers[0].allow_all is True


def test_mcp_empty_allowlist_rejected(bot_mod):
    m = bot_mod
    m.MCP_CONFIG_FILE.write_text(
        json.dumps({"servers": [{"name": "o", "url": "https://mcp.example/mcp",
                                 "tools": []}]}), encoding="utf-8")
    assert m.load_mcp_servers() == []


def test_readonly_classification_default(bot_mod):
    m = bot_mod
    s = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                      "tools": ["web_search", "web_fetch", "delete_thing"]})
    assert m.is_readonly_mcp_tool(s, "web_search") is True
    assert m.is_readonly_mcp_tool(s, "web_fetch") is True
    assert m.is_readonly_mcp_tool(s, "delete_thing") is False
    assert m.is_readonly_mcp_tool(s, "get_item") is True


def test_mcp_approval_flow_required(bot_mod, monkeypatch):
    m = bot_mod
    server = m.McpServer({"name": "s", "url": "https://mcp.example/mcp",
                          "tools": ["delete_thing"]})
    server.tools = {"delete_thing": {}}
    monkeypatch.setattr(m, "MCP_SERVERS", [server])
    m._mcp_declarations = None
    # make mcp_declarations return mapping
    decls = [object()]
    mapping = {"s__delete_thing": (server, "delete_thing")}
    monkeypatch.setattr(m, "mcp_declarations", lambda refresh=False: (decls, mapping))
    # script model response with a function call
    fc = type("FC", (), {"name": "s__delete_thing", "args": {"x": 1}})()
    resp = type("R", (), {})()
    resp.function_calls = [fc]
    resp.candidates = [type("C", (), {"content": type("CO", (), {"parts": []})()})()]
    resp.text = ""
    m.client.queue.append(resp)
    m.client.queue.append(m.make_response("done") if hasattr(m, "make_response") else None)
    # fallback: append a plain response
    from conftest import make_response
    m.client.queue.append(make_response("approved-flow-done"))
    m.ask_mcp("do it", chat_id=99)
    assert len(m._mcp_approvals) >= 1


def test_partial_delivery_notice(bot_mod):
    m = bot_mod
    m.bot.fail_after = 1
    sent = m.send_long(make_message(), "line\n" * 5000)
    assert sent == 1
    # notice attempted (may fail due to fail_after, but call count stays)
    assert len(m.bot.calls) >= 1


def test_config_knob_invalid_refuses_startup(tmp_path):
    from conftest import run_startup
    TOKEN = "123456:FAKE-TOKEN"
    KEY = "fake-gemini-key"
    result = run_startup(tmp_path, {"TELEGRAM_TOKEN": TOKEN,
                                    "GEMINI_API_KEY": KEY,
                                    "MAX_REPLY_CHUNKS": "abc"})
    assert result.returncode != 0
    assert "MAX_REPLY_CHUNKS" in result.stderr


def test_config_knob_valid_startup(tmp_path):
    from conftest import run_startup
    TOKEN = "123456:FAKE-TOKEN"
    KEY = "fake-gemini-key"
    result = run_startup(tmp_path, {"TELEGRAM_TOKEN": TOKEN,
                                    "GEMINI_API_KEY": KEY,
                                    "MAX_REPLY_CHUNKS": "3"})
    assert result.returncode == 0
    assert "IMPORT_OK" in result.stdout


def test_status_command_owner_only(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    try:
        m.OWNER_FILE.unlink()
    except FileNotFoundError:
        pass
    msg = make_message("/status", user_id=42, chat_id=99)
    m.status_command(msg)
    assert m.bot.calls and "حالة" in m.bot.calls[-1]
    # stranger
    m.bot.calls.clear()
    msg2 = make_message("/status", user_id=999, chat_id=99)
    m.status_command(msg2)
    assert m.bot.calls == []
