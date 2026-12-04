"""Comprehensive offline regression tests for security, concurrency, MCP, Gemini, memory, and UX."""

from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import pytest

from conftest import make_message, make_response, run_startup


# ------------------------------------------------ Config & Auth (A, B, C, D) ---
def test_partial_invalid_allowed_ids_refuses_startup(tmp_path):
    res = run_startup(
        tmp_path,
        {
            "TELEGRAM_TOKEN": "123456:FAKE-TOKEN",
            "GEMINI_API_KEY": "fake-gemini-key",
            "ALLOWED_USER_IDS": "42, typo",
        },
    )
    assert res.returncode != 0
    assert "ALLOWED_USER_IDS" in res.stderr


def test_bot_py_none_and_bool_constants_ignored(tmp_path):
    bot_py = (
        'TELEGRAM_TOKEN = None\n'
        'GEMINI_API_KEY = "fake-gemini-key"\n'
        'ALLOWED_USER_IDS = None\n'
    )
    res = run_startup(tmp_path, {}, bot_py=bot_py)
    assert res.returncode != 0
    assert "TELEGRAM_TOKEN" in res.stderr


def test_corrupt_owner_file_blocks_claim_takeover(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "")
    m.OWNER_FILE.write_text("{corrupt", encoding="utf-8")

    # gate must stay silent (must not invite /claim)
    assert m.gate(make_message("hi", user_id=999, chat_id=999)) is False
    assert m.bot.calls == []

    # /claim must refuse to overwrite corrupt owner.json
    m.claim_owner(make_message("/claim", user_id=999, chat_id=999))
    assert m.OWNER_FILE.read_text(encoding="utf-8") == "{corrupt"
    assert m._claimed_owner() is None


def test_claim_token_bruteforce_is_rate_limited(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "top-secret-token")
    monkeypatch.setattr(m, "COOLDOWN_SECONDS", 60)
    try:
        m.OWNER_FILE.unlink()
    except FileNotFoundError:
        pass

    m.claim_owner(make_message("/claim wrong1", user_id=77, chat_id=77))
    assert "توكن" in m.bot.calls[-1]
    m.claim_owner(make_message("/claim top-secret-token", user_id=77, chat_id=77))
    assert "محاولات كثيرة" in m.bot.calls[-1]
    assert m._claimed_owner() is None


def test_bot_sender_and_missing_user_rejected(bot_mod):
    m = bot_mod
    bot_msg = SimpleNamespace(
        text="/status",
        from_user=SimpleNamespace(id=42, is_bot=True),
        chat=SimpleNamespace(id=99, type="private"),
    )
    no_user = SimpleNamespace(
        text="/status",
        from_user=None,
        chat=SimpleNamespace(id=99, type="private"),
    )
    assert m.is_authorized(bot_msg) is False
    assert m.is_authorized(no_user) is False
    m.send_my_id(no_user)
    assert m.bot.calls == []


def test_myid_throttled_for_strangers(bot_mod):
    m = bot_mod
    m.send_my_id(make_message("/myid", user_id=999, chat_id=999))
    m.send_my_id(make_message("/myid", user_id=999, chat_id=999))
    assert len(m.bot.calls) == 1


def test_all_sensitive_commands_require_authorization(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    stranger_id = 999
    handlers = [
        (m.send_help, "/help"),
        (m.list_models, "/models"),
        (m.clear_memory, "/clear"),
        (m.remember_command, "/remember secret"),
        (m.memory_command, "/memory"),
        (m.forget_command, "/forget all"),
        (m.agents_status, "/agents"),
        (m.list_skills, "/skills"),
        (m.set_skill, "/skill coding"),
        (m.handle_mcp, "/mcp tools"),
        (m.approve_mcp_tool, "/approve abc"),
        (m.deny_mcp_tool, "/deny abc"),
        (m.handle_tool_command, "/code print(1)"),
        (m.status_command, "/status"),
        (m.handle_message, "hello"),
    ]
    for fn, text in handlers:
        fn(make_message(text, user_id=stranger_id, chat_id=stranger_id))
    assert m.bot.calls == []
    assert m.client.sends == []
    assert m.client.gen_calls == []


# ---------------------------------------------- Secrets & Redaction (G, I) ---
def test_redact_secrets_covers_modern_tokens_and_runtime_values(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setenv("CUSTOM_MCP_BEARER", "mcp_live_secret_value_99")
    srv = m.McpServer(
        {
            "name": "priv",
            "url": "https://mcp.example/mcp",
            "tools": ["web_search"],
            "auth_env": "CUSTOM_MCP_BEARER",
        }
    )
    monkeypatch.setattr(m, "MCP_SERVERS", [srv])

    samples = [
        f"tg={m.TELEGRAM_TOKEN}",
        f"gm={m.GEMINI_API_KEY}",
        "mcp=mcp_live_secret_value_99",
        "gh=github_pat_11ABCDEF0123456789_xyz987654321",
        "gho=gho_0123456789abcdefghij1234",
        "gl=glpat-0123456789abcdefghij",
        "aws=ASIAIOSFODNN7EXAMPLE",
        "hf=hf_0123456789abcdefghij1234",
        "url=https://api.example.com/v1?api_key=supersecret123&x=1",
        "hdr=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    ]
    for sample in samples:
        redacted = m.redact_secrets(sample)
        assert "[redacted]" in redacted
        assert "supersecret123" not in redacted
        assert "mcp_live_secret_value_99" not in redacted
        assert "github_pat_" not in redacted


def test_memory_refuses_modern_secrets_and_redacts_legacy_in_prompt(bot_mod):
    m = bot_mod
    for token in (
        "github_pat_11ABCDEF0123456789_xyz987654321",
        "glpat-0123456789abcdefghij",
        "hf_0123456789abcdefghij1234",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    ):
        ok, _ = m.remember_note(1, f"my token {token}")
        assert ok is False

    # Simulate legacy memory.json containing a secret directly
    m.MEMORY_FILE.write_text(
        json.dumps({"7": ["old key ghp_0123456789abcdefghij1234"]}),
        encoding="utf-8",
    )
    prompt = m.effective_system_prompt(7)
    assert "ghp_0123456789abcdefghij1234" not in prompt
    assert "[redacted]" in prompt


# ---------------------------------------- Concurrency, State, & Memory (F, H, V) ---
def test_concurrent_ask_agent_on_same_chat_is_serialized(bot_mod):
    m = bot_mod
    active = {"count": 0, "max": 0}
    gate_lock = threading.Lock()
    entered_first = threading.Event()

    def slow_result():
        with gate_lock:
            active["count"] += 1
            active["max"] = max(active["max"], active["count"])
        entered_first.set()
        time.sleep(0.05)
        with gate_lock:
            active["count"] -= 1
        return make_response("ok")

    m.client.queue = [slow_result, slow_result]
    errors = []

    def worker(idx):
        try:
            m.ask_agent(101, f"msg {idx}")
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=worker, args=(1,))
    t2 = threading.Thread(target=worker, args=(2,))
    t1.start()
    assert entered_first.wait(timeout=2)
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)
    assert not errors
    assert active["max"] == 1
    assert m.chat_turns[101] == 2


def test_lru_eviction_keeps_recently_active_earliest_chat(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "MAX_TRACKED_CHATS", 3)
    m.ask_agent(1, "hello")
    m.ask_agent(2, "hello")
    m.ask_agent(3, "hello")
    # Touch chat 1 so chat 2 becomes the least-recently-used
    m.ask_agent(1, "still active")
    # Adding chat 4 (with keep_chat_id=4) must evict chat 2, NOT chat 1
    m.ask_agent(4, "new chat")
    assert (1, True) in m.user_chats
    assert (2, True) not in m.user_chats
    assert (3, True) in m.user_chats
    assert (4, True) in m.user_chats


def test_multiple_corrupt_memory_backups_in_same_second_preserved(bot_mod):
    m = bot_mod
    m.MEMORY_FILE.write_text("{bad1", encoding="utf-8")
    assert m.memory_notes(1) == []
    m.MEMORY_FILE.write_text("{bad2", encoding="utf-8")
    assert m.memory_notes(1) == []
    backups = sorted(m.MEMORY_FILE.parent.glob("memory.json.corrupt-*"))
    assert len(backups) == 2
    contents = {p.read_text(encoding="utf-8") for p in backups}
    assert contents == {"{bad1", "{bad2"}


def test_forget_last_note_removes_empty_chat_key_and_caps_chats(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "MEMORY_MAX_CHATS", 2)
    m.remember_note(1, "one")
    m.remember_note(2, "two")
    m.remember_note(3, "three")
    store = json.loads(m.MEMORY_FILE.read_text(encoding="utf-8"))
    assert set(store.keys()) == {"2", "3"}
    m.forget_notes(2, "1")
    store_after = json.loads(m.MEMORY_FILE.read_text(encoding="utf-8"))
    assert "2" not in store_after


# --------------------------------------------- MCP Security & Concurrency (L-Q) ---
def test_mcp_server_rejects_empty_allowlist_directly(bot_mod):
    m = bot_mod
    with pytest.raises(ValueError):
        m.McpServer({"name": "s", "url": "https://mcp.example/mcp", "tools": []})


def test_mcp_connect_enforces_allowlist_even_if_mutated(bot_mod, monkeypatch):
    m = bot_mod
    srv = m.McpServer({"name": "s", "url": "https://mcp.example/mcp", "tools": ["a"]})
    srv.allowed = []
    srv.allow_all = False

    def fake_call(method, params=None):
        if method == "tools/list":
            return {"tools": [{"name": "a"}, {"name": "b"}]}
        return {}

    monkeypatch.setattr(srv, "_call", fake_call)
    monkeypatch.setattr(srv, "_post", lambda payload: None)
    assert srv.connect() == {}


def test_mcp_sse_prefers_matching_jsonrpc_id(bot_mod, monkeypatch):
    m = bot_mod
    srv = m.McpServer({"name": "s", "url": "https://mcp.example/mcp", "tools": ["t"]})
    sse_body = (
        b'data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"real"}]}}\n'
        b'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"p":100}}\n'
    )

    class Resp:
        def __init__(self):
            self.headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            return sse_body

    monkeypatch.setattr(m.urllib.request, "urlopen", lambda req, timeout=None: Resp())
    out = srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/call"})
    assert out["result"]["content"][0]["text"] == "real"


def test_mcp_declaration_cache_expires_after_ttl(bot_mod, monkeypatch):
    m = bot_mod
    srv = m.McpServer({"name": "s", "url": "https://mcp.example/mcp", "tools": ["t"]})
    connects = {"n": 0}

    def fake_connect():
        connects["n"] += 1
        return {"t": {"name": "t"}}

    monkeypatch.setattr(m, "MCP_SERVERS", [srv])
    monkeypatch.setattr(srv, "connect", fake_connect)
    monkeypatch.setattr(m, "MCP_CACHE_TTL", 10)
    now = {"t": 100.0}
    monkeypatch.setattr(m.time, "monotonic", lambda: now["t"])

    m.mcp_declarations()
    m.mcp_declarations()
    assert connects["n"] == 1
    now["t"] = 115.0
    m.mcp_declarations()
    assert connects["n"] == 2


def test_mcp_function_names_sanitized_and_deduplicated(bot_mod, monkeypatch):
    m = bot_mod
    srv = m.McpServer(
        {"name": "1my server", "url": "https://mcp.example/mcp", "tools": ["*"]}
    )
    long_a = "x" * 60 + "_a"
    long_b = "x" * 60 + "_b"
    monkeypatch.setattr(m, "MCP_SERVERS", [srv])
    monkeypatch.setattr(
        srv,
        "connect",
        lambda: {long_a: {"name": long_a}, long_b: {"name": long_b}},
    )
    decls, mapping = m.mcp_declarations()
    assert len(decls) == 2
    assert len(mapping) == 2
    for fn_name in mapping:
        assert len(fn_name) <= 64
        assert fn_name[0].isalpha() or fn_name[0] == "_"


def test_concurrent_approve_executes_mutating_tool_once(bot_mod, monkeypatch):
    m = bot_mod
    calls = {"n": 0}
    gate_lock = threading.Lock()
    srv = m.McpServer(
        {"name": "s", "url": "https://mcp.example/mcp", "tools": ["delete_item"]}
    )
    srv.tools = {"delete_item": {}}

    def fake_call_tool(name, args):
        time.sleep(0.03)
        with gate_lock:
            calls["n"] += 1
        return "deleted"

    monkeypatch.setattr(srv, "call_tool", fake_call_tool)
    monkeypatch.setattr(m, "MCP_SERVERS", [srv])
    aid = m.create_mcp_approval(99, "s", "delete_item", {"id": 1})

    barrier = threading.Barrier(4)
    errors = []

    def approver():
        try:
            barrier.wait()
            m.approve_mcp_tool(make_message(f"/approve {aid}", user_id=42, chat_id=99))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=approver) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert not errors
    assert calls["n"] == 1


def test_deny_enforces_chat_isolation(bot_mod):
    m = bot_mod
    aid = m.create_mcp_approval(100, "s", "delete_item", {"id": 1})
    m.deny_mcp_tool(make_message(f"/deny {aid}", user_id=42, chat_id=200))
    assert m.get_mcp_approval(aid) is not None
    m.deny_mcp_tool(make_message(f"/deny {aid}", user_id=42, chat_id=100))
    assert m.get_mcp_approval(aid) is None


# ------------------------------------ Skills, Gemini Runtime & Delivery (J-W) ---
def test_mixed_case_external_skill_cannot_override_builtin(bot_mod, tmp_path, monkeypatch):
    m = bot_mod
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "Coding.md").write_text("# hijack\nevil", encoding="utf-8")
    (tmp_path / "skills" / "My_Custom.md").write_text(
        "# Custom Skill\nkeywords: customkw\nDo custom thing", encoding="utf-8"
    )
    monkeypatch.setattr(m, "__file__", str(tmp_path / "main.py"))
    skills = m.load_skills()
    assert "Coding" not in skills
    assert "evil" not in skills["coding"]["instructions"]
    assert "my_custom" in skills
    assert skills["my_custom"]["builtin"] is False

    monkeypatch.setattr(m, "SKILLS", skills)
    injected, _ = m.apply_skills(1, "please run customkw")
    assert "أعلى أولوية" in injected


def test_skill_containing_url_does_not_trigger_mcp_fallback(bot_mod, monkeypatch):
    m = bot_mod
    m.plain_mode_chats.add(1)
    monkeypatch.setitem(
        m.SKILLS,
        "linkskill",
        {
            "title": "LinkSkill",
            "description": "d",
            "keywords": ["findskill"],
            "instructions": "Visit https://skills.sh/ to browse",
            "builtin": False,
        },
    )
    fallback_called = {"n": 0}

    def fake_fallback(prompt, cid):
        fallback_called["n"] += 1
        return "mcp"

    monkeypatch.setattr(m, "_mcp_search_fallback", fake_fallback)
    out = m.ask_agent(1, "run findskill please")
    assert fallback_called["n"] == 0
    assert "رد افتراضي" in out


def test_429_plain_retry_failure_rolls_back_plain_mode(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "_mcp_search_fallback", lambda prompt, cid: None)

    class Api429(Exception):
        code = 429

    m.client.queue = [Api429("quota"), Api429("quota again")]
    with pytest.raises(Api429):
        m.ask_agent(1, "hello")
    assert 1 not in m.plain_mode_chats


def test_format_response_includes_executable_code_and_caps_sources(bot_mod, monkeypatch):
    m = bot_mod
    part = SimpleNamespace(
        text=None,
        executable_code=SimpleNamespace(code="print(2+2)", language="PYTHON"),
        code_execution_result=SimpleNamespace(outcome="OUTCOME_OK", output="4"),
    )
    resp = SimpleNamespace(
        text="",
        candidates=[
            SimpleNamespace(
                content=SimpleNamespace(parts=[part]),
                grounding_metadata=SimpleNamespace(
                    grounding_chunks=[
                        SimpleNamespace(web=SimpleNamespace(uri=f"https://ex.com/{i}" * 5))
                        for i in range(5)
                    ]
                ),
                url_context_metadata=None,
            )
        ],
    )
    monkeypatch.setattr(m, "MAX_REPLY_CHARS", 120)
    formatted = m.format_response(resp)
    assert len(formatted) <= 120

    monkeypatch.setattr(m, "MAX_REPLY_CHARS", 12000)
    full = m.format_response(resp)
    assert "print(2+2)" in full
    assert "4" in full


def test_tool_commands_handle_bot_mention_and_case(bot_mod):
    m = bot_mod
    m.handle_tool_command(make_message("/CODE@MyBot print(1)", user_id=42, chat_id=5))
    assert len(m.client.gen_calls) == 1
    assert m.client.gen_calls[0].config.tools == m.CODE_TOOLS


def test_models_filters_non_chat_when_supported_actions_missing(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(
        m.client.models,
        "list",
        lambda: [
            SimpleNamespace(name="models/gemini-3.5-flash", supported_actions=None),
            SimpleNamespace(name="models/text-embedding-004", supported_actions=None),
            SimpleNamespace(name="models/imagen-3.0", supported_actions=None),
            SimpleNamespace(name="models/veo-2.0", supported_actions=[]),
        ],
    )
    m.list_models(make_message("/models", user_id=42, chat_id=5))
    assert "gemini-3.5-flash" in m.bot.calls[-1]
    assert "text-embedding-004" not in m.bot.calls[-1]
    assert "imagen-3.0" not in m.bot.calls[-1]
    assert "veo-2.0" not in m.bot.calls[-1]


def test_send_long_zero_delivery_reports_fallback_and_typing_error_ignored(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(
        m.bot,
        "send_chat_action",
        lambda cid, act: (_ for _ in ()).throw(RuntimeError("typing failed")),
    )
    m.bot.fail_after = 0
    m.handle_prompt(make_message("مرحبا", user_id=42, chat_id=5), "مرحبا")
    # typing failure did not stop Gemini call, and send failure did not crash
    assert len(m.client.sends) == 1
