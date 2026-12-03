"""MCP search fallback when Gemini search quota is exhausted (429)."""


class _Err(Exception):
    pass


def test_429_uses_mcp_search_fallback(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "_mcp_search_fallback",
                        lambda prompt, cid: "جواب من بحث MCP")
    m.client.queue = [_Err("429 RESOURCE_EXHAUSTED")]
    answer = m.ask_agent(1, "ما الجديد؟")
    assert "جواب من بحث MCP" in answer
    assert "MCP" in answer and "الحصة" in answer
    assert 1 in m.plain_mode_chats


def test_plain_mode_link_uses_mcp_fallback(bot_mod, monkeypatch):
    m = bot_mod
    m.plain_mode_chats.add(1)
    monkeypatch.setattr(m, "_mcp_search_fallback",
                        lambda prompt, cid: "ملخص الرابط")
    answer = m.ask_agent(1, "لخص https://example.com/post")
    assert "ملخص الرابط" in answer and "MCP" in answer


def test_plain_mode_link_without_mcp_answers_plain(bot_mod, monkeypatch):
    m = bot_mod
    m.plain_mode_chats.add(1)
    monkeypatch.setattr(m, "_mcp_search_fallback", lambda prompt, cid: None)
    answer = m.ask_agent(1, "لخص https://example.com/post")
    assert "رد افتراضي" in answer
