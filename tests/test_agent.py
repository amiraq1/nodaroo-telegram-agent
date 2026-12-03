"""Agent runtime: skills timing, 429 fallback, response shaping, turn limits."""

import pytest

from conftest import make_response


class _Err(Exception):
    pass


def test_skill_instructions_kept_after_failed_request(bot_mod):
    m = bot_mod
    m.client.queue = [_Err("boom"), make_response("تم")]
    with pytest.raises(_Err):
        m.ask_agent(1, "صحح هذا الكود بايثون")
    assert m.injected_skills.get(1, set()) == set()

    m.ask_agent(1, "صحح هذا الكود بايثون")
    assert m.injected_skills[1] == {"coding"}
    first = m.client.sends[0][1]
    assert m.SKILLS["coding"]["instructions"] in first


def test_429_switches_to_plain_and_stays_there(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "_mcp_search_fallback", lambda prompt, cid: None)
    m.client.queue = [_Err("429 RESOURCE_EXHAUSTED"), make_response("بدون بحث")]
    answer = m.ask_agent(1, "ما الجديد؟")
    assert "بدون بحث" in answer and "الحصة" in answer
    assert 1 in m.plain_mode_chats
    assert (1, False) in m.user_chats

    m.ask_agent(1, "سؤال ثاني")
    assert (1, True) not in m.user_chats


def test_clear_restores_tools_mode(bot_mod):
    m = bot_mod
    m.plain_mode_chats.add(1)
    m.user_chats[(1, False)] = object()
    m.clear_chat(1)
    assert 1 not in m.plain_mode_chats
    assert m.user_chats == {}


def test_code_execution_output_is_included(bot_mod):
    m = bot_mod
    response = make_response("النتيجة:", code_outputs=["42"])
    text = m.format_response(response)
    assert "نتيجة التنفيذ" in text and "42" in text


def test_sources_are_appended(bot_mod):
    m = bot_mod
    text = m.format_response(make_response("جواب", sources=["https://a.test/x"]))
    assert "https://a.test/x" in text


def test_reply_is_capped(bot_mod):
    m = bot_mod
    m.client.queue = [make_response("ط" * 60000)]
    answer = m.ask_agent(1, "اطبع نص طويل")
    assert len(answer) <= m.MAX_REPLY_CHARS
    assert "اقتصرت" in answer


def test_history_resets_at_turn_limit(bot_mod):
    m = bot_mod
    for _ in range(m.MAX_CHAT_TURNS):
        m.ask_agent(1, "سؤال")
    first_chat = m.user_chats[(1, True)]
    m.ask_agent(1, "سؤال جديد")
    assert m.user_chats[(1, True)] is not first_chat
    assert m.chat_turns[1] == 1


def test_input_length_limit_enforced(bot_mod):
    m = bot_mod
    from conftest import make_message
    m.handle_prompt(make_message("x" * (m.MAX_INPUT_CHARS + 1)), "x" * 9000)
    assert m.client.sends == []
    assert m.bot.calls and "طويلة" in m.bot.calls[0]


def test_rate_limit_blocks_second_immediate_message(bot_mod):
    m = bot_mod
    from conftest import make_message
    message = make_message("مرحبا", user_id=42, chat_id=5)
    m.handle_prompt(message, "مرحبا")
    m.handle_prompt(message, "مرة ثانية")
    assert len(m.client.sends) == 1
