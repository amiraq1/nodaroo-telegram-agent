"""Telegram delivery: chunking, partial failure, media handling."""

from conftest import make_message


def test_split_text_respects_limit(bot_mod):
    m = bot_mod
    chunks = m.split_text("لا" * 10_000, limit=3900)
    assert all(len(chunk) <= 3900 for chunk in chunks)
    assert "".join(chunks) == "لا" * 10_000


def test_split_text_short_text_single_chunk(bot_mod):
    m = bot_mod
    assert m.split_text("مرحبا") == ["مرحبا"]


def test_send_long_stops_after_delivery_failure(bot_mod):
    m = bot_mod
    m.bot.fail_after = 1
    sent = m.send_long(make_message(), "ط" * 20_000)
    assert sent == 1
    assert len(m.bot.calls) == 1


def test_send_long_caps_total_chunks(bot_mod):
    m = bot_mod
    text = "سطر\n" * 20_000
    m.send_long(make_message(), text)
    assert len(m.bot.calls) <= m.MAX_REPLY_CHUNKS
    assert "اقتصرت" in m.bot.calls[-1]


def test_non_text_message_gets_clear_reply(bot_mod):
    m = bot_mod
    m.handle_non_text(make_message(None))
    assert m.bot.calls and "النصوص" in m.bot.calls[0]


def test_non_text_from_stranger_is_silent(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    m.handle_non_text(make_message(None, user_id=999))
    assert m.bot.calls == []
