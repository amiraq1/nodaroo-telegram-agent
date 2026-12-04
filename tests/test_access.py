"""Access control: authorization before any quota spend, /claim semantics."""

import json
import threading

from conftest import make_message


def test_stranger_text_never_reaches_model(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    m.handle_message(make_message("مرحبا", user_id=999))
    assert m.client.sends == []
    assert m.bot.calls == []


def test_stranger_command_never_reaches_model(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    for text in ("/help", "/models", "/mcp بحث", "/search سؤال", "/code 1+1"):
        m.handle_message(make_message(text, user_id=999))
    assert m.client.sends == []
    assert m.client.gen_calls == []


def test_owner_reaches_model_once(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    m.handle_message(make_message("مرحبا", user_id=42, chat_id=5))
    assert len(m.client.sends) == 1


def test_unclaimed_bot_warns_instead_of_serving(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)
    m.handle_message(make_message("مرحبا", user_id=999))
    assert m.client.sends == []
    assert m.bot.calls and "claim" in m.bot.calls[0]


def test_claim_rejects_group_chat(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    m.claim_owner(make_message("/claim", user_id=7, chat_type="group"))
    assert not m.OWNER_FILE.exists()
    assert m.bot.calls and "خاصة" in m.bot.calls[0]


def test_claim_refused_when_allowlist_configured(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    m.claim_owner(make_message("/claim", user_id=7))
    assert not m.OWNER_FILE.exists()


def test_simultaneous_claims_produce_exactly_one_owner(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)
    winners = []

    def claim(user_id):
        m.claim_owner(make_message("/claim", user_id=user_id,
                                   chat_id=user_id + 1000))

    threads = [threading.Thread(target=claim, args=(uid,)) for uid in range(1, 13)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    owner = json.loads(m.OWNER_FILE.read_text(encoding="utf-8"))["owner_id"]
    winners = [call for call in m.bot.calls if "صرت مالك" in call]
    assert owner in range(1, 13)
    assert len(winners) == 1
    # Exactly one claimant is authorized afterwards.
    assert m.is_authorized(make_message("x", user_id=owner)) is True
    assert m.is_authorized(make_message("x", user_id=1 if owner != 1 else 2)) is False


def test_owner_file_corrupt_does_not_authorize(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    m.OWNER_FILE.write_text("{not json", encoding="utf-8")
    assert m.is_authorized(make_message("x", user_id=999)) is False
