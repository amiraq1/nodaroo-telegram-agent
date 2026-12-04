"""Adversarial configuration and fail-closed owner bootstrap tests."""

from __future__ import annotations

import threading

import pytest

from conftest import make_message, run_startup


def test_unconfigured_startup_boots_but_denies_claim(tmp_path, bot_mod, monkeypatch):
    res = run_startup(
        tmp_path,
        {"TELEGRAM_TOKEN": "123456:FAKE-TOKEN", "GEMINI_API_KEY": "fake-gemini-key"},
    )
    assert res.returncode == 0
    assert "IMPORT_OK []" in res.stdout

    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "")
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", False)
    m.claim_owner(make_message("/claim", user_id=999, chat_id=999))
    assert not m.OWNER_FILE.exists()
    assert m.is_authorized(make_message("hi", user_id=999)) is False


def test_bootstrap_enabled_with_token_still_requires_token(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "strong-claim-token-value")
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)

    m.claim_owner(make_message("/claim", user_id=7, chat_id=7))
    assert m._claimed_owner() is None
    m.claim_owner(make_message("/claim wrong", user_id=7, chat_id=7))
    assert m._claimed_owner() is None


def test_concurrent_claims_with_valid_token_produce_single_owner(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "strong-claim-token-value")
    barrier = threading.Barrier(6)

    def worker(uid):
        barrier.wait()
        m.claim_owner(
            make_message("/claim strong-claim-token-value", user_id=uid, chat_id=uid)
        )

    threads = [threading.Thread(target=worker, args=(uid,)) for uid in range(10, 16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    owner = m._claimed_owner()
    assert owner in range(10, 16)
    winners = [c for c in m.bot.calls if "صرت مالك" in c]
    assert len(winners) == 1


def test_group_chat_claim_always_rejected(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "strong-claim-token-value")
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)
    m.claim_owner(
        make_message(
            "/claim strong-claim-token-value",
            user_id=7,
            chat_id=-100999,
            chat_type="supergroup",
        )
    )
    assert m._claimed_owner() is None


def test_corrupt_owner_json_denies_all_commands(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)
    m.OWNER_FILE.write_text('{"owner_id": true}', encoding="utf-8")
    assert m.is_authorized(make_message("hi", user_id=1)) is False
    m.claim_owner(make_message("/claim", user_id=1, chat_id=1))
    assert m._claimed_owner() is None


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "   ",
        "a",
        "x" * 11,
        "y" * 12,
        "z" * 31,
    ],
)
def test_short_or_empty_claim_token_refuses_startup_and_never_logs_secret(
    tmp_path, bad_token
):
    res = run_startup(
        tmp_path,
        {
            "TELEGRAM_TOKEN": "123456:FAKE-TOKEN",
            "GEMINI_API_KEY": "fake-gemini-key",
            "OWNER_CLAIM_TOKEN": bad_token,
        },
    )
    assert res.returncode != 0
    assert "OWNER_CLAIM_TOKEN" in res.stderr
    if len(bad_token.strip()) >= 4:
        assert bad_token not in res.stderr
        assert bad_token not in res.stdout


def test_32_char_claim_token_allows_startup_and_claims(tmp_path, bot_mod, monkeypatch):
    token_32 = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    assert len(token_32) == 32
    res = run_startup(
        tmp_path,
        {
            "TELEGRAM_TOKEN": "123456:FAKE-TOKEN",
            "GEMINI_API_KEY": "fake-gemini-key",
            "OWNER_CLAIM_TOKEN": token_32,
        },
    )
    assert res.returncode == 0, res.stderr
    assert "IMPORT_OK []" in res.stdout

    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", token_32)
    m.claim_owner(make_message("/claim wrong-token-value", user_id=41, chat_id=41))
    assert m._claimed_owner() is None
    m.claim_owner(make_message(f"/claim {token_32}", user_id=42, chat_id=42))
    assert m._claimed_owner() == 42
    m.claim_owner(make_message(f"/claim {token_32}", user_id=99, chat_id=99))
    assert m._claimed_owner() == 42


def test_bot_py_empty_claim_token_refuses_startup(tmp_path):
    bot_py = (
        'TELEGRAM_TOKEN = "123456:FAKE-TOKEN"\n'
        'GEMINI_API_KEY = "fake-gemini-key"\n'
        'OWNER_CLAIM_TOKEN = ""\n'
    )
    res = run_startup(tmp_path, {}, bot_py=bot_py)
    assert res.returncode != 0
    assert "OWNER_CLAIM_TOKEN" in res.stderr
