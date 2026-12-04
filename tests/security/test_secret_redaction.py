"""Adversarial secret redaction positive, negative, and cross-module leak tests."""

from __future__ import annotations

import json

from conftest import make_message, make_response
from nodaroo.security import redact_secrets


def test_detects_all_modern_secret_formats_and_structures():
    samples = [
        "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345",
        "AIzaSyDummyKeyValue1234567890abcdef",
        "ghp_0123456789abcdefghijklmnop",
        "github_pat_11ABCDEF0123456789_xyz987654321",
        "glpat-0123456789abcdefghij",
        "hf_0123456789abcdefghijklmnop",
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "Authorization: Basic dXNlcjpzZWNyZXRwYXNz",
        "https://svc.example/v1?access_token=tok_secret_value_99&page=2",
        '{"client_secret": "super_secret_client_99", "token": "my_tok_val_99"}',
        "-----BEGIN RSA PRIVATE KEY-----",
    ]
    for s in samples:
        out = redact_secrets(s)
        assert out != s
        assert "[redacted]" in out


def test_harmless_prose_and_short_hex_not_corrupted():
    harmless = [
        "Use Bearer auth in HTTP headers.",
        "Authorization: Bearer <token>",
        "The password must be at least 8 characters.",
        "Commit deadbeef1234 fixed the bug.",
        "Visit https://example.com/docs?page=1&token_count=50&key_type=ed25519",
        "my non_secret_setting = 'hello_world_value'",
        "sk-short",
    ]
    for text in harmless:
        assert redact_secrets(text) == text


def test_short_runtime_literal_does_not_destroy_ordinary_words():
    out = redact_secrets("testing auth secret 1234", literal_secrets=["test", "auth", "1234"])
    assert out == "testing auth secret 1234"


def test_memory_rejects_structured_and_url_secrets_at_save_time(bot_mod):
    m = bot_mod
    for bad in (
        "api_key=my_actual_secret_123",
        "https://api.example/?token=my_actual_secret_123",
        f"my tg token {m.TELEGRAM_TOKEN}",
        '{"client_secret": "super_secret_99"}',
    ):
        ok, _ = m.remember_note(42, bad)
        assert ok is False
    assert m.memory_notes(42) == []
    if m.MEMORY_FILE.exists():
        raw = m.MEMORY_FILE.read_text(encoding="utf-8")
        assert "my_actual_secret_123" not in raw


def test_outgoing_telegram_delivery_scrubs_runtime_secrets(bot_mod):
    m = bot_mod
    m.client.queue = [
        make_response(
            f"Leaked: {m.TELEGRAM_TOKEN} and {m.GEMINI_API_KEY}"
        )
    ]
    m.handle_prompt(make_message("hi", user_id=42, chat_id=5), "hi")
    sent = m.bot.calls[-1]
    assert m.TELEGRAM_TOKEN not in sent
    assert m.GEMINI_API_KEY not in sent
    assert "[redacted]" in sent
    assert json.dumps({"ok": True})
