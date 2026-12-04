"""Cross-platform POSIX, fail-closed bootstrap, secret redaction, and MCP SSRF tests."""

from __future__ import annotations

import json
import os
import stat
import threading
import urllib.request

import pytest

from conftest import make_message, run_startup
from nodaroo.config import check_private_permissions
from nodaroo.mcp import _ValidatingRedirectHandler, validate_mcp_destination
from nodaroo.security import redact_secrets


# ---------------------------------------------- Fail-closed bootstrap (Ph4) ---
def test_unconfigured_bootstrap_denied_by_default(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "")
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", False)
    try:
        m.OWNER_FILE.unlink()
    except FileNotFoundError:
        pass

    assert m.gate(make_message("hello", user_id=999, chat_id=999)) is False
    assert m.bot.calls == []

    m.claim_owner(make_message("/claim", user_id=999, chat_id=999))
    assert not m.OWNER_FILE.exists()
    assert m._claimed_owner() is None
    assert "معطّل" in m.bot.calls[-1]


def test_allow_owner_claim_bootstrap_invalid_refuses_startup(tmp_path):
    res = run_startup(
        tmp_path,
        {
            "TELEGRAM_TOKEN": "123456:FAKE-TOKEN",
            "GEMINI_API_KEY": "fake-gemini-key",
            "ALLOW_OWNER_CLAIM_BOOTSTRAP": "maybe",
        },
    )
    assert res.returncode != 0
    assert "ALLOW_OWNER_CLAIM_BOOTSTRAP" in res.stderr


def test_allow_owner_claim_bootstrap_true_permits_first_claim(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "OWNER_CLAIM_TOKEN", "")
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)
    try:
        m.OWNER_FILE.unlink()
    except FileNotFoundError:
        pass

    m.claim_owner(make_message("/claim", user_id=55, chat_id=55))
    assert m._claimed_owner() == 55


# ------------------------------------------- Secret redaction precision (Ph5A) ---
def test_short_literal_secret_does_not_corrupt_ordinary_text():
    text = "testing secretaris authentication 1234 normal prose"
    out = redact_secrets(text, literal_secrets=["test", "secret", "1234", "auth"])
    assert out == text


def test_structured_fields_and_boundaries_redacted_precisely():
    sample = (
        '{"api_key": "long_secret_val_1234", "note": "ok"}\n'
        "Authorization: Bearer tok_abc_1234567890\n"
        "Bearer\nnot_a_header_token_on_next_line\n"
        "See (https://ex.test/?token=my_query_secret_99) and https://ex.test/?q=python"
    )
    out = redact_secrets(sample)
    assert "long_secret_val_1234" not in out
    assert "tok_abc_1234567890" not in out
    assert "my_query_secret_99" not in out
    assert "not_a_header_token_on_next_line" in out
    assert "https://ex.test/?q=python" in out
    assert out.endswith("https://ex.test/?q=python")
    assert ")" in out


# -------------------------------------------- MCP SSRF & Redirect Policy (Ph5C) ---
@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8080/mcp",
        "http://[::1]:8080/mcp",
        "http://localhost/mcp",
        "http://sub.localhost/mcp",
        "http://10.0.0.5/mcp",
        "http://172.16.5.4/mcp",
        "http://192.168.1.10/mcp",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/mcp",
        "http://100.64.0.1/mcp",
        "https://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_ssrf_policy_blocks_private_and_metadata_urls(bot_mod, bad_url):
    m = bot_mod
    with pytest.raises(ValueError):
        m.McpServer({"name": "bad", "url": bad_url, "tools": ["t"]})


def test_ssrf_policy_blocks_dns_rebinding_resolution(monkeypatch):
    import socket

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))
        ],
    )
    with pytest.raises(ValueError, match="restricted IP"):
        validate_mcp_destination(
            "https://rebind.example/mcp", allow_private=False, resolve_dns=True
        )


def test_ssrf_policy_allows_explicit_private_opt_in(bot_mod):
    m = bot_mod
    srv = m.McpServer(
        {
            "name": "local",
            "url": "http://127.0.0.1:8080/mcp",
            "tools": ["t"],
            "allowPrivate": True,
        }
    )
    assert srv.allow_private is True

    m.MCP_CONFIG_FILE.write_text(
        json.dumps(
            {
                "servers": [
                    {
                        "name": "local",
                        "url": "http://127.0.0.1:8080/mcp",
                        "tools": ["t"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert m.load_mcp_servers() == []
    m.MCP_ALLOW_PRIVATE_URLS = True
    loaded = m.load_mcp_servers()
    assert len(loaded) == 1


def test_redirect_handler_blocks_restricted_and_strips_auth(monkeypatch):
    import socket

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    handler = _ValidatingRedirectHandler(allow_private=False)
    req = urllib.request.Request(
        "https://mcp.example/mcp",
        headers={"Authorization": "Bearer secret-token"},
    )
    with pytest.raises(ValueError):
        handler.redirect_request(
            req, None, 302, "Found", {}, "http://169.254.169.254/latest"
        )
    redirected = handler.redirect_request(
        req, None, 302, "Found", {}, "https://other.example/mcp"
    )
    assert redirected is not None
    assert not redirected.has_header("Authorization")


# ------------------------------------------- POSIX Cross-Platform Checks (Ph3) ---
@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions require POSIX OS")
def test_posix_owner_and_memory_files_created_0600(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", set())
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", True)
    try:
        m.OWNER_FILE.unlink()
    except FileNotFoundError:
        pass

    m.claim_owner(make_message("/claim", user_id=7, chat_id=7))
    assert stat.S_IMODE(m.OWNER_FILE.stat().st_mode) == 0o600

    ok, _ = m.remember_note(7, "posix private note")
    assert ok is True
    assert stat.S_IMODE(m.MEMORY_FILE.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode warning requires POSIX OS")
def test_posix_permission_warning_on_world_readable_bot_py(tmp_path, capsys):
    bot_py = tmp_path / "bot.py"
    bot_py.write_text("TELEGRAM_TOKEN='x'\n", encoding="utf-8")
    os.chmod(bot_py, 0o644)
    check_private_permissions(bot_py)
    assert "chmod 600" in capsys.readouterr().out

    os.chmod(bot_py, 0o600)
    check_private_permissions(bot_py)
    assert capsys.readouterr().out == ""


@pytest.mark.skipif(os.name != "posix", reason="POSIX concurrency + replace test")
def test_posix_concurrent_memory_read_write_preserves_0600(bot_mod):
    m = bot_mod
    errors = []

    def writer():
        try:
            for idx in range(15):
                m.remember_note(1, f"note-{idx}")
        except Exception as exc:
            errors.append(exc)

    def reader():
        try:
            for _ in range(15):
                m.memory_notes(1)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer), threading.Thread(target=reader)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert not errors
    assert stat.S_IMODE(m.MEMORY_FILE.stat().st_mode) == 0o600
