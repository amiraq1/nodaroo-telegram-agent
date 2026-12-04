"""Adversarial network policy tests: proxy bypass, symlinks, and external skills."""

from __future__ import annotations

import os
import socket
import urllib.request

import pytest


def test_proxy_env_cannot_bypass_ssrf_validation(bot_mod, monkeypatch):
    m = bot_mod
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")

    called_build_opener = []
    real_build_opener = urllib.request.build_opener

    def spy_build_opener(*handlers):
        called_build_opener.append(handlers)
        return real_build_opener(*handlers)

    monkeypatch.setattr(urllib.request, "build_opener", spy_build_opener)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0, proto=0, flags=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )

    class FakeConn:
        def __init__(self, *args, **kwargs):
            pass

    # Exercise _post up to build_opener without real network traffic
    srv = m.McpServer({"name": "pub", "url": "https://mcp.example/mcp", "tools": ["t"]})
    # Force an immediate connect failure on pinned IP so no real socket opens
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("blocked in test")),
    )
    with pytest.raises(OSError):
        srv._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    assert called_build_opener
    handlers = called_build_opener[-1]
    proxy_handlers = [h for h in handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert proxy_handlers and proxy_handlers[0].proxies == {}


def test_symlink_in_skills_directory_ignored(bot_mod, tmp_path, monkeypatch):
    m = bot_mod
    skills_dir = tmp_path / "skills"
    skills_dir.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP SECRET", encoding="utf-8")
    link = skills_dir / "leak.md"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted for unprivileged user on this host")

    monkeypatch.setattr(m, "__file__", str(tmp_path / "main.py"))
    skills = m.load_skills()
    assert "leak" not in skills
