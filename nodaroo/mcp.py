"""Streamable HTTP MCP client, config validation, schema sanitization, and approvals."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterable
from pathlib import Path

MCP_DEFAULT_SERVERS = [{
    "name": "parallel",
    "url": "https://mcp.parallel.ai/mcp",
    "tools": ["web_search", "web_fetch"],
}]
MCP_ALLOWED_SCHEMES = {"http", "https"}
MCP_APPROVAL_TTL = 300
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_RESTRICTED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}
_REAL_URLOPEN = urllib.request.urlopen


def _is_restricted_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET


def validate_mcp_destination(
    url: str,
    allow_private: bool = False,
    resolve_dns: bool = False,
) -> None:
    """Validate MCP URL scheme, host, and (unless opted in) non-private IPs."""
    parts = urllib.parse.urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in MCP_ALLOWED_SCHEMES or not parts.hostname:
        raise ValueError("MCP url must be http(s) with a host")
    if allow_private:
        return
    host = parts.hostname.rstrip(".").lower()
    if host in _RESTRICTED_HOSTS or host.endswith(".localhost"):
        raise ValueError(f"MCP host {host!r} is restricted (SSRF policy)")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if _is_restricted_ip(ip):
            raise ValueError(f"MCP IP {host!r} is restricted (SSRF policy)")
        return
    if resolve_dns:
        port = parts.port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as error:
            raise RuntimeError(f"MCP DNS resolution failed for {host!r}") from error
        for info in infos:
            addr = info[4][0].split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if _is_restricted_ip(resolved_ip):
                raise ValueError(
                    f"MCP host {host!r} resolved to restricted IP (SSRF policy)"
                )


class _ValidatingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private: bool) -> None:
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_mcp_destination(
            newurl, allow_private=self.allow_private, resolve_dns=True
        )
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            old_parts = urllib.parse.urlsplit(req.full_url)
            new_parts = urllib.parse.urlsplit(redirected.full_url)
            if (old_parts.scheme, old_parts.netloc) != (
                new_parts.scheme,
                new_parts.netloc,
            ):
                redirected.remove_header("Authorization")
        return redirected


class McpServer:
    """Minimal Streamable HTTP MCP client with explicit tool allowlist."""

    def __init__(
        self,
        config: dict,
        timeout: int = 30,
        max_result_chars: int = 12000,
        allow_private: bool = False,
    ) -> None:
        self.name = str(config.get("name") or "mcp")
        self.url = str(config["url"]).strip()
        self.allow_private = bool(
            allow_private
            or config.get("allowPrivate")
            or config.get("allow_private")
        )
        try:
            validate_mcp_destination(
                self.url, allow_private=self.allow_private, resolve_dns=False
            )
        except ValueError as error:
            raise ValueError(f"MCP {self.name}: {error}") from None
        self.allowed = [
            str(t).strip() for t in (config.get("tools") or []) if str(t).strip()
        ]
        if not self.allowed:
            raise ValueError(f"MCP {self.name}: non-empty tools allowlist is required")
        self.allow_all = "*" in self.allowed
        ro = (
            config.get("readOnly")
            or config.get("read_only")
            or config.get("readOnlyTools")
            or []
        )
        self.read_only_tools = {str(t) for t in ro}
        self.auth_env = str(config.get("auth_env") or "")
        self.timeout = timeout
        self.max_result_chars = max_result_chars
        self.session_id: str | None = None
        self.tools: dict[str, dict] = {}
        self._next_id = 0
        self._lock = threading.Lock()

    def _post(self, payload: dict) -> dict | None:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.auth_env and os.environ.get(self.auth_env):
            headers["Authorization"] = "Bearer " + os.environ[self.auth_env]
        using_real_urlopen = urllib.request.urlopen is _REAL_URLOPEN
        validate_mcp_destination(
            self.url,
            allow_private=self.allow_private,
            resolve_dns=using_real_urlopen,
        )
        request = urllib.request.Request(  # noqa: S310 - validated above
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        if using_real_urlopen:
            opener = urllib.request.build_opener(
                _ValidatingRedirectHandler(self.allow_private)
            )
            cm = opener.open(request, timeout=self.timeout)
        else:
            cm = urllib.request.urlopen(request, timeout=self.timeout)  # noqa: S310
        with cm as response:
            geturl = getattr(response, "geturl", None)
            if callable(geturl):
                final_url = geturl()
                if final_url:
                    validate_mcp_destination(
                        final_url,
                        allow_private=self.allow_private,
                        resolve_dns=False,
                    )
            session = response.headers.get("Mcp-Session-Id")
            if session:
                self.session_id = session
            raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise RuntimeError(f"MCP {self.name}: response too large")
            body = raw.decode("utf-8", "replace")
        if not body.strip():
            return None
        if body.lstrip().startswith("{"):
            return json.loads(body)
        req_id = payload.get("id")
        message = None
        for line in body.splitlines():
            if line.startswith("data:"):
                try:
                    parsed = json.loads(line[5:].strip())
                except ValueError:
                    continue
                if isinstance(parsed, dict):
                    if req_id is not None and parsed.get("id") == req_id:
                        return parsed
                    if "result" in parsed or "error" in parsed or message is None:
                        message = parsed
        return message

    def _call(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        message = self._post(
            {
                "jsonrpc": "2.0",
                "id": self._next_id,
                "method": method,
                "params": params or {},
            }
        )
        if not isinstance(message, dict):
            raise RuntimeError(f"MCP {self.name}: empty response")
        if message.get("error"):
            raise RuntimeError(f"MCP {self.name}: {message['error']}")
        return message.get("result") or {}

    def connect(self) -> dict[str, dict]:
        self.session_id = None
        self._call(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "nodaroo-agent", "version": "1.0"},
            },
        )
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        result = self._call("tools/list")
        tools: dict[str, dict] = {}
        for tool in result.get("tools") or []:
            if not isinstance(tool, dict):
                continue
            tool_name = tool.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                continue
            if self.allow_all or tool_name in self.allowed:
                tools[tool_name] = tool
        self.tools = tools
        return self.tools

    def call_tool(self, name: str, arguments: dict | None) -> str:
        if name not in self.tools:
            raise RuntimeError(f"MCP tool not allowed: {name}")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise TypeError("MCP tool arguments must be a dictionary")
        with self._lock:
            try:
                result = self._call(
                    "tools/call", {"name": name, "arguments": arguments}
                )
            except urllib.error.HTTPError as error:
                # 400/404 means the session is gone, so the call was not
                # executed and re-sending it is safe. Timeouts and other errors
                # are never automatically retried.
                if error.code not in (400, 404):
                    raise
                self.connect()
                result = self._call(
                    "tools/call", {"name": name, "arguments": arguments}
                )
        texts = [
            str(item.get("text", ""))
            for item in result.get("content") or []
            if isinstance(item, dict) and item.get("type") == "text"
        ]
        text = "\n".join(t for t in texts if t).strip()
        if result.get("isError"):
            text = "خطأ من الأداة: " + (text or "غير معروف")
        return text[: self.max_result_chars] or "(نتيجة فارغة)"


def mcp_entry_valid(entry: object, allow_private: bool = False) -> bool:
    """Validate http(s) URL, SSRF policy, and non-empty string tool allowlist."""
    if not isinstance(entry, dict):
        return False
    url = entry.get("url")
    if not isinstance(url, str):
        return False
    entry_private = bool(
        allow_private or entry.get("allowPrivate") or entry.get("allow_private")
    )
    try:
        validate_mcp_destination(url, allow_private=entry_private, resolve_dns=False)
    except ValueError:
        return False
    tools = entry.get("tools")
    if not isinstance(tools, list) or not tools:
        return False
    return all(isinstance(t, str) and t.strip() for t in tools)


def load_mcp_servers(
    config_file: Path,
    server_cls: type = McpServer,
    timeout: int = 30,
    max_result_chars: int = 12000,
    allow_private: bool = False,
) -> list:
    """Load configured MCP servers from mcp.json or fall back to default."""
    try:
        config = json.loads(config_file.read_text(encoding="utf-8"))
        servers = config.get("servers") or []
    except (OSError, ValueError):
        servers = MCP_DEFAULT_SERVERS
    valid = []
    for entry in servers:
        if not mcp_entry_valid(entry, allow_private=allow_private):
            name = entry.get("name") if isinstance(entry, dict) else "?"
            print(
                f"mcp config: server {name!r} skipped (valid non-restricted "
                "http(s) url and non-empty tools allowlist are required)",
                flush=True,
            )
            continue
        if isinstance(entry, dict) and entry.get("tools") == ["*"]:
            name = entry.get("name") or "mcp"
            print(
                f"WARNING: MCP server {name!r} uses \"tools\": [\"*\"] — every "
                "tool it exposes will be callable by the model. Review its tool "
                "surface carefully.",
                flush=True,
            )
        if server_cls is McpServer:
            valid.append(
                server_cls(
                    entry,
                    timeout=timeout,
                    max_result_chars=max_result_chars,
                    allow_private=allow_private,
                )
            )
        else:
            valid.append(server_cls(entry))
    return valid


def sanitize_function_name(server_name: str, tool_name: str, used: Iterable[str]) -> str:
    """Normalize and deduplicate a Gemini FunctionDeclaration name (<= 64 chars)."""
    raw = re.sub(r"[^a-zA-Z0-9_.-]", "_", f"{server_name}__{tool_name}")
    if not raw or not (raw[0].isalpha() or raw[0] == "_"):
        raw = "mcp_" + raw
    candidate = raw[:64]
    idx = 2
    while candidate in used:
        suffix = f"_{idx}"
        candidate = raw[: 64 - len(suffix)] + suffix
        idx += 1
    return candidate


def sanitize_schema(schema: object) -> dict:
    """Keep only Gemini-compatible JSON schema keys."""
    if not isinstance(schema, dict):
        return {"type": "object", "properties": {}}
    keep = ("type", "description", "properties", "required", "items", "enum", "default")
    cleaned: dict = {}
    for key in keep:
        if key not in schema:
            continue
        if key == "properties" and isinstance(schema[key], dict):
            cleaned[key] = {
                name: sanitize_schema(sub) for name, sub in schema[key].items()
            }
        elif key == "items":
            cleaned[key] = sanitize_schema(schema[key])
        else:
            cleaned[key] = schema[key]
    if cleaned.get("type") == "object":
        cleaned.setdefault("properties", {})
    return cleaned


def is_readonly_mcp_tool(server: object, tool_name: str) -> bool:
    """Conservative read-only classification for MCP tools."""
    ro = getattr(server, "read_only_tools", set()) or set()
    if "*" in ro or tool_name in ro:
        return True
    low = str(tool_name).lower()
    if low in {"web_search", "web_fetch", "search", "fetch"}:
        return True
    return low.startswith(
        ("get_", "read_", "list_", "search_", "fetch_", "lookup_", "describe_")
    )


def create_mcp_approval(
    approvals: dict,
    lock: threading.Lock,
    chat_id: int | None,
    server_name: str,
    tool_name: str,
    arguments: dict | None,
    max_approvals: int = 50,
    ttl: int = MCP_APPROVAL_TTL,
) -> str:
    """Register a pending owner approval for a mutating MCP tool call."""
    aid = uuid.uuid4().hex[:12]
    now = time.time()
    with lock:
        for existing in list(approvals):
            if now - approvals[existing]["created"] > ttl:
                approvals.pop(existing, None)
        while len(approvals) >= max_approvals:
            oldest = min(approvals, key=lambda k: approvals[k]["created"])
            approvals.pop(oldest, None)
        approvals[aid] = {
            "chat_id": chat_id,
            "server": server_name,
            "tool": tool_name,
            "arguments": dict(arguments or {}),
            "created": now,
        }
    return aid


def get_mcp_approval(
    approvals: dict,
    lock: threading.Lock,
    approval_id: str,
    ttl: int = MCP_APPROVAL_TTL,
) -> dict | None:
    """Fetch a non-expired pending approval without consuming it."""
    with lock:
        entry = approvals.get(approval_id)
        if entry is None:
            return None
        if time.time() - entry["created"] > ttl:
            approvals.pop(approval_id, None)
            return None
        return entry


def resolve_mcp_approval(
    approvals: dict,
    lock: threading.Lock,
    approval_id: str,
    chat_id: int | None = None,
    ttl: int = MCP_APPROVAL_TTL,
) -> dict | None:
    """Atomically validate expiry/chat_id and pop a pending approval."""
    with lock:
        entry = approvals.get(approval_id)
        if entry is None:
            return None
        if time.time() - entry["created"] > ttl:
            approvals.pop(approval_id, None)
            return None
        if chat_id is not None and entry["chat_id"] != chat_id:
            return None
        return approvals.pop(approval_id, None)
