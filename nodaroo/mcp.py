"""Streamable HTTP MCP client, config validation, schema sanitization, and approvals."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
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
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0/96")
_RESTRICTED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}
_REAL_URLOPEN = urllib.request.urlopen


def _is_restricted_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_restricted_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and _is_restricted_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and (
            _is_restricted_ip(ip.teredo[0]) or _is_restricted_ip(ip.teredo[1])
        ):
            return True
        if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL or ip in _IPV4_TRANSLATED:
            return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True
    return isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET


def _is_ambiguous_ipv4(host: str) -> bool:
    """Return True if host is accepted by inet_aton but not canonical IPv4."""
    try:
        ipaddress.IPv4Address(host)
        return False
    except ValueError:
        pass
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def _validate_and_resolve(
    url: str,
    allow_private: bool = False,
    resolve_dns: bool = False,
) -> list[str]:
    """Validate MCP URL/host/port/SSRF policy and optionally resolve & pin IPs."""
    parts = urllib.parse.urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in MCP_ALLOWED_SCHEMES or not parts.hostname:
        raise ValueError("MCP url must be http(s) with a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("MCP url must not embed credentials")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("MCP url has an invalid port") from None
    raw_host = parts.hostname
    if "%" in raw_host:
        raise ValueError("MCP host must not contain an IPv6 zone identifier")
    host = raw_host.rstrip(".").lower()
    if not host or ".." in host:
        raise ValueError("MCP url has an invalid hostname")
    if allow_private:
        return []
    if host in _RESTRICTED_HOSTS or host.endswith(".localhost"):
        raise ValueError(f"MCP host {host!r} is restricted (SSRF policy)")
    if _is_ambiguous_ipv4(host):
        raise ValueError(
            f"MCP host {host!r} uses ambiguous non-canonical IPv4 notation"
        )
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if _is_restricted_ip(ip):
            raise ValueError(f"MCP IP {host!r} is restricted (SSRF policy)")
        return [str(ip)]
    if not resolve_dns:
        return []
    target_port = port or (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, target_port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise RuntimeError(f"MCP DNS resolution failed for {host!r}") from error
    resolved: list[str] = []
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
        if addr not in resolved:
            resolved.append(addr)
    if not resolved:
        raise RuntimeError(f"MCP DNS resolution returned no usable IPs for {host!r}")
    return resolved


def validate_mcp_destination(
    url: str,
    allow_private: bool = False,
    resolve_dns: bool = False,
) -> None:
    """Validate MCP URL scheme, host, port, and (unless opted in) non-private IPs."""
    _validate_and_resolve(
        url, allow_private=allow_private, resolve_dns=resolve_dns
    )


def _require_strict_ssl_context(context: ssl.SSLContext) -> None:
    """Reject any SSLContext that disables certificate or hostname checks."""
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ValueError(
            "MCP HTTPS context must enforce CERT_REQUIRED and check_hostname"
        )


def _connect_first_target(
    targets: tuple[str, ...],
    port: int,
    timeout: float | None,
    source_address: tuple[str, int] | None,
) -> socket.socket:
    """Connect sequentially across validated pinned targets without re-resolving DNS."""
    last_error: OSError | None = None
    for target in targets:
        try:
            return socket.create_connection((target, port), timeout, source_address)
        except OSError as error:
            last_error = error
    raise last_error or OSError("No validated target addresses available")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port=None, pinned_ips=None, **kwargs):
        super().__init__(host, port=port, **kwargs)
        self._pinned_ips = tuple(pinned_ips or ())

    def connect(self):
        self.sock = _connect_first_target(
            self._pinned_ips or (self.host,),
            self.port,
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, pinned_ips=None, **kwargs):
        super().__init__(host, port=port, **kwargs)
        _require_strict_ssl_context(self._context)
        self._pinned_ips = tuple(pinned_ips or ())

    def connect(self):
        raw_sock = _connect_first_target(
            self._pinned_ips or (self.host,),
            self.port,
            self.timeout,
            self.source_address,
        )
        try:
            if self._tunnel_host:
                self.sock = raw_sock
                self._tunnel()
                server_hostname = self._tunnel_host
            else:
                server_hostname = self.host
            if server_hostname.startswith("[") and server_hostname.endswith("]"):
                server_hostname = server_hostname[1:-1]
            self.sock = self._context.wrap_socket(
                raw_sock, server_hostname=server_hostname
            )
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        pinned_ips = getattr(req, "_pinned_ips", None)
        if pinned_ips is None and getattr(req, "_pinned_ip", None):
            pinned_ips = (req._pinned_ip,)
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(
                host, pinned_ips=pinned_ips, **kw
            ),
            req,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context=None):
        ctx = context or ssl.create_default_context()
        _require_strict_ssl_context(ctx)
        super().__init__(context=ctx)

    def https_open(self, req):
        pinned_ips = getattr(req, "_pinned_ips", None)
        if pinned_ips is None and getattr(req, "_pinned_ip", None):
            pinned_ips = (req._pinned_ip,)
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(
                host, pinned_ips=pinned_ips, context=self._context, **kw
            ),
            req,
        )


def _origin_key(parts: urllib.parse.SplitResult) -> tuple[str, str, int]:
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _strip_sensitive_headers(req: urllib.request.Request) -> None:
    """Remove sensitive session and auth headers case-insensitively on redirect."""
    sensitive = {"authorization", "mcp-session-id"}
    for mapping in (req.headers, req.unredirected_hdrs):
        for key in [k for k in mapping if k.lower() in sensitive]:
            mapping.pop(key, None)


class _ValidatingRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def __init__(self, allow_private: bool) -> None:
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_url = urllib.parse.urljoin(req.full_url, newurl.strip())
        old_parts = urllib.parse.urlsplit(req.full_url)
        new_parts = urllib.parse.urlsplit(resolved_url)
        if (
            old_parts.scheme.lower() == "https"
            and new_parts.scheme.lower() == "http"
        ):
            raise ValueError("MCP redirect protocol downgrade (https -> http) rejected")
        pinned = _validate_and_resolve(
            resolved_url, allow_private=self.allow_private, resolve_dns=True
        )
        redirected = super().redirect_request(
            req, fp, code, msg, headers, resolved_url
        )
        if redirected is not None:
            if pinned:
                redirected._pinned_ips = tuple(pinned)
            if _origin_key(old_parts) != _origin_key(new_parts):
                _strip_sensitive_headers(redirected)
        return redirected


def _consume_sse_json(
    raw_text: str,
    req_id: object,
    current_message: dict | None,
) -> tuple[dict | None, bool]:
    """Parse one SSE JSON candidate; returns (updated_message, matched_req_id)."""
    try:
        parsed = json.loads(raw_text)
    except ValueError:
        return current_message, False
    if not isinstance(parsed, dict):
        return current_message, False
    if req_id is not None and parsed.get("id") == req_id:
        return parsed, True
    if "result" in parsed or "error" in parsed or current_message is None:
        return parsed, False
    return current_message, False


def _read_mcp_response(response, payload: dict, server_name: str) -> dict | None:
    """Read JSON or streaming SSE MCP response within the 2 MB size cap."""
    req_id = payload.get("id")
    headers = getattr(response, "headers", None)
    ctype = (headers.get("Content-Type") if headers else None) or ""
    media_type = ctype.split(";", 1)[0].strip().lower()
    if media_type == "text/event-stream" and callable(
        getattr(response, "readline", None)
    ):
        total_bytes = 0
        message: dict | None = None
        data_lines: list[str] = []
        while True:
            chunk = response.readline(2_000_001 - total_bytes)
            total_bytes += len(chunk)
            if total_bytes > 2_000_000:
                raise RuntimeError(f"MCP {server_name}: response too large")
            if not chunk:
                break
            line = chunk.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("data:"):
                single = line[5:].strip()
                updated, matched = _consume_sse_json(single, req_id, message)
                if matched:
                    return updated
                if updated is not message:
                    message = updated
                    data_lines.clear()
                else:
                    data_lines.append(line[5:].lstrip())
            elif line == "" and data_lines:
                updated, matched = _consume_sse_json(
                    "\n".join(data_lines), req_id, message
                )
                data_lines.clear()
                message = updated
                if matched:
                    return message
        if data_lines:
            updated, _ = _consume_sse_json("\n".join(data_lines), req_id, message)
            message = updated
        return message

    raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise RuntimeError(f"MCP {server_name}: response too large")
    body = raw.decode("utf-8", "replace")
    if not body.strip():
        return None
    if body.lstrip().startswith("{"):
        return json.loads(body)
    message = None
    for line in body.splitlines():
        if line.startswith("data:"):
            message, matched = _consume_sse_json(line[5:].strip(), req_id, message)
            if matched:
                return message
    return message


class McpServer:
    """Minimal Streamable HTTP MCP client with explicit tool allowlist."""

    def __init__(
        self,
        config: dict,
        timeout: int = 30,
        max_result_chars: int = 12000,
        allow_private: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.name = str(config.get("name") or "mcp")
        self.url = str(config["url"]).strip()
        self.allow_private = bool(
            allow_private
            or config.get("allowPrivate")
            or config.get("allow_private")
        )
        if ssl_context is not None:
            _require_strict_ssl_context(ssl_context)
        self._ssl_context = ssl_context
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
        )
        self.read_only_tools = (
            {str(t) for t in ro} if isinstance(ro, list) else set()
        )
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
        pinned_ips = _validate_and_resolve(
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
        if pinned_ips:
            request._pinned_ips = tuple(pinned_ips)
        if using_real_urlopen:
            handlers: list[urllib.request.BaseHandler] = [
                _ValidatingRedirectHandler(self.allow_private),
                _PinnedHTTPHandler(),
                _PinnedHTTPSHandler(context=self._ssl_context),
            ]
            if not self.allow_private:
                handlers.append(urllib.request.ProxyHandler({}))
            opener = urllib.request.build_opener(*handlers)
            cm = opener.open(request, timeout=self.timeout)
        else:
            cm = urllib.request.urlopen(request, timeout=self.timeout)  # noqa: S310
        with cm as response:
            final_url = None
            geturl = getattr(response, "geturl", None)
            if callable(geturl):
                final_url = geturl()
                if final_url:
                    validate_mcp_destination(
                        final_url,
                        allow_private=self.allow_private,
                        resolve_dns=False,
                    )
            same_origin = (
                not final_url
                or _origin_key(urllib.parse.urlsplit(final_url))
                == _origin_key(urllib.parse.urlsplit(self.url))
            )
            session = response.headers.get("Mcp-Session-Id")
            if session and same_origin:
                self.session_id = session
            return _read_mcp_response(response, payload, self.name)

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
                # 400/404 means the session is gone/missing before execution, so
                # reconnecting and resending once is safe. Timeouts and 5xx
                # errors are never automatically retried.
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
    seen_names: set[str] = set()
    for entry in servers:
        if not mcp_entry_valid(entry, allow_private=allow_private):
            name = entry.get("name") if isinstance(entry, dict) else "?"
            print(
                f"mcp config: server {name!r} skipped (valid non-restricted "
                "http(s) url and non-empty tools allowlist are required)",
                flush=True,
            )
            continue
        srv_name = str(entry.get("name") or "mcp")
        if srv_name in seen_names:
            print(
                f"mcp config: duplicate server name {srv_name!r} skipped",
                flush=True,
            )
            continue
        seen_names.add(srv_name)
        if isinstance(entry, dict) and entry.get("tools") == ["*"]:
            print(
                f"WARNING: MCP server {srv_name!r} uses \"tools\": [\"*\"] — every "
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
    chat_id: int | None = None,
) -> dict | None:
    """Fetch a non-expired pending approval without consuming it."""
    with lock:
        entry = approvals.get(approval_id)
        if entry is None:
            return None
        if time.time() - entry["created"] > ttl:
            approvals.pop(approval_id, None)
            return None
        if chat_id is not None and entry["chat_id"] != chat_id:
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
