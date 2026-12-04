# Security Code Review & Transport Verification — Nodaroo Telegram Agent

**Date:** 2026-12-04  
**Repository:** `https://github.com/amiraq1/nodaroo-telegram-agent`  
**Branch:** `feature/nodaroo-release-candidate`  
**Audit Review Type:** Agent self-review, automated adversarial verification, and transport integration verification (**Independent human review pending**)  
**Preserved History Verified:** All 10 existing commits atop `main@602ebee` (`3e1bcdd` through `2dc9c8d`) plus follow-up transport/bootstrap hardening commits.

---

## 1. Executive Summary

An adversarial, line-by-line security review and transport integration verification were conducted on `feature/nodaroo-release-candidate`, targeting MCP SSRF & DNS-pinned HTTP/HTTPS transport, TLS certificate/SNI identity, IPv6 dual-stack fallback, HTTP redirect safety, secret redaction precision, strict `OWNER_CLAIM_TOKEN` bootstrap validation (>= 32 chars), MCP approval atomicity, and cross-module trust boundaries.

**Key verified findings & outcomes:**
1. **Isolated pre-fix reproduction (`0669032` + `tests/security` from `608c248`):** Running `pytest tests/security -v -p no:cacheprovider` in a detached worktree reproduced **24 failed, 35 passed in 13.69s**, confirming that the pre-hardening baseline was genuinely vulnerable across S1–S6.
2. **Real live-socket integration caught a real bug (`Mcp-Session-Id` header casing on redirect):** `urllib.request.Request(headers=headers)` normalizes `"Mcp-Session-Id"` to `"Mcp-session-id"`, which bypassed case-sensitive `req.remove_header("Mcp-Session-Id")` on cross-origin redirects. Remediated via `_strip_sensitive_headers()` ([nodaroo/mcp.py:262-267](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L262-L267)) clearing `Authorization` and `Mcp-Session-Id` case-insensitively across both `req.headers` and `req.unredirected_hdrs`.
3. **Custom pinned HTTP/HTTPS transport hardened & verified on real sockets/TLS:**
   - Multi-record DNS policy rejects the entire destination if **any** returned A/AAAA record is private/restricted, preserves validated IP order, deduplicates cleanly, and tries each validated IP via `_connect_first_target()` ([nodaroo/mcp.py:162-175](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L162-L175)) without issuing a second DNS lookup or falling back to hostname resolution.
   - Strict TLS identity verified with real ephemeral CA + leaf certificates (`cryptography`): TCP connects to the pinned IP while TLS SNI (`server_hostname`, stripping IPv6 `[...]` brackets) and HTTP `Host` carry the original hostname; `_require_strict_ssl_context()` rejects any `SSLContext` lacking `CERT_REQUIRED` or `check_hostname`.
4. **32-character `OWNER_CLAIM_TOKEN` minimum enforced at startup:** `validate_owner_claim_token()` ([nodaroo/config.py:133-151](file:///d:/nodaroo-telegram-agent/nodaroo/config.py#L133-L151)) refuses empty or `< 32`-character configured `OWNER_CLAIM_TOKEN` values cleanly without echoing the secret.

**Post-fix verification:**
- **Windows (`Python 3.12.13`):** `210 passed, 3 skipped in 82.43s`, Ruff exit `0`, `compileall` exit `0`, `uvx pip-audit` on `requirements.txt` & `requirements-dev.txt` exit `0`, `git diff --check` exit `0`.
- **Linux (`Ubuntu 24.04` WSL2, `Python 3.12.3`):** `213 passed in 43.91s` (0 skipped, 0 failed), Ruff exit `0`, `compileall` exit `0`, `pip-audit --local` exit `0`.

---

## 2. Scope and Methodology

- **Files audited line-by-line:** `nodaroo/mcp.py`, `nodaroo/security.py`, `nodaroo/config.py`, `nodaroo/memory.py`, `nodaroo/skills.py`, `nodaroo/delivery.py`, `main.py`.
- **Verification layers (explicitly separated):**
  1. **Isolated historical baseline reproduction:** Detached worktree at `0669032` with `tests/security` from `608c248` (`24 failed, 35 passed`).
  2. **Unit-level & mocked adversarial tests:** DNS multi-record policies, changing DNS answers, IP parsing/ambiguity, mock socket fallback, secret redaction/false positives, concurrent MCP approvals/claims, skill symlink escapes.
  3. **Real kernel socket & TLS integration tests:** Real local TCP servers on `127.0.0.1` and `::1`, real two-server cross-port redirect chains, real local `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` handshakes signed by ephemeral RSA-2048 CA certificates.
  4. **Subprocess startup & configuration enforcement tests:** Clean subprocess imports of `main.py` via `run_startup()` with env vars and `bot.py`.

---

## 3. Security Findings Summary Matrix

| ID | Severity | Location | Finding | Status |
|---|---|---|---|---|
| **S1** | **HIGH** | [nodaroo/mcp.py:154-252](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L154-L252), [317-395](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L317-L395) | DNS rebinding TOCTOU, multi-IP pinning, `ProxyHandler({})`, strict `CERT_REQUIRED` + `check_hostname` TLS enforcement | **VERIFIED IN AGENT TESTS** |
| **S2** | **HIGH** | [nodaroo/mcp.py:41-151](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L41-L151) | Ambiguous IPv4 (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`), IPv6 NAT64/translated, zone IDs, malformed ports/userinfo | **VERIFIED IN AGENT TESTS** |
| **S3** | **HIGH** | [nodaroo/mcp.py:255-296](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L255-L296) | `https -> http` redirect downgrade, case-insensitive `Authorization` & `Mcp-Session-Id` cross-origin stripping, `urljoin` relative resolution, 3-hop cap | **VERIFIED IN AGENT & SOCKET TESTS** |
| **S4** | **MEDIUM** | [nodaroo/security.py:29-68](file:///d:/nodaroo-telegram-agent/nodaroo/security.py#L29-L68), [nodaroo/memory.py:80](file:///d:/nodaroo-telegram-agent/nodaroo/memory.py#L80), [main.py:686-704](file:///d:/nodaroo-telegram-agent/main.py#L686-L704) | Structured secret false positives, plaintext structured/URL secrets saved in `memory.json`, outgoing runtime secret scrub | **VERIFIED IN AGENT TESTS** |
| **S5** | **MEDIUM** | [nodaroo/mcp.py:330-345](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L330-L345), [537-545](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L537-L545), [main.py:464-471](file:///d:/nodaroo-telegram-agent/main.py#L464-L471) | Non-list `readOnly` string bypass, duplicate server names, non-dict `call.args` crash | **VERIFIED IN AGENT TESTS** |
| **S6** | **LOW** | [nodaroo/skills.py:92-96](file:///d:/nodaroo-telegram-agent/nodaroo/skills.py#L92-L96), [nodaroo/config.py:133-176](file:///d:/nodaroo-telegram-agent/nodaroo/config.py#L133-L176) | Skill symlink traversal and fail-closed `>= 32`-character `OWNER_CLAIM_TOKEN` enforcement | **VERIFIED IN AGENT & SUBPROCESS TESTS** |

---

## 4. DNS Resolution, Multi-Record Policy & Pinning Verification

- **Behavior in `_validate_and_resolve()` ([nodaroo/mcp.py:80-151](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L80-L151)):**
  - Executes a single `socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)` call when `resolve_dns=True`.
  - Rejects empty DNS responses (`RuntimeError`), unparseable address entries, or **any** record whose IP fails `_is_restricted_ip()` (rejecting mixed public+private IPv4, public IPv4+private IPv6, and public IPv6+restricted IPv4).
  - Deduplicates resolved IPs while preserving OS-returned order (`dict.fromkeys`), attaches `request._pinned_ips = tuple(pinned_ips)` onto the `urllib.request.Request`.
- **Transport connection & fallback ([nodaroo/mcp.py:162-252](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L162-L252)):**
  - `_PinnedHTTPConnection` and `_PinnedHTTPSConnection` call `_connect_first_target(self._pinned_ips or (self.host,), ...)` to connect TCP directly to the validated IPs in order.
  - If the first validated IP (e.g., IPv6) fails with `OSError`, `_connect_first_target` tries only the remaining validated pinned IPs without ever re-invoking `getaddrinfo()` or falling back to an unvalidated hostname.
  - If TLS handshake fails in `_PinnedHTTPSConnection.connect()`, `raw_sock.close()` is guaranteed in `except Exception:`.
- **Agent test evidence:**
  - **Mocked multi-record & DNS-change suite (`tests/security/test_transport_tls_and_dns.py`):** Verifies single/multiple IPv4, single/multiple IPv6, duplicate deduplication, mixed public/restricted rejection (v4+v4, v4+v6, v6+v4), empty DNS rejection, dynamic DNS change detection across calls, IPv6-to-validated-IPv4 fallback without second DNS lookup, and hard failure when all validated IPs fail/time out.
  - **Real IPv6 loopback socket test:** `test_real_ipv6_loopback_pinned_transport` opens a live `HTTPServer` on `::1` and completes a full `_post()` RPC over IPv6 on both Windows and Linux.

---

## 5. HTTPS, TLS Identity & Real Socket Evidence

- **Implementation ([nodaroo/mcp.py:154-160](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L154-L160), [194-252](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L194-L252), [308-319](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L308-L319)):**
  - `_require_strict_ssl_context()` enforces `verify_mode == ssl.CERT_REQUIRED` and `check_hostname == True` at `McpServer.__init__()`, `_PinnedHTTPSHandler.__init__()`, and `_PinnedHTTPSConnection.__init__()`.
  - `_PinnedHTTPSConnection.connect()` strips optional IPv6 `[...]` brackets before calling `self._context.wrap_socket(raw_sock, server_hostname=server_hostname)`, while `http.client` sends `Host: <original_host>[:port]`.
  - `_PinnedHTTPSHandler` uses `urllib.request.AbstractHTTPHandler.do_open()`, which sets `Connection: close` and closes the socket per request (no persistent unvalidated connection reuse across requests).
- **Real TLS integration evidence (`test_real_https_pinned_transport_sni_host_and_cert_validation`):**
  - Spins up 3 real local TLS `HTTPServer` instances using `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` and RSA-2048 ephemeral CA + leaf certs generated via `cryptography`:
    1. Valid cert (`SAN=DNS:mcp.example`, signed by trusted test CA): completes full JSON-RPC request while `getaddrinfo` returns `127.0.0.1`; server confirms TLS SNI `mcp.example`, HTTP `Host: mcp.example:<port>`, and peer `127.0.0.1`.
    2. Wrong-host cert (`SAN=DNS:wrong.example`, same trusted CA): rejected with `urllib.error.URLError` (hostname mismatch).
    3. Untrusted-CA cert (`SAN=DNS:mcp.example`, untrusted CA): rejected with `urllib.error.URLError` (certificate verify failed).
    4. Insecure `SSLContext` (`CERT_NONE`, `check_hostname=False`): rejected eagerly by `McpServer(..., ssl_context=...)` with `ValueError`.

---

## 6. Redirect Safety & Ambiguous IP Validation

- **Redirect handler ([nodaroo/mcp.py:255-296](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L255-L296)):**
  - `max_redirections = 3` (verified by `test_redirect_loop_bounded_at_three_hops` hitting a live loop server).
  - Resolves relative `Location` via `urllib.parse.urljoin(req.full_url, newurl.strip())`.
  - Blocks `https -> http` scheme downgrades.
  - Calls `_validate_and_resolve(..., resolve_dns=True)` on every hop and attaches `redirected._pinned_ips`.
  - Compares `_origin_key(old_parts)` vs `_origin_key(new_parts)` (`(scheme, host.rstrip(".").lower(), effective_port)`) and strips `Authorization` and `Mcp-Session-Id` case-insensitively across `redirected.headers` and `redirected.unredirected_hdrs` via `_strip_sensitive_headers()`.
- **Live two-server redirect evidence (`test_live_multi_hop_redirect_strips_headers_and_closes_connections`):**
  - Server A (`http://a.example:<port_a>`) responds `302` to `http://b.example:<port_b>/final` (note: stdlib `HTTPRedirectHandler` converts 302 POST to GET).
  - Server B receives 1 fresh connection (`Connection: close`) with neither `authorization` nor `mcp-session-id` headers.
- **Ambiguous IP rejection (`nodaroo/mcp.py:41-104`, `tests/security/test_ssrf_ip_parsing.py`):**
  - Rejects decimal (`2130706433`), hex (`0x7f.1`, `0x7f000001`), octal (`0177.0.0.1`), short (`127.1`), NAT64 (`64:ff9b::/96`), IPv4-translated (`::ffff:0:0/96`), 6to4/Teredo wrapping restricted IPv4, CGNAT (`100.64.0.0/10`), `%` zone IDs, embedded userinfo, and invalid ports (`22/22` tests passing).

---

## 7. Secret Redaction & Owner Bootstrap Hardening

- **Secret redaction & cross-module hygiene:** Identical to the verified remediations in [nodaroo/security.py](file:///d:/nodaroo-telegram-agent/nodaroo/security.py), [nodaroo/memory.py](file:///d:/nodaroo-telegram-agent/nodaroo/memory.py), and [main.py](file:///d:/nodaroo-telegram-agent/main.py) (`MIN_LITERAL_SECRET_LEN = 8`, negative lookbehind on `STRUCTURED_SECRET_RE`, `remember_note()` refusal on redacted changes, `send_long()`/`reply()` scrubbing).
- **`OWNER_CLAIM_TOKEN` strict 32-character policy ([nodaroo/config.py:133-176](file:///d:/nodaroo-telegram-agent/nodaroo/config.py#L133-L176)):**
  - Leaving `OWNER_CLAIM_TOKEN` unset keeps the existing fail-closed behavior (`ALLOW_OWNER_CLAIM_BOOTSTRAP` defaults to `False`).
  - Explicitly setting `OWNER_CLAIM_TOKEN` (in env or `bot.py`) to an empty/whitespace string or any value shorter than `32` characters raises `RuntimeError` at startup via `validate_owner_claim_token()` without including the secret value in the error message.
  - Documented in [README.md](file:///d:/nodaroo-telegram-agent/README.md) with an upgrade/migration note for existing deployments using shorter tokens.
  - Verified by 13 tests in [tests/security/test_owner_bootstrap.py](file:///d:/nodaroo-telegram-agent/tests/security/test_owner_bootstrap.py) including parameterized empty/1/11/12/31-char refusals, non-leakage in `stderr`/`stdout`, valid 32-char startup + `/claim` success + duplicate claim refusal, `bot.py` empty token refusal, concurrent claim race, corrupt `owner.json`, and group-chat refusal.

---

## 8. HTTP Keep-Alive, Chunked, SSE & Session Isolation Evidence

- **Keep-Alive & zero connection-pool reuse (`test_http11_keep_alive_never_reuses_sockets_and_closes_cleanly`):**
  - Verified against a live `HTTP/1.1` `ThreadingHTTPServer` returning `Connection: keep-alive`: two sequential `McpServer._post()` calls opened two distinct client TCP source ports, sent `Connection: close`, and closed both sockets cleanly without pooling.
- **Cross-origin redirect follow-up & session isolation (`test_cross_origin_redirect_followed_by_next_request_isolates_headers_and_sockets`, [nodaroo/mcp.py:464-483](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L464-L483)):**
  - Verified that after a `302` cross-origin redirect from origin `A` to origin `B`, `B` received neither `Authorization` nor `Mcp-Session-Id`, `B`'s `Mcp-Session-Id` did not overwrite `A`'s `srv.session_id`, and a subsequent `srv._post()` re-connected directly to `A` on a new socket with `A`'s original session and credentials.
- **TLS validation under sequential Keep-Alive & redirect (`test_tls_validation_enforced_across_sequential_keepalive_and_redirect_connections`):**
  - Verified sequential HTTPS `keep-alive` requests use distinct client sockets and a subsequent redirect to an untrusted CA is rejected before any HTTP request reaches server `B`.
- **Chunked & long-running SSE streaming (`test_chunked_http_response_decoded_end_to_end`, `test_long_running_sse_response_streams_and_closes_on_match`, [nodaroo/mcp.py:299-375](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L299-L375)):**
  - Verified `Transfer-Encoding: chunked` multi-chunk JSON assembly and incremental `_read_mcp_response()` SSE parsing returning immediately upon matching `id` (`< 1.5s`) even when the server holds the SSE stream open.

---

## 9. Public HTTPS Staging & Private Destination Rejection

- **Deliberately prohibited private destination rejection (`PASSED`):**
  - `McpServer` rejected `http://127.0.0.1/mcp`, `http://192.168.1.50/mcp`, and `http://169.254.169.254/latest/meta-data/` synchronously with `ValueError` (`socket_calls: 0` via instrumented `socket.create_connection`).
- **Configured default public endpoint check (`https://mcp.parallel.ai/mcp`):**
  - DNS resolution & pinning returned `['104.18.14.59', '104.18.15.59']`, and TLS CA chain / SNI / hostname handshake reached the remote endpoint, which responded `HTTP Error 429: Too Many Requests` on `initialize`.
- **Controlled public HTTPS staging (`BLOCKED`):**
  - No controlled, publicly reachable HTTPS MCP staging server with a valid CA-signed certificate, read-only tool, and mutating tool is provisioned in this workspace. Reported honestly as **`BLOCKED`** rather than substituting loopback tests.

---

## 10. Reproduction, Cross-Platform Verification & GitHub Actions CI

- **Pre-fix isolated worktree reproduction (`0669032` + `tests/security` from `608c248`):**
  - `pytest tests/security -v -p no:cacheprovider` → **`24 failed, 35 passed in 13.69s`** (reproducing S1–S6). Worktree removed cleanly afterwards.
- **Local Windows (`Python 3.12.13`, `cryptography==51.0.1`):**
  - `.\.venv\Scripts\python.exe -m compileall -q main.py nodaroo tests` → exit `0`
  - `uvx ruff check --select E,F,W,B,UP,S main.py nodaroo tests` → exit `0` (`All checks passed!`)
  - `.\.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider` → **`215 passed, 3 skipped in 108.10s`**, exit `0` *(the 3 skipped tests are POSIX `chmod 0o600` permission checks on Windows)*
  - `uvx pip-audit -r requirements.txt` & `uvx pip-audit -r requirements-dev.txt` → exit `0` (`No known vulnerabilities found`)
  - `git diff --check` → exit `0`
- **Local Linux (`Ubuntu 24.04` WSL2, `Python 3.12.3`, `cryptography==51.0.1`):**
  - `.venv/bin/python -m compileall -q main.py nodaroo tests` → exit `0`
  - `.venv/bin/ruff check --select E,F,W,B,UP,S main.py nodaroo tests` → exit `0` (`All checks passed!`)
  - `.venv/bin/python -m pytest tests -q -p no:cacheprovider` → **`218 passed in 43.26s`**, exit `0` *(all POSIX `0o600` & concurrency tests pass; 0 skipped)*
  - `uv pip compile requirements.txt` & `requirements-dev.txt` + `.venv/bin/pip-audit --no-deps --disable-pip` + `--local` → exit `0` (`No known vulnerabilities found`; direct `pip-audit -r` inside WSL2 without `python3.12-venv` hit `ensurepip` missing, resolved cleanly via `uv pip compile`)
- **Pull Request & GitHub Actions CI (Run [`47338646487`](https://github.com/amiraq1/nodaroo-telegram-agent/actions/runs/47338646487) on [PR #3](https://github.com/amiraq1/nodaroo-telegram-agent/pull/3), commit `c4a544b`):**
  - [`test (ubuntu-latest, 3.12)`](https://github.com/amiraq1/nodaroo-telegram-agent/actions/runs/47338646487/job/145060429257) → **`pass` (41s)**: Ruff clean, **`218 passed in 24.66s`** (0 skipped)
  - [`test (windows-latest, 3.12)`](https://github.com/amiraq1/nodaroo-telegram-agent/actions/runs/47338646487/job/145060429792) → **`pass` (57s)**: Ruff clean, **`215 passed, 3 skipped in 22.43s`** (3 POSIX permission skips expected)
  - [`dependency-audit`](https://github.com/amiraq1/nodaroo-telegram-agent/actions/runs/47338646487/job/145060429733) → **`pass` (24s)**: `pip-audit -r requirements.txt` & `pip-audit -r requirements-dev.txt` both report `No known vulnerabilities found`

---

## 11. Migration Notes, Remaining Risks & Final Status

### Migration Instructions
See [CHANGELOG.md](file:///d:/nodaroo-telegram-agent/CHANGELOG.md) for complete release notes and migration steps covering:
1. Fail-closed `/claim` (`ALLOW_OWNER_CLAIM_BOOTSTRAP` defaults to `False`; prefer `ALLOWED_USER_IDS` or `OWNER_CLAIM_TOKEN`).
2. `OWNER_CLAIM_TOKEN` 32+ character enforcement (rotate any legacy `< 32`-character token locally using `python -c "import secrets; print(secrets.token_urlsafe(32))"`).
3. MCP private destination blocking (`allowPrivate: true` per server in `mcp.json` or `MCP_ALLOW_PRIVATE_URLS=true` when intentional local/LAN MCP endpoints are needed).

### Remaining Limitations & Residual Risks
1. **Controlled Public HTTPS MCP Staging (`BLOCKED`):** Live remote public staging verification (end-to-end public MCP `initialize`, `tools/list`, read-only execution, and mutating `/approve` against a controlled public HTTPS server) plus live Telegram Bot API / Gemini API staging tests were not exercised in CI/local verification.
2. **Combined IPv6+TLS loopback:** IPv6 TCP transport was exercised with plaintext HTTP on `::1` and HTTPS+TLS pinning was exercised on `127.0.0.1`; IPv6 bracket stripping for TLS SNI (`[fc00::1]` → `fc00::1`) is verified by inspection rather than a separate `::1` TLS handshake test.
3. **Owner explicit opt-ins (`ACCEPTED RESIDUAL RISK`):** `allowPrivate: true` / `MCP_ALLOW_PRIVATE_URLS=true` intentionally permits private targets and ambient proxies, and `tools: ["*"]` trusts the configured MCP server allowlist.
4. **Short arbitrary literal tokens (`< 8` chars):** `MIN_LITERAL_SECRET_LEN = 8` prevents corrupting ordinary prose words; deployment secrets must be long random tokens (`OWNER_CLAIM_TOKEN >= 32` chars is enforced).
5. **Independent human review pending:** PR [#3](https://github.com/amiraq1/nodaroo-telegram-agent/pull/3) is open against `main` without auto-merge; independent human maintainer approval is required prior to merge.

### Release Gate Status
- **PR & CI Status:** **`READY FOR HUMAN PR REVIEW`** (GitHub Actions Ubuntu, Windows, and `pip-audit` all green on [PR #3](https://github.com/amiraq1/nodaroo-telegram-agent/pull/3))
- **Deployment Gate:** **`CONDITIONAL GO`** *(Controlled Public HTTPS Staging `BLOCKED` due to no provisioned public staging host + live Telegram/Gemini smoke test pending; do not merge without explicit maintainer authorization.)*
