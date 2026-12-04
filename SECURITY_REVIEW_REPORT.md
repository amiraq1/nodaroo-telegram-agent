# Deep Independent Security Code Review — Nodaroo Telegram Agent

**Date:** 2026-12-04  
**Repository:** `https://github.com/amiraq1/nodaroo-telegram-agent`  
**Branch:** `feature/nodaroo-release-candidate`  
**Baseline Reviewed:** `0669032b31cd071348e8c1ba3c14ebf178be551d` (6 preserved commits atop `main@602ebee`)

---

## 1. Executive Summary

An adversarial, line-by-line security audit was conducted against the committed implementation on `feature/nodaroo-release-candidate` (`0669032`), targeting MCP SSRF & transport pinning, ambiguous IP parsing, HTTP redirect handling, secret redaction precision, owner bootstrap & configuration validation, MCP approval lifecycle, and cross-module trust boundaries.

**Key outcome:** The adversarial security test suite (`tests/security/`, 59 tests across 7 modules) initially reproduced **23 real failures** in the `0669032` implementation—most critically:
1. **Transport-level DNS rebinding TOCTOU + `ProxyHandler` SSRF bypass (`HIGH`, S1):** `validate_mcp_destination()` performed a separate pre-flight DNS lookup while `urllib.request.urlopen`/`opener.open()` resolved DNS again inside `http.client` and honored ambient `HTTP_PROXY`/`HTTPS_PROXY` settings.
2. **Ambiguous IPv4 & IPv6 transition SSRF bypass (`HIGH`, S2):** Decimal (`2130706433`), hex (`0x7f.1`, `0x7f000001`), octal (`0177.0.0.1`), and shortened (`127.1`) IPv4 formats bypassed `ipaddress.ip_address()`, while NAT64 (`64:ff9b::/96`), IPv4-translated (`::ffff:0:0/96`), and `%` zone IDs needed explicit blocking.
3. **Redirect downgrade & session-header leak (`HIGH`, S3):** `_ValidatingRedirectHandler` permitted `https://` -> `http://` downgrade, failed to strip `Mcp-Session-Id` on cross-origin redirects, and did not reject embedded URL credentials or invalid ports at validation time.
4. **Cross-module secret leaks & redaction false positives (`MEDIUM`, S4):** `remember_note()` only checked `SECRET_RE`, allowing structured secrets (`api_key=...`) and URL query secrets (`?token=...`) to persist plaintext in `memory.json`; `STRUCTURED_SECRET_RE` lacked word boundaries (`non_secret_setting`); outgoing Telegram delivery did not scrub runtime credentials.
5. **MCP config/approval & skill symlink gaps (`MEDIUM`/`LOW`, S5–S6):** Non-list `readOnly` string (`"*all*"`) iterated characters; duplicate MCP server names weren't skipped; non-dict `call.args` could raise in `ask_mcp`; `skills/*.md` followed symlinks outside `skills/`.

All confirmed vulnerabilities have been remediated cleanly with backward compatibility preserved, verified on **Windows (`186 passed, 3 skipped`, Ruff exit 0)** and **Linux WSL2 Ubuntu 24.04 (`189 passed`, all POSIX tests green, Ruff exit 0, `pip-audit` clean)**.

---

## 2. Scope and Methodology

- **Files audited line-by-line:** `nodaroo/mcp.py`, `nodaroo/security.py`, `nodaroo/config.py`, `nodaroo/memory.py`, `nodaroo/skills.py`, `nodaroo/delivery.py`, `main.py`.
- **Methodology:**
  1. Preserved all 6 existing commits on `feature/nodaroo-release-candidate` (`0669032`).
  2. Probed Python 3.12 URL/IP/DNS parser behavior directly across canonical, ambiguous, transition, and malformed network destinations.
  3. Built adversarial test suite (`tests/security/`, 7 modules) exercising transport socket creation, DNS rebinding mocks, proxy env vars, redirect chains, secret patterns, false positives, concurrent approvals, and symlinks.
  4. Verified 23 failing reproductions before applying targeted fixes; re-verified full suite across Windows and Linux.

---

## 3. MCP SSRF Findings (Summary Matrix)

| ID | Severity | Location | Finding | Status |
|---|---|---|---|---|
| **S1** | **HIGH** | [nodaroo/mcp.py:154-212](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L154-L212), [300-328](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L300-L328) | DNS rebinding TOCTOU + `ProxyHandler` SSRF bypass | **FIXED AND VERIFIED** |
| **S2** | **HIGH** | [nodaroo/mcp.py:41-140](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L41-L140) | Ambiguous IPv4 (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`), IPv6 NAT64/translated, zone IDs | **FIXED AND VERIFIED** |
| **S3** | **HIGH** | [nodaroo/mcp.py:86-101](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L86-L101), [214-241](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L214-L241) | `https -> http` redirect downgrade, `Mcp-Session-Id` cross-origin leak, URL userinfo & invalid port | **FIXED AND VERIFIED** |
| **S4** | **MEDIUM** | [nodaroo/security.py:29-68](file:///d:/nodaroo-telegram-agent/nodaroo/security.py#L29-L68), [nodaroo/memory.py:80](file:///d:/nodaroo-telegram-agent/nodaroo/memory.py#L80), [main.py:694-712](file:///d:/nodaroo-telegram-agent/main.py#L694-L712) | Structured secret false positives, plaintext structured/URL secrets saved in `memory.json`, outgoing runtime secret scrub | **FIXED AND VERIFIED** |
| **S5** | **MEDIUM** | [nodaroo/mcp.py:273-280](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L273-L280), [454-470](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L454-L470), [main.py:468-469](file:///d:/nodaroo-telegram-agent/main.py#L468-L469) | String `readOnly` iteration bypass, duplicate server names, non-dict `call.args` crash | **FIXED AND VERIFIED** |
| **S6** | **LOW** | [nodaroo/skills.py:92-96](file:///d:/nodaroo-telegram-agent/nodaroo/skills.py#L92-L96), [main.py:182-188](file:///d:/nodaroo-telegram-agent/main.py#L182-L188) | Skill symlink traversal and short `OWNER_CLAIM_TOKEN` startup warning | **FIXED AND VERIFIED** |

---

## 4. DNS Rebinding Assessment

- **Before remediation (`0669032`):** `validate_mcp_destination()` called `socket.getaddrinfo()`, discarded the resolved IP, and then `opener.open()` called `http.client`, which performed a **second** `socket.getaddrinfo()` inside `socket.create_connection()`. A TTL=0 rebinding server could pass validation on lookup 1 (`93.184.216.34`) and redirect the TCP socket to `127.0.0.1` on lookup 2.
- **After remediation:** `_validate_and_resolve()` executes a single `socket.getaddrinfo()` call, rejects the destination if **any** returned A/AAAA record is restricted, and attaches `pinned_ips[0]` to `request._pinned_ip`. `_PinnedHTTPHandler` / `_PinnedHTTPSHandler` (subclassing `urllib.request.HTTPHandler` / `HTTPSHandler`) open `_PinnedHTTPConnection` / `_PinnedHTTPSConnection`, connecting `socket.create_connection((pinned_ip, port))` directly while passing `server_hostname=self.host` to `ssl_context.wrap_socket()` and sending `Host: <original_host>`. Ambient proxies are disabled via `urllib.request.ProxyHandler({})` when `not self.allow_private`.
- **Verified evidence:** `test_dns_rebinding_cannot_redirect_socket_to_loopback` confirms `lookups["n"] == 1` and `connected_targets == [("93.184.216.34", 80)]`; `test_https_pinned_connection_preserves_sni_and_host_header` confirms TLS SNI `mcp.example` and `Host: mcp.example` over pinned IP `93.184.216.34:443`.

---

## 5. Ambiguous IP Assessment

- **Empirical Python 3.12 finding:** `ipaddress.ip_address()` raised `ValueError` on `2130706433`, `0x7f.1`, `0x7f000001`, `0177.0.0.1`, and `127.1`, whereas `socket.inet_aton()` resolved all of them to `127.0.0.1`. Additionally, `::ffff:0:127.0.0.1` (`::ffff:0:0/96`) and `64:ff9b::127.0.0.1` (`64:ff9b::/96`) reported `ip.is_global == True`.
- **Fix:** `_is_ambiguous_ipv4()` uses `socket.inet_aton()` vs canonical `ipaddress.IPv4Address()` to reject every non-canonical IPv4 form; `_is_restricted_ip()` unwraps `ipv4_mapped`, `sixtofour`, `teredo`, explicitly blocks `64:ff9b::/96`, `64:ff9b:1::/48`, `::ffff:0:0/96`, `100.64.0.0/10`, and checks `not ip.is_global`. Zone identifiers (`%`) are rejected unconditionally.
- **Verified evidence:** `test_ambiguous_and_malformed_destinations_rejected` (21 parameterized payloads) passes 21/21.

---

## 6. Redirect Security Assessment

- **Fixes in `_ValidatingRedirectHandler` ([nodaroo/mcp.py:214-241](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L214-L241)):**
  - Caps redirects at `max_redirections = 3`.
  - Rejects `https -> http` scheme downgrades.
  - Resolves and validates every redirect hop via `_validate_and_resolve(..., resolve_dns=True)` and pins the hop's validated IP onto the redirected `Request`.
  - Rejects embedded credentials (`user:pass@`), invalid ports, ambiguous IPs, and restricted destinations on every hop.
  - Strips both `Authorization` and `Mcp-Session-Id` when `(scheme, netloc)` changes across origins.
- **Verified evidence:** `test_ssrf_redirects.py` (14 test cases including `test_live_local_redirect_to_loopback_blocked_end_to_end`).

---

## 7. Secret Redaction Assessment

- **Positives verified:** Telegram bot tokens, Google API keys (`AIza`), GitHub `gh[pousr]_` / `github_pat_`, GitLab `glpat-`, HuggingFace `hf_`, AWS `AKIA`/`ASIA`, `Bearer`, `Authorization: Bearer|Basic|Token` headers, URL query params, JSON/KV structured secrets (`"token"`, `api_key`, `client_secret`, `password`, etc.), and PEM headers are redacted.
- **False positives fixed:**
  - `MIN_LITERAL_SECRET_LEN = 8` prevents short strings (`"test"`, `"auth"`, `"1234"`) from corrupting normal prose.
  - Added `(?<![A-Za-z0-9_])` negative lookbehind on `STRUCTURED_SECRET_RE` so `non_secret_setting = ...` is untouched.
  - `Authorization` requires non-placeholder values `>= 8` chars (`(?!<)[A-Za-z0-9._~+/=-]{8,}`) so doc examples like `Authorization: Bearer <token>` are untouched.
- **Cross-module gap fixed:** `remember_note()` now rejects any note altered by `redact_secrets(cleaned, literal_secrets=...)` (blocking `api_key=...`, `?token=...`, and active runtime secrets from ever hitting `memory.json`), and `send_long()`/`reply()` scrub active runtime secrets (`redact_literal_secrets`) before Telegram delivery.

---

## 8. Owner Bootstrap Assessment

- **Fail-closed default verified:** When `ALLOWED_USER_IDS` and `OWNER_CLAIM_TOKEN` are unset and `ALLOW_OWNER_CLAIM_BOOTSTRAP` is `False` (default), `/claim` is denied, `gate()` stays silent, and `owner.json` is never created.
- **Corrupt `owner.json`:** `_owner_state()` returns `(None, True)` and refuses both authorization and `/claim` overwrites.
- **Boolean parsing (`env_bool`):** Rejects unexpected values (`"maybe"`) with `RuntimeError`.
- **Short claim token warning:** Logs startup warning if `OWNER_CLAIM_TOKEN` is set and shorter than 12 characters.
- **Verified across all 11 required scenarios** in `tests/security/test_owner_bootstrap.py` and `tests/test_cross_platform_and_security.py`.

---

## 9. MCP Approval Assessment

- `resolve_mcp_approval()` atomically checks expiry and `chat_id` under `_mcp_approval_lock` before popping.
- `is_readonly_mcp_tool()` defaults unknown tools to mutating; `readOnly` in `mcp.json` now requires an actual `list` (preventing string `"*all*"` character iteration from matching `"*"`).
- `ask_mcp()` rejects non-dict `call.args` safely instead of coercing/crashing; `load_mcp_servers()` skips duplicate server names.
- `call_tool()` never retries timeouts, `ConnectionResetError`, or HTTP `5xx` (verified in `test_500_and_connection_reset_never_retried_by_call_tool`), while preserving HTTP 400/404 session-recovery compatibility (`test_expired_session_reconnects_once`).

---

## 10. Cross-Module Findings

1. **`main.py` → `nodaroo/memory.py`:** Passing `_active_literal_secrets()` and using `redact_secrets()` in `remember_note()` closed plaintext storage of `api_key=...`, `?token=...`, and active bot credentials in `memory.json`.
2. **`main.py` → `nodaroo/delivery.py`:** Passing `_scrub_outgoing` (`redact_literal_secrets`) into `send_long()` and `reply()` prevents accidental runtime secret exposure in Telegram replies without breaking code-block outputs.
3. **`nodaroo/skills.py`:** Ignoring symlinks and enforcing `resolve().is_relative_to(skills_dir.resolve())` blocks symlink file-read escapes from `skills/`.

---

## 11. Reproduction Evidence

- **Pre-fix run (`pytest tests/security -v -p no:cacheprovider` against `0669032`):** `23 failed, 34 passed in 3.12s` — independently reproducing S1–S6.
- **Post-fix Windows (`Python 3.12.13`):**
  - `.\.venv\Scripts\python.exe -m compileall -q main.py nodaroo tests` → exit `0`
  - `uvx ruff check --select E,F,W,B,UP,S main.py nodaroo tests` → exit `0` (`All checks passed!`)
  - `.\.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider` → **`186 passed, 3 skipped in 44.55s`**, exit `0`
  - `git diff --check` → exit `0`
- **Post-fix Linux (`Ubuntu 24.04` WSL2 ext4, `Python 3.12.3`):**
  - `.venv/bin/python -m compileall -q main.py nodaroo tests` → exit `0`
  - `~/.local/bin/uvx ruff check --select E,F,W,B,UP,S main.py nodaroo tests` → exit `0` (`All checks passed!`)
  - `.venv/bin/python -m pytest tests -q -p no:cacheprovider` → **`189 passed in 23.30s`**, exit `0` (all 3 POSIX `0o600`/concurrency tests passed)
  - `.venv/bin/pip-audit --local` → exit `0` (`No known vulnerabilities found`)

---

## 12. Fixes Implemented & 13. New Regression Tests

- **Modified runtime modules:** [nodaroo/mcp.py](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py), [nodaroo/security.py](file:///d:/nodaroo-telegram-agent/nodaroo/security.py), [nodaroo/memory.py](file:///d:/nodaroo-telegram-agent/nodaroo/memory.py), [nodaroo/skills.py](file:///d:/nodaroo-telegram-agent/nodaroo/skills.py), [nodaroo/delivery.py](file:///d:/nodaroo-telegram-agent/nodaroo/delivery.py), [main.py](file:///d:/nodaroo-telegram-agent/main.py), [pyproject.toml](file:///d:/nodaroo-telegram-agent/pyproject.toml).
- **New adversarial test suite (`tests/security/`):**
  - [test_ssrf_dns.py](file:///d:/nodaroo-telegram-agent/tests/security/test_ssrf_dns.py) (4 tests)
  - [test_ssrf_redirects.py](file:///d:/nodaroo-telegram-agent/tests/security/test_ssrf_redirects.py) (14 tests)
  - [test_ssrf_ip_parsing.py](file:///d:/nodaroo-telegram-agent/tests/security/test_ssrf_ip_parsing.py) (22 tests)
  - [test_secret_redaction.py](file:///d:/nodaroo-telegram-agent/tests/security/test_secret_redaction.py) (5 tests)
  - [test_owner_bootstrap.py](file:///d:/nodaroo-telegram-agent/tests/security/test_owner_bootstrap.py) (5 tests)
  - [test_mcp_approvals.py](file:///d:/nodaroo-telegram-agent/tests/security/test_mcp_approvals.py) (7 tests)
  - [test_network_policy.py](file:///d:/nodaroo-telegram-agent/tests/security/test_network_policy.py) (2 tests)

---

## 14. Manual Review Package

Reviewers can directly inspect these critical security boundaries:

1. **Transport DNS Pinning & Redirect Handler** — [nodaroo/mcp.py:154-241](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L154-L241), [299-339](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L299-L339)
   - **Attack scenario:** TTL=0 DNS rebinding or `HTTP_PROXY` env var or `302 -> http://127.0.0.1`.
   - **Expected vs Verified behavior:** `ProxyHandler({})` blocks ambient proxy routing; `_PinnedHTTPConnection`/`_PinnedHTTPSConnection` connects directly to `request._pinned_ip` with SNI `server_hostname=self.host`; `_ValidatingRedirectHandler` blocks `https -> http`, validates & pins each hop, and strips `Authorization` + `Mcp-Session-Id` across origins.
2. **Ambiguous IP & Transition Address Validation** — [nodaroo/mcp.py:41-140](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py#L41-L140)
   - **Attack scenario:** `http://2130706433/mcp`, `http://0x7f.1/mcp`, `http://[64:ff9b::127.0.0.1]/mcp`, `http://[fe80::1%eth0]/mcp`, `https://user:pass@host/`.
   - **Expected vs Verified behavior:** Rejected synchronously with `ValueError` prior to any DNS or socket call.
3. **Secret Redaction & Cross-Module Scrubbing** — [nodaroo/security.py:12-68](file:///d:/nodaroo-telegram-agent/nodaroo/security.py#L12-L68), [nodaroo/memory.py:80-84](file:///d:/nodaroo-telegram-agent/nodaroo/memory.py#L80-L84), [main.py:694-712](file:///d:/nodaroo-telegram-agent/main.py#L694-L712)
   - **Attack scenario:** Saving `api_key=...` into `/remember`, or short 4-char secrets corrupting prose, or runtime token echoed by model/MCP.
   - **Expected vs Verified behavior:** Saved secret refused; prose untouched; outgoing Telegram messages scrubbed of active runtime secrets.
4. **Fail-Closed Owner Bootstrap** — [main.py:180-198](file:///d:/nodaroo-telegram-agent/main.py#L180-L198), [225-250](file:///d:/nodaroo-telegram-agent/main.py#L225-L250), [864-910](file:///d:/nodaroo-telegram-agent/main.py#L864-L910)
   - **Attack scenario:** Unconfigured bot deployment or corrupt `owner.json` targeted by stranger `/claim`.
   - **Expected vs Verified behavior:** Denied by default unless `ALLOWED_USER_IDS`, `OWNER_CLAIM_TOKEN`, or explicit `ALLOW_OWNER_CLAIM_BOOTSTRAP=true` is configured; corrupt `owner.json` stays fail-closed.

---

## 15. Residual Risks & Release Status

### Residual Risks
- **Live external services (`NOT VERIFIED`):** Telegram Bot API, Gemini API, and live remote MCP endpoints were not contacted (offline mocked test environment).
- **Short arbitrary secrets (`ACCEPTED RESIDUAL RISK`):** Runtime literals under 8 chars are intentionally excluded from literal substring replacement to avoid corrupting normal text; deployments must use strong tokens (`>= 12` chars, warned at startup for `OWNER_CLAIM_TOKEN`).
- **Owner-configured `allowPrivate` / `tools: ["*"]` (`ACCEPTED RESIDUAL RISK`):** Explicit owner opt-ins trust the configured local/internal MCP endpoint.

### Release Gate Status
**APPROVED FOR HUMAN REVIEW** (and **CONDITIONAL GO** for staging push once committed on `feature/nodaroo-release-candidate` and verified by GitHub Actions CI + one live Telegram smoke test).
