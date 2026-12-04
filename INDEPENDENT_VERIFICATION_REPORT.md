# Independent Engineering Review & Release Gate Report — Nodaroo Telegram Agent

**Date:** 2026-12-04  
**Repository:** `https://github.com/amiraq1/nodaroo-telegram-agent`  
**Base Commit:** `602ebee5dbcef837abbd5155ad55d1af1f471dac` (`main`)  
**Reviewer Role:** Independent Principal Engineer, Git Forensics Specialist, Application Security Auditor, Python QA Engineer, and Release Manager

---

## 1. Executive Summary

An independent, evidence-driven verification and targeted security remediation was performed against the previous Nodaroo hardening and modularization work.

**Key findings from independent verification:**
1. **Claim verification against pre-review working tree:**
   - **108 offline tests, `compileall`, and `pip-audit`:** **VERIFIED** on Windows (`108 passed in 14.45s`) and independently reproduced on Linux (`Ubuntu 24.04`, `Python 3.12.3`, `108 passed in 9.97s`).
   - **Ruff checks (`E,F,W,B,UP,S` across `main.py`, `nodaroo`, `tests`):** **PARTIALLY VERIFIED / FAILED WITHOUT EXCLUSIONS** — the prior run excluded `tests/` and `--ignore E501`; running the full requested `ruff check --select E,F,W,B,UP,S main.py nodaroo tests` produced **242 errors** (6 real lint defects in `tests/test_mcp.py` and `tests/test_phase2.py`, line-length violations, and unconfigured test rule exclusions). Now **FIXED AND VERIFIED** (0 errors across all three targets).
   - **Git state:** Changes were **NOT committed** (zero commits created on `hardening/audit-2026-12-04`; all changes remained in the working tree on `main`).
2. **Additional security & release-gate gaps remediated during this review:**
   - **Unconfigured `/claim` bootstrap (Phase 4):** Replaced accidental open-to-first-sender bootstrap with a fail-closed default (`ALLOW_OWNER_CLAIM_BOOTSTRAP=false`), while preserving `ALLOWED_USER_IDS` and `OWNER_CLAIM_TOKEN` flows.
   - **Secret redaction false positives (Phase 5A):** Raised literal replacement minimum from 4 to 8 characters so short tokens do not corrupt ordinary prose, tightened `Bearer`/header line boundaries (`[ \t]+`), bounded URL query matching, and added structured key-value secret redaction.
   - **MCP SSRF & redirect protection (Phase 5C):** Added explicit IP/hostname and DNS-resolution SSRF validation blocking loopback, RFC1918, CGNAT (`100.64.0.0/10`), link-local/cloud metadata (`169.254.169.254`, `metadata.google.internal`, IPv4-mapped IPv6), and restricted/cross-origin redirects, with explicit opt-in via `MCP_ALLOW_PRIVATE_URLS=true` or `"allowPrivate": true`.
   - **Cross-platform POSIX verification (Phase 3) & CI matrix (Phase 9):** Added real POSIX `0o600` permission and concurrent replace tests (verified on Linux WSL2 ext4), added `pyproject.toml` Ruff config, and added `.github/workflows/ci.yml` covering Ubuntu + Windows on Python 3.12 plus `pip-audit`.

**Final Post-Remediation Gate:**
- **Windows (`Python 3.12.13`):** `127 passed, 3 skipped` (POSIX-only tests), `compileall` exit 0, `ruff` exit 0, `git diff --check` exit 0.
- **Linux (`Ubuntu 24.04` WSL2, `Python 3.12.3`):** **`130 passed`** (all 3 POSIX tests executed and passed), `compileall` exit 0, `ruff` exit 0, `pip-audit --local` exit 0 (`No known vulnerabilities found`).

---

## 2. Git Forensic Findings

All forensic commands were run read-only before any modifications (`git status --porcelain=v2 --branch`, `git branch -avv`, `git stash list`, `git log --all --graph --decorate --oneline -50`, `git reflog --all --date=iso -100`, `git worktree list --porcelain`, `git diff --stat`, `git diff --cached --stat`, `git ls-files --others --exclude-standard`, `git fsck --no-reflogs --unreachable`).

### Forensic Answers
1. **Current branch:** `main` (`origin/main`, ahead/behind `+0 -0`).
2. **Current HEAD:** `602ebee5dbcef837abbd5155ad55d1af1f471dac` (`Fall back to MCP search when Gemini search quota is exhausted`).
3. **Were commits created on a hardening branch?** **No.** The previous `git commit` calls aborted because Git `user.name` and `user.email` were unset on this host.
4. **Does `hardening/audit-2026-12-04` exist locally?** **No.** It was created at `602ebee`, checked out, then deleted after resetting the staging index and checking out `main`.
5. **Were commits left behind after switching to `main`?** **No** commits were created.
6. **Dangling / unreachable objects:** `git fsck --no-reflogs --unreachable` found **0 unreachable commits** and **19 unreachable blobs/trees** created transiently during the aborted staging/commit attempt.
7. **Stashed changes:** None (`git stash list` is empty).
8. **Untracked files:** `nodaroo/` (7 files) and `tests/test_hardening_regression.py` (prior to this review adding `pyproject.toml`, `.github/workflows/ci.yml`, `tests/test_cross_platform_and_security.py`, and this report).
9. **Unstaged modifications:** `README.md`, `main.py`, `tests/conftest.py`, `tests/test_phase2.py`; `git diff --cached --stat` was empty.
10. **Does the working tree contain all reported changes?** **Yes** — all reported refactorings and tests were present in the working tree on `main`, uncommitted.

---

## 3. Actual Branch and Commit State

```text
* 602ebee (HEAD -> main, origin/main, origin/HEAD) Fall back to MCP search when Gemini search quota is exhausted
*   a91e1c8 Merge pull request #2 from amiraq1/phase2/verify-and-close
|\
| * 0a411a4 (origin/phase2/verify-and-close) Phase 2: append verification matrix, decisions and report
| * e239dd9 Phase 2: verify claims and close D1-D5, N9, N10
* | d0d4a56 Merge pull request #1 from amiraq1/audit/hardening-2026-12-03
|\|
| * 914a690 (origin/audit/hardening-2026-12-03) Add audit report, config requirements and dev test setup
| * 4617ae8 Bound reply size to prevent Telegram reply floods
| * 9a32dd5 Validate MCP server config and stop retrying non-idempotent calls
| * a288544 Fix per-chat state eviction and serialize /clear
| * 34352d3 Preserve memory data on unreadable store; frame notes as data
| * 967aeaa Harden startup config: optional bot.py, validated ALLOWED_USER_IDS
|/
* f4cda3a Nodaroo Telegram agent: Gemini + skills + MCP + persistent memory
```

- **Relationship:** `origin/main` (`602ebee`) is the sole committed baseline. All work from both the initial hardening pass and this independent review sits cleanly in the working tree on `main` awaiting author identity configuration (`git config user.name` / `user.email`) and review commits.

---

## 4. Windows Verification Evidence

- **OS & Architecture:** Windows (`platform win32`), `x86_64`
- **Python Version:** CPython `3.12.13` (`D:\nodaroo-telegram-agent\.venv\Scripts\python.exe`)
- **Installed Dependencies:** `google-genai==3.7.0`, `pytelegrambotapi==4.37.1`, `pytest==9.2.0` (41 packages total in `.venv`)

| Check | Exact Command | Exit Code | Outcome | Status |
|---|---|---|---|---|
| Baseline compile (pre-review) | `.\.venv\Scripts\python.exe -m compileall -q main.py nodaroo tests` | `0` | Clean | `VERIFIED` |
| Baseline pytest (pre-review) | `.\.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider` | `0` | `108 passed in 14.45s` | `VERIFIED` |
| Baseline Ruff (unscoped) | `uvx ruff check --select E,F,W,B,UP,S main.py nodaroo tests` | `1` | `242 errors` (revealed 6 real test lint bugs + `E501` + test `S101`/`S105`) | `PARTIALLY VERIFIED` → Fixed |
| Post-remediation compile | `.\.venv\Scripts\python.exe -m compileall -q main.py nodaroo tests` | `0` | Clean | `FIXED AND VERIFIED` |
| Post-remediation Ruff | `uvx ruff check --select E,F,W,B,UP,S main.py nodaroo tests` | `0` | `All checks passed!` | `FIXED AND VERIFIED` |
| Post-remediation pytest | `.\.venv\Scripts\python.exe -m pytest tests -v -p no:cacheprovider` | `0` | `127 passed, 3 skipped in 19.58s` (3 skips = POSIX-only tests) | `FIXED AND VERIFIED` |
| Diff whitespace | `git diff --check` | `0` | Clean | `VERIFIED` |
| Runtime dependency audit | `uvx pip-audit -r requirements.txt` | `0` | `No known vulnerabilities found` | `VERIFIED` |
| Dev dependency audit | `uvx pip-audit -r requirements-dev.txt` | `0` | `No known vulnerabilities found` | `VERIFIED` |

---

## 5. Linux Verification Evidence

- **OS & Architecture:** `Linux DESKTOP-F2ITPS7 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux` (`Ubuntu 24.04`, real ext4 filesystem in `~/nodaroo-verify`)
- **Python Version:** CPython `3.12.3`
- **Installed Dependencies:** `google-genai==3.7.0`, `pytelegrambotapi==4.37.1`, `pytest==9.2.0` (40 packages in Linux `.venv`)

| Check | Exact Command | Exit Code | Outcome | Status |
|---|---|---|---|---|
| Baseline compile & pytest (pre-review) | `.venv/bin/python -m compileall -q main.py nodaroo tests && .venv/bin/python -m pytest tests -q -p no:cacheprovider` | `0` | `108 passed in 9.97s` | `VERIFIED` |
| Post-remediation compile | `.venv/bin/python -m compileall -q main.py nodaroo tests` | `0` | Clean | `FIXED AND VERIFIED` |
| Post-remediation Ruff | `~/.local/bin/uvx ruff check --select E,F,W,B,UP,S main.py nodaroo tests` | `0` | `All checks passed!` | `FIXED AND VERIFIED` |
| Post-remediation pytest (incl. POSIX) | `.venv/bin/python -m pytest tests -v -p no:cacheprovider` | `0` | **`130 passed in 14.65s`** (including `0o600` owner/memory mode, permission warning, and concurrent POSIX replace tests) | `FIXED AND VERIFIED` |
| Linux `pip-audit` (`--local`) | `.venv/bin/pip-audit --local` | `0` | `No known vulnerabilities found` | `VERIFIED` |

---

## 6. Security Review

### A. MCP Approval Lifecycle (`nodaroo/mcp.py`, `main.py`)
- **Atomic consumption (`FIXED AND VERIFIED`):** `resolve_mcp_approval(approval_id, chat_id=...)` validates expiry (`MCP_APPROVAL_TTL`) and `chat_id` ownership inside `_mcp_approval_lock` before popping. Four concurrent threads racing on `/approve <id>` execute `server.call_tool()` exactly once (`test_concurrent_approve_executes_mutating_tool_once`).
- **One-time & isolated (`FIXED AND VERIFIED`):** Popped atomically on first resolution; `/deny` enforces `chat_id` matching (`test_deny_enforces_chat_isolation`); both `/approve` and `/deny` require owner authorization via `gate()`.
- **Unknown tools & argument validation (`FIXED AND VERIFIED`):** `is_readonly_mcp_tool()` conservatively defaults unknown tools to mutating (requiring `/approve`). `call_tool()` rejects non-allowlisted tools and non-`dict` arguments (`TypeError`).
- **Uncertain execution on timeout/drop (`VERIFIED`):** Timeouts and dropped connections are never retried; user receives `"الأداة ربما نُفّذت (مهلة/انقطاع) — تحقق قبل إعادة المحاولة."`. Only HTTP 400/404 (session gone) reconnects and retries once.

### B. Memory & Concurrency (`nodaroo/memory.py`, `main.py`)
- **Locking & atomic writes (`FIXED AND VERIFIED`):** `_memory_lock` (`threading.RLock`) protects `load_memory_store()`, `remember_note()`, `forget_notes()`, and `backup_broken_memory()`. Writes go to unique sibling temp files with POSIX `0o600` before `Path.replace()`.
- **Backup collision & eviction (`FIXED AND VERIFIED`):** Same-second corruptions receive unique `uuid` suffixes; `MEMORY_MAX_CHATS` bounds stored chats in LRU order; `forget_notes()` removes empty chat keys; active per-chat sessions use monotonic `_activity_seq` LRU eviction and per-chat `RLock` (`chat_lock(chat_id)`).
- **Verified concurrency (`FIXED AND VERIFIED`):** Tested on both Windows and Linux POSIX ext4 (`test_concurrent_ask_agent_on_same_chat_is_serialized`, `test_posix_concurrent_memory_read_write_preserves_0600`).

---

## 7. MCP SSRF Assessment

- **Policy implemented (`FIXED AND VERIFIED`):**
  - `validate_mcp_destination(url, allow_private=False, resolve_dns=False)` enforces `http`/`https` schemes with a valid hostname.
  - Unless explicitly opted in (`MCP_ALLOW_PRIVATE_URLS=true` or `"allowPrivate": true` per server in `mcp.json`), rejects:
    - Loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`)
    - RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`)
    - CGNAT (`100.64.0.0/10`)
    - Link-local & cloud metadata (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `metadata`, IPv4-mapped IPv6 `::ffff:169.254.169.254`, unspecified `0.0.0.0`/`::`).
  - Live `McpServer._post()` calls resolve DNS via `socket.getaddrinfo()` pre-flight and use `_ValidatingRedirectHandler` to validate redirect targets before following and strip `Authorization` on cross-origin redirects.
- **Residual Limitation (`ACCEPTED RESIDUAL RISK`):** Standard-library `urllib.request` performs its own TCP socket lookup inside `http.client` after pre-flight `getaddrinfo()`. A tiny TOCTOU window remains against an attacker-controlled DNS server returning a public IP on query 1 and a private IP milliseconds later with TTL=0 (rapid DNS rebinding). Full mitigation would require pinning the validated IP at the socket/TLS layer with SNI override.

---

## 8. Owner Bootstrap Decision

- **Previous risk:** When both `ALLOWED_USER_IDS` and `OWNER_CLAIM_TOKEN` were unset, the first private-chat user to send `/claim` silently became owner.
- **Implemented decision (`FIXED AND VERIFIED`):**
  - Added `ALLOW_OWNER_CLAIM_BOOTSTRAP` (boolean env var, default **`false`**).
  - When `ALLOWED_USER_IDS` and `OWNER_CLAIM_TOKEN` are both unset and `ALLOW_OWNER_CLAIM_BOOTSTRAP` is `false`:
    - Startup logs an `INFO` notice (and still boots for env inspection/tests).
    - `claim_owner()` refuses `/claim` with a configuration instruction.
    - `gate()` does not invite strangers to `/claim`.
  - Corrupt `owner.json` continues to fail closed (`_owner_state()` returns `(None, True)`), blocking `/claim` takeover.
- **Migration implication:** Deployments that previously relied on unconfigured first-sender `/claim` must now either set `ALLOWED_USER_IDS` (recommended), set `OWNER_CLAIM_TOKEN`, or explicitly set `ALLOW_OWNER_CLAIM_BOOTSTRAP=true` for initial one-time setup (and unset it afterwards). Existing valid `owner.json` files continue to authorize the existing owner unchanged.

---

## 9. Secret Redaction Findings

- **Defect found in review:** `redact_secrets()` previously replaced any runtime literal secret with `len(secret) >= 4`. Short strings (e.g., `"test"`, `"auth"`, `"secret"`) could destroy unrelated ordinary prose in logs or memory notes. Additionally, `Bearer\s+` could match across newlines, URL query regex could swallow trailing `)`/`"` delimiters, and structured JSON/KV secrets (`"api_key": "..."`, `password=...`) were missed.
- **Remediation (`FIXED AND VERIFIED`):**
  - Raised `MIN_LITERAL_SECRET_LEN = 8`.
  - Restricted `Bearer` whitespace matching to `[ \t]+` and added `Authorization: Bearer|Basic|Token ...` header matching.
  - Added `STRUCTURED_SECRET_RE` for key-value/JSON sensitive fields (`>= 8` chars, excluding `[redacted]`).
  - Bounded `URL_SECRET_RE` value capture with `[^&\s"'>)]+`.
  - Verified with both positive and negative tests (`test_short_literal_secret_does_not_corrupt_ordinary_text`, `test_structured_fields_and_boundaries_redacted_precisely`).
- **Residual Risk (`ACCEPTED RESIDUAL RISK`):** Arbitrary unstructured passphrases without known prefixes, structured field names, or >=8-char runtime secret matches cannot be heuristically detected.

---

## 10. Backward Compatibility Inventory

Verified via AST symbol comparison against `git show 602ebee:main.py` and full test suite execution:

- **Verified Public & Internal Symbol Compatibility (`VERIFIED`):**
  - **0 missing top-level symbols** (`MISSING: []` between `602ebee:main.py` and current `main.py`).
  - All configuration constants (`MODEL`, `MAX_INPUT_CHARS`, `MAX_REPLY_CHARS`, `MAX_REPLY_CHUNKS`, `RATE_LIMIT_PER_HOUR`, `COOLDOWN_SECONDS`, `MCP_TIMEOUT`, `MCP_MAX_RESULT_CHARS`, `MCP_MAX_ROUNDS`, `MAX_TRACKED_CHATS`, `MAX_CHAT_TURNS`, `GEMINI_TIMEOUT_SECONDS`, `UNAUTHORIZED_REPLY_COOLDOWN`, `MEMORY_FILE`, `OWNER_FILE`, `MCP_CONFIG_FILE`, `ALLOWED_USER_IDS`, `OWNER_CLAIM_TOKEN`, `SKILLS`, `BUILTIN_SKILLS`, `MCP_SERVERS`, `SEARCH_TOOLS`, `CODE_TOOLS`, `HELP_TEXT`, `SYSTEM_PROMPT`).
  - All functions/classes (`McpServer`, `load_secrets`, `parse_allowed_user_ids`, `is_authorized`, `gate`, `load_agents_md`, `effective_system_prompt`, `memory_notes`, `remember_note`, `forget_notes`, `load_mcp_servers`, `mcp_declarations`, `is_readonly_mcp_tool`, `create_mcp_approval`, `get_mcp_approval`, `resolve_mcp_approval`, `ask_mcp`, `log_error`, `load_skills`, `select_skills`, `apply_skills`, `chat_lock`, `get_chat`, `clear_chat`, `rate_limited`, `split_text`, `send_long`, `reply`, `extract_sources`, `format_response`, `ask_agent`, `run_code`).
  - All Telegram handlers (`/start`, `/help`, `/myid`, `/claim`, `/models`, `/clear`, `/remember`, `/memory`, `/forget`, `/agents`, `/skills`, `/skill`, `/mcp`, `/approve`, `/deny`, `/search`, `/code`, `/status`, text handler, non-text handler).
  - Mutable state dicts/sets (`user_chats`, `message_times`, `last_message_at`, `chat_turns`, `plain_mode_chats`, `_chat_locks`, `forced_skill`, `injected_skills`, `_mcp_approvals`, `_unauth_last_reply`).
- **Verified Internal Test Compatibility (`VERIFIED`):** All 81 original tests run and pass after aligning 5 legacy open-bootstrap assertions (`test_access.py`, `test_phase2.py`) with the new fail-closed `ALLOW_OWNER_CLAIM_BOOTSTRAP` opt-in requirement.
- **Behavioral Breaking Change (Intentional Security Fix):** Unconfigured `/claim` bootstrap now requires `ALLOW_OWNER_CLAIM_BOOTSTRAP=true`, `OWNER_CLAIM_TOKEN`, or `ALLOWED_USER_IDS`; MCP servers targeting loopback/RFC1918/metadata IPs now require `MCP_ALLOW_PRIVATE_URLS=true` or `"allowPrivate": true`.
- **Unknown External Consumer Compatibility (`NOT VERIFIED`):** External scripts importing internal helpers directly from `main.py` or deploying only `main.py` without copying the `nodaroo/` directory are unverified; single-file copy deployments must now deploy both `main.py` and `nodaroo/`.

---

## 11. Revised Severity Matrix (R1–R11 + Review Additions)

| ID | Original Rating | Revised Rating | Technical Justification | Final Status |
|---|---|---|---|---|
| **R1** | HIGH | **CRITICAL** | In an unclaimed deployment with corrupt `owner.json`, any private-chat stranger could invoke `/claim` to overwrite `owner.json` and escalate to full bot owner (complete auth bypass). | **FIXED AND VERIFIED** |
| **R2** | HIGH | **HIGH** | Concurrent `/approve <id>` TOCTOU allowed a mutating MCP tool to execute twice and crashed the second handler on `NoneType`; `/deny` lacked chat isolation. | **FIXED AND VERIFIED** |
| **R3** | HIGH | **HIGH** | Unlocked `load_memory_store()` / `backup_broken_memory()` raced with concurrent `remember_note()` / `forget_notes()`, risking silent `memory.json` replacement/data loss under concurrent access. | **FIXED AND VERIFIED** |
| **R4** | HIGH | **HIGH** | Partial-invalid `ALLOWED_USER_IDS="42, typo"` silently dropped entries; `bot.py` `None` constants became literal `"None"` tokens (potential auth/startup misconfiguration). | **FIXED AND VERIFIED** |
| **R5** | MEDIUM | **HIGH** | `McpServer.connect()` had `or not self.allowed` fail-open exposing all server tools if `allowed` was empty, and lacked SSRF/redirect protection. | **FIXED AND VERIFIED** |
| **R6** | MEDIUM | **MEDIUM** | Unlocked/unexpiring `_mcp_declarations` cache, unsanitized Gemini function names, and blocking network call in `/status`. | **FIXED AND VERIFIED** |
| **R7** | MEDIUM | **MEDIUM** | FIFO eviction evicted active owner chats under load; unsynchronized skill/state dict reads risked concurrent mutation errors. | **FIXED AND VERIFIED** |
| **R8** | MEDIUM | **MEDIUM** | Post-skill `"http"` check triggered wrong MCP fallback; sticky `plain_mode_chats` persisted on global 429 failure; `source_block` could exceed `MAX_REPLY_CHARS`. | **FIXED AND VERIFIED** |
| **R9** | MEDIUM | **MEDIUM** | Unthrottled `/claim` token guessing; unthrottled `/myid` reflection; missing modern secret patterns and runtime value redaction; short literal false-positive risk. | **FIXED AND VERIFIED** |
| **R10** | LOW | **LOW** | Mixed-case skill filenames could conflict on Linux; `@botname` command suffixes failed `/search`/`/code`; unguarded `reply_to`/`send_chat_action`. | **FIXED AND VERIFIED** |
| **R11** | LOW | **LOW** | Windows `run_startup()` stripped `SYSTEMROOT`, breaking all startup tests on Windows (`WinError 10106`). | **FIXED AND VERIFIED** |
| **R12** | *(New)* | **HIGH** | Unconfigured open `/claim` bootstrap allowed first private-chat stranger to claim ownership when `ALLOWED_USER_IDS` and `OWNER_CLAIM_TOKEN` were unset. | **FIXED AND VERIFIED** |
| **R13** | *(New)* | **MEDIUM** | Pre-review Ruff failed (`242` findings including 6 real test lint defects and missing Ruff config). | **FIXED AND VERIFIED** |

---

## 12. CI Workflow Results

- Added [ci.yml](file:///d:/nodaroo-telegram-agent/.github/workflows/ci.yml) and [pyproject.toml](file:///d:/nodaroo-telegram-agent/pyproject.toml):
  - `test` job matrix: `ubuntu-latest` + `windows-latest` on Python `3.12`, installing `requirements.txt`, `requirements-dev.txt`, and `ruff`, executing `compileall`, `ruff check --select E,F,W,B,UP,S main.py nodaroo tests`, `pytest tests -q -p no:cacheprovider`, and `git diff --check`.
  - `dependency-audit` job: `ubuntu-latest` running `pip-audit -r requirements.txt` and `pip-audit -r requirements-dev.txt`.
- **Execution status:** All CI steps were **VERIFIED** locally on both Windows 11 (`Python 3.12.13`) and WSL2 `Ubuntu 24.04` (`Python 3.12.3`). Remote GitHub Actions execution is **NOT VERIFIED** because changes have not been pushed.

---

## 13. Remaining Risks

1. **Live API integration (`NOT VERIFIED`):** Telegram Bot API polling, live Gemini API (`gemini-3.5-flash-lite` grounding, code execution, 429 behavior), and live MCP servers were not called (no production secrets in offline suite).
2. **DNS Rebinding TOCTOU (`ACCEPTED RESIDUAL RISK`):** `urllib.request` re-resolves DNS after pre-flight `socket.getaddrinfo()` validation.
3. **Model judgment & external skills (`ACCEPTED RESIDUAL RISK`):** External `skills/*.md` and MCP tool outputs are framed as secondary/tool data, not OS-sandboxed.
4. **Remote CI run (`NOT VERIFIED`):** `.github/workflows/ci.yml` has not run on GitHub-hosted runners yet.

---

## 14. Exact Changes Made (Combined Working Tree vs `602ebee`)

- **New package [nodaroo/](file:///d:/nodaroo-telegram-agent/nodaroo/__init__.py):**
  - [config.py](file:///d:/nodaroo-telegram-agent/nodaroo/config.py): `env_str`, `env_bool`, `env_int`, `check_private_permissions`, `read_bot_py_values`, `parse_allowed_user_ids`, `load_secrets`.
  - [security.py](file:///d:/nodaroo-telegram-agent/nodaroo/security.py): `MIN_LITERAL_SECRET_LEN=8`, `SECRET_RE`, `URL_SECRET_RE`, `STRUCTURED_SECRET_RE`, `redact_secrets`, `log_error`, `atomic_write_text`, `owner_state`, `valid_sender_id`.
  - [memory.py](file:///d:/nodaroo-telegram-agent/nodaroo/memory.py): locked JSON store, collision-proof corrupt backups, `MEMORY_MAX_CHATS` LRU cap, empty-key cleanup, prompt secret redaction.
  - [skills.py](file:///d:/nodaroo-telegram-agent/nodaroo/skills.py): lowercase skill keys, top-5 header parsing, secondary external framing.
  - [mcp.py](file:///d:/nodaroo-telegram-agent/nodaroo/mcp.py): `validate_mcp_destination`, `_ValidatingRedirectHandler`, empty allowlist rejection, `dict` args validation, SSE `id` preference, function name sanitization, atomic `resolve_mcp_approval`, bounded approvals.
  - [delivery.py](file:///d:/nodaroo-telegram-agent/nodaroo/delivery.py): safe reply/typing wrappers, `executable_code`/outcome formatting, `source_block` budget cap.
- **Modified [main.py](file:///d:/nodaroo-telegram-agent/main.py):** Wired `nodaroo/*`, added `ALLOW_OWNER_CLAIM_BOOTSTRAP` (default `False`), `MCP_ALLOW_PRIVATE_URLS` (default `False`), monotonic `_activity_seq` LRU eviction, `_mcp_decl_lock` + `MCP_CACHE_TTL`, raw-prompt URL check, 429 plain-mode rollback, `@botname` command normalization, `_is_chat_model()` filter.
- **Modified / New Tests:** [tests/conftest.py](file:///d:/nodaroo-telegram-agent/tests/conftest.py), [tests/test_access.py](file:///d:/nodaroo-telegram-agent/tests/test_access.py), [tests/test_mcp.py](file:///d:/nodaroo-telegram-agent/tests/test_mcp.py), [tests/test_phase2.py](file:///d:/nodaroo-telegram-agent/tests/test_phase2.py), [tests/test_hardening_regression.py](file:///d:/nodaroo-telegram-agent/tests/test_hardening_regression.py), [tests/test_cross_platform_and_security.py](file:///d:/nodaroo-telegram-agent/tests/test_cross_platform_and_security.py).
- **Tooling & Docs:** [pyproject.toml](file:///d:/nodaroo-telegram-agent/pyproject.toml), [.github/workflows/ci.yml](file:///d:/nodaroo-telegram-agent/.github/workflows/ci.yml), [README.md](file:///d:/nodaroo-telegram-agent/README.md), and this report.

---

## 15. Final Release Recommendation

**CONDITIONAL GO (Ready to commit and push to a PR branch; hold production deploy until staging smoke test passes).**

1. Configure Git identity (`git config user.name` / `user.email`), commit logical stages on a dedicated branch, and push to trigger `.github/workflows/ci.yml` on GitHub-hosted Ubuntu and Windows runners.
2. Set `ALLOWED_USER_IDS` (preferred) or `OWNER_CLAIM_TOKEN` in production environment variables before starting the bot.
3. Perform one manual live smoke test in a private Telegram chat (`/status`, `/search`, `/code`, `/mcp tools`, `/memory`) with real credentials before declaring production release complete.
