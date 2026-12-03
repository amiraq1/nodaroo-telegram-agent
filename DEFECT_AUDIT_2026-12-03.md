# Defect audit — Nodaroo Telegram agent (Phase 1: derivation)

Date: 2026-12-03. Mode 2 (full-codebase inspection) using the
`defect_discovery` skill. Population: `main.py` (865 lines, all handlers,
state stores, MCP client, memory store, skills loader), `AGENTS.md`,
`skills/*.md` (names/count only). Methods: close reading, mechanical
enumeration of entry points/state, defect-class matrix, and dynamic stub
reproduction of four findings (harness in /tmp/audit-bot during audit).

## Findings (evidence-linked)

### High
1. **No allowlist** — any Telegram user who finds the bot can spend the
   owner's Gemini quota and use MCP/memory; per-user rate limit only
   (main.py handlers, no identity check anywhere). In group chats memory
   is per-chat, so any member can read `/memory` or `/forget all`.
2. **Unbounded state growth** — `user_chats` (full Gemini history per
   chat), `message_times`, `last_message_at`, `forced_skill`,
   `injected_skills` never evict; memory.json caps notes per chat but not
   chat count. On 1 GB RAM this is a slow leak and history growth ends in
   context/quota errors.
3. **No per-chat serialization** — threaded polling + shared dicts with
   only memory/MCP locks. Concurrent messages can interleave one Gemini
   chat history; `get_chat` check-then-create can orphan a chat;
   `mcp_declarations(refresh=True)` reconnects a server outside its lock
   while `call_tool` may be using it.

### Medium (dynamically reproduced)
4. **Skill instructions lost after a failed send** — `apply_skills` marks
   a skill injected before the API call succeeds (main.py:500-515); after
   a failure the next message gets only the short reminder. Reproduced.
5. **MCP empty-declaration cache** — a transient connect failure caches
   `([], {})` (main.py:302-324); `ask_mcp` then reports MCP unavailable
   forever until someone runs `/mcp tools`. Reproduced.
6. **Corrupt memory.json silently wiped** — `_load_memory_store` returns
   `{}` on bad JSON (main.py:108-113); the next save overwrites the file,
   losing all notes with no log. Reproduced.
7. **Code-execution output dropped** — `format_response` only reads
   `code_execution_result` when `response.text` is empty (main.py:595-612),
   so `/code` can omit the actual output. Reproduced.

### Medium (by reading)
8. **429 fallback splits context** — plain-chat retry (main.py:615-625)
   answers in a second history; later messages return to the tools chat
   that never saw that exchange (and vice versa for injected skills).
9. **Unbounded MCP response read** — `_post` reads the whole body before
   truncating (main.py:192-222); a huge/hostile response can exhaust RAM.
   `call_tool` also retries any failure once, which can double-execute a
   non-idempotent tool.
10. **Partial-reply then error** — `send_long` failing mid-way leaves a
    partial answer, then the handler sends a generic error on top
    (main.py:570-572, 826-854). Most command handlers have no try/except,
    so reply failures are silent to the user.
11. **Memory notes unbounded in prompt** — up to 100×500 chars injected
    into every new chat's system prompt (main.py:81-95); `/code` and
    `/mcp` inconsistently skip memory notes entirely.
12. **Silent inputs** — photos/voice/documents get no reply (text-only
    handler, main.py:812); `/models` and `/mcp tools` are not rate
    limited and hit external APIs on every call.

### Low
13. External skill file can silently override a built-in (e.g.
    `skills/coding.md`); `keywords:`/`description:` lines are stripped
    anywhere in the file; no size cap on skill instructions
    (main.py:444-473). Forced skill is not exclusive — auto-selection
    still adds a second skill (main.py:481-497).
14. `load_secrets` only accepts top-level constant assignments and does
    not strip file values; a format edit in bot.py crash-loops startup
    (main.py:36-58).
15. `_SECRET_RE` misses newer key formats (e.g. `github_pat_…`), so the
    memory secret guard and log redaction are incomplete (main.py:102-105).
16. `list_models` truncates at 60 silently and may list non-chat models
    when `supported_actions` is absent (main.py:673-686).

## Not covered
- `bot.py` (holds secrets; deliberately not read) and live server state.
- Real Gemini/Telegram/MCP API behavior under load; no live traffic test.
- Content quality of `skills/*.md` instruction packs.
- Security/CWE audit (out of this skill's scope by design).

## Handoff
Findings 1–16 form the defect population for the
`defect_fixing_verification` skill (Phases 2–4) if Ammar approves fixing.
