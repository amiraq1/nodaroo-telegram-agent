# Nodaroo Telegram Agent

A personal Telegram AI agent powered by Gemini: web search and URL reading,
sandboxed Python execution (`/code`), a skills system (built-in plus
`skills/*.md` packs), persistent memory (`/remember`, `/memory`, `/forget`),
standing instructions from `AGENTS.md`, and an MCP client (`/mcp`) defaulting
to Parallel's anonymous `web_search`/`web_fetch`.

## Run

1. `pip install -r requirements.txt`
2. Copy `bot.example.py` to `bot.py` and fill in your Telegram token and
   Gemini API key (or set `TELEGRAM_TOKEN` / `GEMINI_API_KEY` env vars).
3. `python main.py`
4. Send `/claim` to the bot in a private chat to register as its owner
   (skip if you set `ALLOWED_USER_IDS`).

## Architecture

- `main.py`: entrypoint, Telegram command/message handlers, Gemini chat runtime, and backward-compatible facade.
- `nodaroo/`: modular core (`config.py`, `security.py`, `memory.py`, `skills.py`, `mcp.py`, `delivery.py`).

## Notes

- `bot.py`, `memory.json`, `owner.json`, and `mcp.json` are git-ignored:
  secrets and runtime state never belong in the repo.
- Env-only deployments do not need `bot.py`. `ALLOWED_USER_IDS` is optional,
  but when it is set every entry must be a positive numeric Telegram user ID:
  any malformed token stops startup instead of failing open to `/claim`.
- Corrupt `owner.json` fails closed: `/claim` refuses to overwrite a damaged
  `owner.json` so an attacker cannot hijack ownership; inspect or remove the
  corrupt file manually on the host to re-bootstrap.
- Corrupt or non-dict `memory.json` is preserved as `memory.json.corrupt-<ts>`
  before recovery; memory notes are framed as reference data (not instructions)
  and secrets are filtered on save and redacted on prompt injection.
- `/code` runs Python inside Google Gemini's hosted `ToolCodeExecution` sandbox
  (not on the local bot host). Host files and secrets are not mounted there,
  but prompts and system context (including `AGENTS.md` and memory notes) are
  sent to Gemini, and sandbox CPU/memory/network limits are enforced by Google.
- Each `mcp.json` server needs an `http(s)` URL and an explicit non-empty
  `tools` allowlist; other entries are skipped and logged.
- `"tools": ["*"]` is an explicit escape hatch that exposes every tool the
  server offers to the model; it logs a prominent startup warning. Prefer an
  explicit list. Mutating tools additionally require owner approval (`/approve <id>`
  or `/deny <id>`) unless marked read-only (`"readOnly": ["tool_name"]` or a
  conservative default list: web_search, web_fetch, get_*/read_*/list_*/search_*/fetch_*).
- `/claim` bootstrap: set `OWNER_CLAIM_TOKEN` (minimum 32 characters; generate
  randomly, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`)
  to require `/claim <token>` (constant-time compare, rate-limited against
  brute-force). Any explicitly configured `OWNER_CLAIM_TOKEN` that is empty or
  shorter than 32 characters refuses startup (migration note: existing short
  tokens must be rotated to >= 32 characters). When both `ALLOWED_USER_IDS` and
  `OWNER_CLAIM_TOKEN` are unset, unconfigured `/claim` is denied by default
  (fail-closed); set `ALLOW_OWNER_CLAIM_BOOTSTRAP=true` only if you explicitly
  want legacy first-private-chat-sender bootstrap. Production should set
  `ALLOWED_USER_IDS` instead.
- MCP SSRF policy: `mcp.json` URLs are restricted to `http(s)` public hosts by
  default (blocking loopback, RFC1918 private networks, link-local/metadata IPs,
  and restricted redirects). Set `"allowPrivate": true` on a specific server or
  `MCP_ALLOW_PRIVATE_URLS=true` when an explicit internal/local MCP server is needed.
- 429 fallback drops the tools history and switches to MCP search fallback or
  plain mode when search quota is exhausted (earlier tools-chat turns are lost).
  If the plain-mode retry also fails, plain mode is rolled back.
- Env knobs (defaults = current behaviour): `MODEL`, `MAX_INPUT_CHARS`,
  `MAX_REPLY_CHARS`, `MAX_REPLY_CHUNKS`, `RATE_LIMIT_PER_HOUR`,
  `COOLDOWN_SECONDS`, `MCP_TIMEOUT`, `MCP_MAX_RESULT_CHARS`,
  `MCP_MAX_ROUNDS`, `MCP_CACHE_TTL`, `MCP_MAX_APPROVALS`,
  `MCP_ALLOW_PRIVATE_URLS`, `MAX_TRACKED_CHATS`, `MAX_CHAT_TURNS`,
  `MEMORY_MAX_CHATS`, `GEMINI_TIMEOUT_SECONDS`,
  `UNAUTHORIZED_REPLY_COOLDOWN`, `ALLOW_OWNER_CLAIM_BOOTSTRAP`.
- Tests are offline and need no credentials: `pip install -r
  requirements-dev.txt && python -m pytest tests`.
- Rollback on the original host: point the startup file back to `bot.py`.
