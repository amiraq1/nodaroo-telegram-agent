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

## Notes

- `bot.py`, `memory.json`, `owner.json`, and `mcp.json` are git-ignored:
  secrets and runtime state never belong in the repo.
- Env-only deployments do not need `bot.py`. `ALLOWED_USER_IDS` is optional,
  but when it is set it must contain numeric Telegram ids: a malformed value
  stops startup instead of falling back to `/claim`.
- Each `mcp.json` server needs an `http(s)` URL and an explicit non-empty
  `tools` allowlist; other entries are skipped and logged.
- Tests are offline and need no credentials: `pip install -r
  requirements-dev.txt && python -m pytest tests`.
- Rollback on the original host: point the startup file back to `bot.py`.
