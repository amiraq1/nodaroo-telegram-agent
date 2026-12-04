# Changelog

All notable security, architectural, and operational changes to **Nodaroo Telegram Agent** are documented in this file.

## Unreleased (`feature/nodaroo-release-candidate`)

### Breaking Changes

1. **Fail-closed `/claim` owner bootstrap by default**
   - **Previous behavior:** When `ALLOWED_USER_IDS` was empty and no `OWNER_CLAIM_TOKEN` was set, the first private-chat user to send `/claim` could claim ownership automatically.
   - **New behavior:** When both `ALLOWED_USER_IDS` and `OWNER_CLAIM_TOKEN` are unset, unconfigured `/claim` is denied by default (`ALLOW_OWNER_CLAIM_BOOTSTRAP` defaults to `False`). Corrupt or unreadable `owner.json` files also fail closed and refuse overwrites.
   - **Migration:** Set `ALLOWED_USER_IDS` explicitly (recommended for production), configure a 32+ character `OWNER_CLAIM_TOKEN`, or temporarily set `ALLOW_OWNER_CLAIM_BOOTSTRAP=true` if you intentionally want legacy first-sender `/claim`. If upgrading a host that already owns a valid `owner.json`, existing ownership continues working without re-claiming.

2. **`OWNER_CLAIM_TOKEN` minimum length of 32 characters**
   - **Previous behavior:** Any non-empty `OWNER_CLAIM_TOKEN` booted cleanly (tokens under 12 characters only logged a warning).
   - **New behavior:** Explicitly configuring `OWNER_CLAIM_TOKEN` (in environment variables or `bot.py`) to an empty/whitespace string or any value shorter than **32 characters** refuses startup (`RuntimeError`) via `validate_owner_claim_token()`. Leaving `OWNER_CLAIM_TOKEN` completely unset remains valid.
   - **Safe token generation (run locally; never paste real secrets into commits or chat logs):**
     ```bash
     python -c "import secrets; print(secrets.token_urlsafe(32))"
     # or
     openssl rand -base64 32
     ```
   - **Migration:** Rotate any existing `OWNER_CLAIM_TOKEN` shorter than 32 characters to a newly generated 32+ character random token before restarting the bot.

3. **MCP private & ambiguous destination restrictions by default**
   - **Previous behavior:** MCP server URLs did not block private/internal IP ranges, CGNAT, transition IPv6 ranges, ambiguous IPv4 notations, DNS rebinding TOCTOU, ambient `HTTP_PROXY`/`HTTPS_PROXY` routing, or `https -> http` redirect downgrades.
   - **New behavior:** All MCP URLs in `mcp.json` default to strict public `http(s)` validation (`allow_private=False`):
     - Rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local/metadata (`169.254/16`, `fe80::/10`, `metadata.google.internal`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), IPv4-translated (`::ffff:0:0/96`), IPv6 zone IDs (`%`), non-canonical/ambiguous IPv4 forms (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`), embedded credentials (`user:pass@`), invalid ports, non-`http(s)` schemes, and ambient proxy environment bypasses (`ProxyHandler({})`).
     - Rejects a hostname if DNS returns empty results or if **any** A/AAAA record resolves to a restricted address.
     - Pins validated IPs onto the transport connection (`_PinnedHTTPConnection` / `_PinnedHTTPSConnection`) with strict TLS verification (`CERT_REQUIRED`, `check_hostname=True`, original SNI & `Host`).
     - Bounds HTTP redirects at 3 hops, rejects `https -> http` downgrades, validates/pins every hop, and strips `Authorization` and `Mcp-Session-Id` case-insensitively on cross-origin redirects.

4. **Explicit opt-in for private/local MCP servers (`allowPrivate`)**
   - **Migration:** Any intentional LAN, VPN, Tailscale, RFC1918, or localhost MCP endpoint in `mcp.json` will now be skipped unless explicitly opted in per server (recommended):
     ```json
     {
       "servers": [
         {
           "name": "local-mcp",
           "url": "http://127.0.0.1:8080/mcp",
           "allowPrivate": true,
           "tools": ["allowed_tool"]
         }
       ]
     }
     ```
     Or set `MCP_ALLOW_PRIVATE_URLS=true` globally in the environment when all configured MCP servers intentionally reside on private networks.

### Security & Reliability Improvements
- **Modular architecture:** Refactored runtime internals into `nodaroo/` (`config.py`, `security.py`, `memory.py`, `skills.py`, `mcp.py`, `delivery.py`) while preserving `main.py` compatibility.
- **Secret protection & redaction precision:** Expanded format detectors, prevented short literals (`< 8` chars) from corrupting prose, blocked structured/URL secrets at `/remember` save time, and scrubbed runtime credentials from outgoing Telegram messages.
- **MCP config & approval hardening:** Requires non-empty list `tools` allowlists, skips duplicate server names, validates `readOnly` as an actual list, enforces atomic expiry/chat checks on `/approve`/`/deny`, never retries `5xx`/timeouts/`ConnectionResetError` on `call_tool()`, and prevents skill symlink escapes outside `skills/`.
- **Concurrency & cross-platform hygiene:** Added atomic `0o600` POSIX file writes (cross-platform test matrix on Linux + Windows), serialized chat/owner/memory locks, Ruff security linting (`E,F,W,B,UP,S`), GitHub Actions CI, and dependency auditing (`pip-audit`).
