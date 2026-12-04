"""Configuration and secret loading for Nodaroo."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path


def env_str(name: str, default: str) -> str:
    """Read a non-empty environment string or return default."""
    value = os.environ.get(name, "").strip()
    return value if value else default


def env_bool(name: str, default: bool = False) -> bool:
    """Read and validate a boolean environment variable."""
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise RuntimeError(
        f"{name} must be a boolean (true/false/1/0), got {raw!r}"
    )


def env_int(
    name: str,
    default: int,
    minimum: int = 1,
    maximum: int | None = None,
) -> int:
    """Read and validate an integer environment variable."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be an integer, got {raw!r}") from None
    if value < minimum:
        raise RuntimeError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise RuntimeError(f"{name} must be <= {maximum}, got {value}")
    return value


def check_private_permissions(path: Path) -> None:
    """Warn on POSIX when sensitive config/state files are group/world readable."""
    if os.name != "posix":
        return
    try:
        mode = path.stat().st_mode
    except OSError:
        return
    if mode & 0o077:
        print(
            f"WARNING: {path.name} has permissive file mode {oct(mode & 0o777)}; "
            "recommend chmod 600.",
            flush=True,
        )


def read_bot_py_values(bot_py_path: Path) -> dict[str, str]:
    """Parse constant assignments from an optional bot.py (never executed)."""
    try:
        source = bot_py_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise RuntimeError(
            f"Cannot read {bot_py_path.name}: {error.strerror}"
        ) from None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        raise RuntimeError(f"{bot_py_path.name} is not valid Python") from None
    check_private_permissions(bot_py_path)
    values: dict[str, str] = {}
    allowed_names = (
        "TELEGRAM_TOKEN",
        "GEMINI_API_KEY",
        "ALLOWED_USER_IDS",
        "OWNER_CLAIM_TOKEN",
    )
    for node in tree.body:
        targets, value = [], None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        if (
            not isinstance(value, ast.Constant)
            or value.value is None
            or isinstance(value.value, bool)
        ):
            continue
        for target in targets:
            if not isinstance(target, ast.Name) or target.id not in allowed_names:
                continue
            if isinstance(value.value, str):
                values[target.id] = value.value.strip()
            elif target.id == "ALLOWED_USER_IDS" and isinstance(value.value, int):
                values[target.id] = str(value.value)
    return values


def parse_allowed_user_ids(raw: str) -> set[int]:
    """Parse ALLOWED_USER_IDS; any non-empty unparseable token is fatal."""
    if not raw.strip():
        return set()
    tokens = [tok for tok in re.split(r"[,\s]+", raw.strip()) if tok]
    if not tokens:
        return set()
    allowed: set[int] = set()
    for tok in tokens:
        if not (tok.isascii() and tok.isdigit()):
            raise RuntimeError(
                "ALLOWED_USER_IDS contains an invalid Telegram user ID "
                f"{tok!r} (use comma/space separated positive integers)"
            )
        uid = int(tok)
        if uid <= 0:
            raise RuntimeError("ALLOWED_USER_IDS user IDs must be positive integers")
        allowed.add(uid)
    return allowed


MIN_OWNER_CLAIM_TOKEN_LEN = 32


def validate_owner_claim_token(token: str, configured: bool) -> str:
    """Validate OWNER_CLAIM_TOKEN when explicitly configured."""
    if not configured:
        return ""
    cleaned = token.strip()
    if not cleaned:
        raise RuntimeError(
            "OWNER_CLAIM_TOKEN is set but empty; provide a random token of "
            f"at least {MIN_OWNER_CLAIM_TOKEN_LEN} characters or unset it."
        )
    if len(cleaned) < MIN_OWNER_CLAIM_TOKEN_LEN:
        raise RuntimeError(
            f"OWNER_CLAIM_TOKEN must be at least {MIN_OWNER_CLAIM_TOKEN_LEN} "
            "characters; generate a strong random token."
        )
    return cleaned


def load_secrets(bot_py_path: Path) -> tuple[str, str, set[int], str]:
    """Load required tokens and optional allowlist/claim token (env wins)."""
    token = os.environ.get("TELEGRAM_TOKEN", "").strip()
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    allowed_raw = os.environ.get("ALLOWED_USER_IDS", "").strip()
    env_claim_present = "OWNER_CLAIM_TOKEN" in os.environ
    claim_token = os.environ.get("OWNER_CLAIM_TOKEN", "").strip()
    bot_values: dict[str, str] = {}
    if not (token and api_key and (allowed_raw or claim_token)):
        bot_values = read_bot_py_values(bot_py_path)
        token = token or bot_values.get("TELEGRAM_TOKEN", "")
        api_key = api_key or bot_values.get("GEMINI_API_KEY", "")
        allowed_raw = allowed_raw or bot_values.get("ALLOWED_USER_IDS", "")
        if not env_claim_present:
            claim_token = bot_values.get("OWNER_CLAIM_TOKEN", "")
    if not token or not api_key:
        raise RuntimeError(
            "Missing TELEGRAM_TOKEN or GEMINI_API_KEY "
            "(set the environment variables or bot.py)"
        )
    claim_configured = env_claim_present or ("OWNER_CLAIM_TOKEN" in bot_values)
    validated_claim = validate_owner_claim_token(claim_token, claim_configured)
    return token, api_key, parse_allowed_user_ids(allowed_raw), validated_claim
