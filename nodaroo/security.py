"""Security helpers: secret redaction, atomic private writes, owner state."""

from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import Iterable
from pathlib import Path

MIN_LITERAL_SECRET_LEN = 8

SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|AIza[A-Za-z0-9_-]{20,}"
    r"|AQ\.[A-Za-z0-9_-]{20,}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|\d{8,}:[A-Za-z0-9_-]{30,}"
    r"|Bearer[ \t]+[A-Za-z0-9._~+/=-]{16,}"
    r"|Authorization[ \t]*:[ \t]*(?:Bearer|Basic|Token)[ \t]+"
    r"(?!<)[A-Za-z0-9._~+/=-]{8,}"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)"
)
URL_SECRET_RE = re.compile(
    r"([?&](?:key|api_key|apikey|token|access_token|secret|auth)=)([^&\s\"'>)]+)",
    re.IGNORECASE,
)
STRUCTURED_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_])([\"']?(?:api_?key|access_?token|auth_?token"
    r"|client_?secret|bot_?token|x-api-key|secret|password)"
    r"[\"']?\s*[:=]\s*[\"']?)"
    r"(?!\[redacted\])([^\s\"',}]{8,})([\"']?)"
    r"|(\"token\"\s*:\s*\")(?!\[redacted\])([^\"]{8,})(\")",
    re.IGNORECASE,
)


def redact_literal_secrets(text: object, literal_secrets: Iterable[str] = ()) -> str:
    """Replace only active runtime secret strings >= MIN_LITERAL_SECRET_LEN."""
    out = str(text)
    for secret in literal_secrets:
        if secret and len(secret) >= MIN_LITERAL_SECRET_LEN:
            out = out.replace(secret, "[redacted]")
    return out


def redact_secrets(text: object, literal_secrets: Iterable[str] = ()) -> str:
    """Redact literal secrets, URL query credentials, and known token patterns."""
    out = redact_literal_secrets(text, literal_secrets=literal_secrets)
    out = URL_SECRET_RE.sub(r"\1[redacted]", out)
    out = STRUCTURED_SECRET_RE.sub(
        lambda m: (
            f"{m.group(1)}[redacted]{m.group(3)}"
            if m.group(1) is not None
            else f"{m.group(4)}[redacted]{m.group(6)}"
        ),
        out,
    )
    return SECRET_RE.sub("[redacted]", out)


def log_error(
    prefix: str,
    error: BaseException,
    literal_secrets: Iterable[str] = (),
) -> None:
    """Print a concise, secret-redacted error summary."""
    code = getattr(error, "code", None) or getattr(error, "status_code", "")
    detail = redact_secrets(str(error), literal_secrets=literal_secrets)[:300]
    print(f"{prefix} error: {type(error).__name__} code={code} {detail}", flush=True)


def atomic_write_text(path: Path, content: str, private: bool = False) -> None:
    """Atomically write UTF-8 text via a sibling temp file and replace."""
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8")
        if private and os.name == "posix":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        tmp.replace(path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def owner_state(owner_file: Path) -> tuple[int | None, bool]:
    """Return (owner_id, is_corrupt). Missing file yields (None, False)."""
    if not owner_file.exists():
        return None, False
    try:
        data = json.loads(owner_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or isinstance(data.get("owner_id"), bool):
            return None, True
        owner_id = int(data["owner_id"])
        if owner_id <= 0:
            return None, True
        return owner_id, False
    except (OSError, ValueError, KeyError, TypeError):
        return None, True


def valid_sender_id(message: object) -> int | None:
    """Return a positive integer sender ID for non-bot users, else None."""
    user = getattr(message, "from_user", None)
    if user is None or getattr(user, "is_bot", False):
        return None
    uid = getattr(user, "id", None)
    if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
        return None
    return uid
