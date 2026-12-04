"""Telegram AI agent: Gemini + search/URL/code tools + a Skills system.

Skills are instruction packs selected automatically by keywords, or forced
with /skill <name>. Built-in skills live in nodaroo.skills; extra skills can
be added as skills/<name>.md files next to this file (optional `keywords:` and
`description:` lines at the top) without changing code. An AGENTS.md file
next to this file, when present, is appended to the system instruction for
every new chat (edit it in the panel, then /clear to apply).

Secrets are read from environment variables when present; otherwise they are
parsed (never imported/executed) from the neighbouring bot.py, where the
owner entered them himself in the panel. Rollback: set PY_FILE back to bot.py.
"""

import hmac
import json
import os
import re
import threading
import time
import urllib.request  # noqa: F401 - re-exported for test monkeypatching
from collections import defaultdict, deque
from pathlib import Path

import telebot
from google import genai
from google.genai import types

from nodaroo.config import (
    env_bool as _env_bool,
)
from nodaroo.config import (
    env_int as _env_int,
)
from nodaroo.config import (
    env_str as _env_str,
)
from nodaroo.config import (
    load_secrets as _load_secrets,
)
from nodaroo.config import (
    parse_allowed_user_ids,  # noqa: F401 - re-exported
)
from nodaroo.config import (
    read_bot_py_values as _read_bot_py_values_from,
)
from nodaroo.delivery import (
    extract_sources,  # noqa: F401 - re-exported
)
from nodaroo.delivery import (
    format_response as _format_response,
)
from nodaroo.delivery import (
    send_long as _send_long,
)
from nodaroo.delivery import (
    send_reply as _send_reply,
)
from nodaroo.delivery import (
    send_typing as _send_typing,
)
from nodaroo.delivery import (
    split_text,  # noqa: F401 - re-exported
)
from nodaroo.mcp import (
    MCP_ALLOWED_SCHEMES,  # noqa: F401 - re-exported
    MCP_APPROVAL_TTL,
    McpServer,
    is_readonly_mcp_tool,
)
from nodaroo.mcp import (
    MCP_DEFAULT_SERVERS,  # noqa: F401 - re-exported
)
from nodaroo.mcp import (
    create_mcp_approval as _create_mcp_approval,
)
from nodaroo.mcp import (
    get_mcp_approval as _get_mcp_approval,
)
from nodaroo.mcp import (
    load_mcp_servers as _load_mcp_servers,
)
from nodaroo.mcp import (
    mcp_entry_valid as _mcp_entry_valid,  # noqa: F401 - re-exported
)
from nodaroo.mcp import (
    resolve_mcp_approval as _resolve_mcp_approval,
)
from nodaroo.mcp import (
    sanitize_function_name as _sanitize_function_name,
)
from nodaroo.mcp import (
    sanitize_schema as _sanitize_schema,
)
from nodaroo.memory import (
    MEMORY_MAX_NOTE_CHARS,
    MEMORY_MAX_NOTES,
    build_system_prompt,
)
from nodaroo.memory import (
    backup_broken_memory as _backup_broken_memory_file,
)
from nodaroo.memory import (
    forget_notes as _forget_notes,
)
from nodaroo.memory import (
    load_memory_store as _load_memory_store_from,
)
from nodaroo.memory import (
    memory_notes as _memory_notes,
)
from nodaroo.memory import (
    remember_note as _remember_note,
)
from nodaroo.security import (
    SECRET_RE as _SECRET_RE,  # noqa: F401 - re-exported
)
from nodaroo.security import (
    URL_SECRET_RE as _URL_SECRET_RE,  # noqa: F401 - re-exported
)
from nodaroo.security import (
    atomic_write_text as _atomic_write_text,
)
from nodaroo.security import (
    log_error as _log_error,
)
from nodaroo.security import (
    owner_state as _owner_state_from,
)
from nodaroo.security import (
    redact_literal_secrets as _redact_literal_secrets,
)
from nodaroo.security import (
    redact_secrets as _redact_secrets,
)
from nodaroo.security import (
    valid_sender_id as _valid_sender_id,
)
from nodaroo.skills import (
    BUILTIN_SKILLS,  # noqa: F401 - re-exported
)
from nodaroo.skills import (
    apply_skills as _apply_skills,
)
from nodaroo.skills import (
    load_skills as _load_skills_from,
)
from nodaroo.skills import (
    select_skills as _select_skills,
)

MODEL = _env_str("MODEL", "gemini-3.5-flash-lite")
MAX_INPUT_CHARS = _env_int("MAX_INPUT_CHARS", 8000, minimum=1)
MAX_REPLY_CHARS = _env_int("MAX_REPLY_CHARS", 12000, minimum=1)
MAX_REPLY_CHUNKS = _env_int("MAX_REPLY_CHUNKS", 6, minimum=1)
TRUNCATION_NOTE = "\n\n…(اقتصرت الإجابة على الحد الأقصى للطول.)"
RATE_LIMIT_PER_HOUR = _env_int("RATE_LIMIT_PER_HOUR", 30, minimum=1)
COOLDOWN_SECONDS = _env_int("COOLDOWN_SECONDS", 2, minimum=0)
MCP_TIMEOUT = _env_int("MCP_TIMEOUT", 30, minimum=1)
MCP_MAX_RESULT_CHARS = _env_int("MCP_MAX_RESULT_CHARS", 12000, minimum=1)
MCP_MAX_ROUNDS = _env_int("MCP_MAX_ROUNDS", 4, minimum=1)
MCP_CACHE_TTL = _env_int("MCP_CACHE_TTL", 300, minimum=1)
MCP_MAX_APPROVALS = _env_int("MCP_MAX_APPROVALS", 50, minimum=1)
MAX_TRACKED_CHATS = _env_int("MAX_TRACKED_CHATS", 50, minimum=1)
MAX_CHAT_TURNS = _env_int("MAX_CHAT_TURNS", 40, minimum=1)
GEMINI_TIMEOUT_SECONDS = _env_int("GEMINI_TIMEOUT_SECONDS", 120, minimum=1)
UNAUTHORIZED_REPLY_COOLDOWN = _env_int("UNAUTHORIZED_REPLY_COOLDOWN", 300, minimum=0)
MEMORY_MAX_CHATS = _env_int("MEMORY_MAX_CHATS", 200, minimum=1)
ALLOW_OWNER_CLAIM_BOOTSTRAP = _env_bool("ALLOW_OWNER_CLAIM_BOOTSTRAP", False)
MCP_ALLOW_PRIVATE_URLS = _env_bool("MCP_ALLOW_PRIVATE_URLS", False)

STARTED_AT = time.time()


def _read_bot_py_values():
    return _read_bot_py_values_from(Path(__file__).with_name("bot.py"))


def load_secrets():
    return _load_secrets(Path(__file__).with_name("bot.py"))


TELEGRAM_TOKEN, GEMINI_API_KEY, ALLOWED_USER_IDS, OWNER_CLAIM_TOKEN = load_secrets()

if OWNER_CLAIM_TOKEN and len(OWNER_CLAIM_TOKEN) < 12:
    print(
        "WARNING: OWNER_CLAIM_TOKEN is shorter than 12 characters; use a "
        "strong random token for production.",
        flush=True,
    )

# Fail-closed default for unconfigured /claim bootstrap.
if not ALLOWED_USER_IDS and not OWNER_CLAIM_TOKEN:
    if ALLOW_OWNER_CLAIM_BOOTSTRAP:
        print(
            "WARNING: OWNER_CLAIM_TOKEN is not set and ALLOWED_USER_IDS is empty; "
            "ALLOW_OWNER_CLAIM_BOOTSTRAP=true enables /claim for the first "
            "private-chat sender. Prefer ALLOWED_USER_IDS or OWNER_CLAIM_TOKEN.",
            flush=True,
        )
    else:
        print(
            "INFO: ALLOWED_USER_IDS and OWNER_CLAIM_TOKEN are unset and "
            "ALLOW_OWNER_CLAIM_BOOTSTRAP is disabled; unconfigured /claim is "
            "denied by default.",
            flush=True,
        )

# ------------------------------------------------------------ Owner gate ---
# Only the owner may use the bot. Set ALLOWED_USER_IDS (env or bot.py), or
# the first private-chat user to send /claim becomes the owner (owner.json).
OWNER_FILE = Path(__file__).with_name("owner.json")
_owner_lock = threading.Lock()


def _owner_state():
    return _owner_state_from(OWNER_FILE)


def _claimed_owner():
    owner, _ = _owner_state()
    return owner


def is_authorized(message):
    uid = _valid_sender_id(message)
    if uid is None:
        return False
    if ALLOWED_USER_IDS:
        return uid in ALLOWED_USER_IDS
    owner, _ = _owner_state()
    return owner is not None and uid == owner


def gate(message):
    """True if the sender may use the bot; otherwise explain and return False."""
    if is_authorized(message):
        return True
    owner, owner_corrupt = _owner_state()
    if (
        not ALLOWED_USER_IDS
        and owner is None
        and not owner_corrupt
        and ALLOW_OWNER_CLAIM_BOOTSTRAP
    ):
        # N9: throttle the explanatory reply per user id so the bot cannot be
        # used as a reflection amplifier, while still allowing first contact.
        uid = _valid_sender_id(message)
        if uid is not None:
            now = time.time()
            with _state_lock:
                last = _unauth_last_reply.get(uid, 0)
                if now - last < UNAUTHORIZED_REPLY_COOLDOWN:
                    return False
                _unauth_last_reply[uid] = now
        reply(
            message,
            "هذا البوت خاص. إذا أنت صاحبه اكتب /claim بمحادثة خاصة حتى تصير المالك.",
        )
    return False


bot = telebot.TeleBot(TELEGRAM_TOKEN)
client = genai.Client(
    api_key=GEMINI_API_KEY,
    http_options={"timeout": GEMINI_TIMEOUT_SECONDS * 1000},
)

SYSTEM_PROMPT = (
    "\nأنت وكيل ذكاء اصطناعي ومساعد تقني خبير، مختص خصوصًا بالبرمجة وتصحيح الأخطاء.\n"
    "- لديك أداة بحث Google وأداة قراءة الروابط: استخدمهما تلقائيًا كلما "
    "احتاج السؤال معلومة حديثة أو مصدرًا أو تحققًا، واذكر مصادرك.\n"
    "- إذا أرسل المستخدم رابطًا، اقرأه بالأداة قبل الإجابة عنه.\n"
    "- أجب بشكل مباشر وعملي، وبنفس لغة المستخدم ولهجته.\n"
    "- ضع الأكواد داخل Code Blocks، ولا تخترع روابط أو أرقامًا.\n"
)

AGENTS_MD_MAX_CHARS = 12000


def load_agents_md():
    path = Path(__file__).with_name("AGENTS.md")
    try:
        return path.read_text(encoding="utf-8").strip()[:AGENTS_MD_MAX_CHARS]
    except OSError:
        return ""


def _active_literal_secrets():
    secrets = [TELEGRAM_TOKEN, GEMINI_API_KEY, OWNER_CLAIM_TOKEN]
    for srv in globals().get("MCP_SERVERS", ()):
        env_name = getattr(srv, "auth_env", "")
        if env_name:
            val = os.environ.get(env_name, "")
            if val:
                secrets.append(val)
    return secrets


def redact_secrets(text):
    return _redact_secrets(text, literal_secrets=_active_literal_secrets())


def log_error(prefix, error):
    _log_error(prefix, error, literal_secrets=_active_literal_secrets())


def effective_system_prompt(chat_id=None):
    notes = memory_notes(chat_id) if chat_id is not None else []
    return build_system_prompt(
        SYSTEM_PROMPT,
        load_agents_md(),
        notes,
        redact_fn=redact_secrets,
    )


# ------------------------------------------------------- Persistent memory ---
MEMORY_FILE = Path(__file__).with_name("memory.json")
_memory_lock = threading.RLock()


def _backup_broken_memory():
    _backup_broken_memory_file(MEMORY_FILE)


def _load_memory_store():
    return _load_memory_store_from(MEMORY_FILE, _memory_lock)


def memory_notes(chat_id):
    return _memory_notes(
        MEMORY_FILE, _memory_lock, chat_id, max_notes=MEMORY_MAX_NOTES
    )


def remember_note(chat_id, text):
    return _remember_note(
        MEMORY_FILE,
        _memory_lock,
        chat_id,
        text,
        max_notes=MEMORY_MAX_NOTES,
        max_note_chars=MEMORY_MAX_NOTE_CHARS,
        max_chats=MEMORY_MAX_CHATS,
        literal_secrets=_active_literal_secrets(),
    )


def forget_notes(chat_id, arg):
    return _forget_notes(MEMORY_FILE, _memory_lock, chat_id, arg)


# ------------------------------------------------------------- MCP client ---
MCP_CONFIG_FILE = Path(__file__).with_name("mcp.json")


def load_mcp_servers():
    return _load_mcp_servers(
        MCP_CONFIG_FILE,
        server_cls=McpServer,
        timeout=MCP_TIMEOUT,
        max_result_chars=MCP_MAX_RESULT_CHARS,
        allow_private=MCP_ALLOW_PRIVATE_URLS,
    )


MCP_SERVERS = load_mcp_servers()
_mcp_declarations = None   # (declarations, {function name: (server, tool)})
_mcp_declarations_at = 0.0
_mcp_decl_lock = threading.Lock()


def mcp_declarations(refresh=False):
    global _mcp_declarations, _mcp_declarations_at
    with _mcp_decl_lock:
        if (
            _mcp_declarations is not None
            and not refresh
            and (time.monotonic() - _mcp_declarations_at) < MCP_CACHE_TTL
        ):
            return _mcp_declarations
        declarations, mapping = [], {}
        for server in MCP_SERVERS:
            try:
                with server._lock:
                    tools = server.connect()
            except Exception as error:
                print(
                    f"mcp {server.name} connect failed: {type(error).__name__}",
                    flush=True,
                )
                continue
            for tool_name, tool in tools.items():
                function_name = _sanitize_function_name(
                    server.name, tool_name, mapping
                )
                declarations.append(
                    types.FunctionDeclaration(
                        name=function_name,
                        description=(tool.get("description") or tool_name)[:1000],
                        parameters_json_schema=_sanitize_schema(
                            tool.get("inputSchema") or {}
                        ),
                    )
                )
                mapping[function_name] = (server, tool_name)
        if declarations:  # a transient failure must not poison the cache
            _mcp_declarations = (declarations, mapping)
            _mcp_declarations_at = time.monotonic()
        return declarations, mapping


_mcp_approvals = {}
_mcp_approval_lock = threading.Lock()


def create_mcp_approval(chat_id, server_name, tool_name, arguments):
    return _create_mcp_approval(
        _mcp_approvals,
        _mcp_approval_lock,
        chat_id,
        server_name,
        tool_name,
        arguments,
        max_approvals=MCP_MAX_APPROVALS,
        ttl=MCP_APPROVAL_TTL,
    )


def get_mcp_approval(approval_id):
    return _get_mcp_approval(
        _mcp_approvals, _mcp_approval_lock, approval_id, ttl=MCP_APPROVAL_TTL
    )


def resolve_mcp_approval(approval_id, chat_id=None):
    return _resolve_mcp_approval(
        _mcp_approvals,
        _mcp_approval_lock,
        approval_id,
        chat_id=chat_id,
        ttl=MCP_APPROVAL_TTL,
    )


def ask_mcp(prompt, chat_id=None):
    declarations, mapping = mcp_declarations()
    if not declarations:
        return "ما قدرت أتصل بأي خادم MCP حاليًا، جرّب بعد قليل."
    contents = [types.Content(role="user", parts=[types.Part(text=prompt)])]
    config = types.GenerateContentConfig(
        system_instruction=effective_system_prompt(chat_id),
        temperature=0.3,
        tools=[types.Tool(function_declarations=declarations)],
    )
    for _ in range(MCP_MAX_ROUNDS):
        response = client.models.generate_content(
            model=MODEL, contents=contents, config=config
        )
        calls = list(getattr(response, "function_calls", None) or [])
        if not calls:
            return format_response(response)
        candidates = getattr(response, "candidates", None) or []
        content = getattr(candidates[0], "content", None) if candidates else None
        if content is not None:
            contents.append(content)
        parts = []
        for call in calls:
            server, tool_name = mapping.get(call.name, (None, None))
            if server is None:
                result = "أداة غير معروفة أو غير مسموحة."
            elif call.args is not None and not isinstance(call.args, dict):
                result = "معاملات الأداة غير صالحة."
            elif not is_readonly_mcp_tool(server, tool_name):
                aid = create_mcp_approval(
                    chat_id, server.name, tool_name, dict(call.args or {})
                )
                result = (
                    f"هذه الأداة ({server.name}:{tool_name}) تتطلب موافقة "
                    f"المالك قبل التنفيذ. معرّف الطلب: {aid}. اطلب من المستخدم "
                    f"إرسال /approve {aid} للتنفيذ أو /deny {aid} للإلغاء."
                )
            else:
                try:
                    result = server.call_tool(tool_name, dict(call.args or {}))
                except Exception as error:
                    log_error("mcp-call", error)
                    # D2: distinguish "may have run" (timeout/drop) from
                    # "failed" (other errors).
                    kind = type(error).__name__.lower()
                    if (
                        "timeout" in kind
                        or "urlerror" in kind
                        or "connection" in kind
                    ):
                        result = (
                            "الأداة ربما نُفّذت (مهلة/انقطاع) — تحقق "
                            "قبل إعادة المحاولة."
                        )
                    else:
                        result = "فشل تنفيذ الأداة، جرّب صياغة ثانية."
            parts.append(
                types.Part.from_function_response(
                    name=call.name, response={"result": result}
                )
            )
        contents.append(types.Content(role="user", parts=parts))
    return "وصلت حد جولات أدوات MCP، اختصر الطلب وجرّب مرة ثانية."


SEARCH_TOOLS = [
    types.Tool(google_search=types.GoogleSearch()),
    types.Tool(url_context=types.UrlContext()),
]
CODE_TOOLS = [types.Tool(code_execution=types.ToolCodeExecution())]

# ---------------------------------------------------------------- Skills ---
def load_skills():
    return _load_skills_from(Path(__file__).with_name("skills"))


SKILLS = load_skills()
forced_skill = {}       # chat_id -> skill name (manual /skill)
injected_skills = {}    # chat_id -> set of skills already sent in this chat


def select_skills(chat_id, prompt, force_search=False):
    with _state_lock:
        forced = forced_skill.get(chat_id)
    return _select_skills(SKILLS, forced, prompt, force_search=force_search)


def apply_skills(chat_id, prompt, force_search=False):
    """Return (prompt_with_skills, pending_names).

    Pending names are marked injected only after a successful send, so a
    failed request does not lose the full instructions.
    """
    with _state_lock:
        forced = forced_skill.get(chat_id)
        seen = set(injected_skills.get(chat_id, set()))
    return _apply_skills(
        SKILLS, forced, seen, prompt, force_search=force_search
    )


user_chats = {}
message_times = defaultdict(deque)
last_message_at = {}
chat_turns = {}
chat_last_active = {}
_activity_seq = 0
plain_mode_chats = set()   # chats stuck on plain mode after a 429
_chat_locks = {}
_unauth_last_reply = {}     # user_id -> last unauthorized-reply timestamp (N9)
_state_lock = threading.Lock()


def chat_lock(chat_id):
    with _state_lock:
        return _chat_locks.setdefault(chat_id, threading.RLock())


def _touch_chat(chat_id):
    global _activity_seq
    with _state_lock:
        _activity_seq += 1
        chat_last_active[chat_id] = _activity_seq


def _tracked_chat_ids():
    """Every chat holding state, LRU / oldest-first, from all per-chat stores."""
    ids, seen = [], set()
    for key in user_chats:
        cid = key[0] if isinstance(key, tuple) else key
        if cid not in seen:
            seen.add(cid)
            ids.append(cid)
    for mapping in (
        forced_skill,
        injected_skills,
        chat_turns,
        plain_mode_chats,
        _chat_locks,
    ):
        for cid in mapping:
            if cid not in seen:
                seen.add(cid)
                ids.append(cid)
    return [
        cid
        for _, _, cid in sorted(
            (
                (chat_last_active.get(cid, 0.0), idx, cid)
                for idx, cid in enumerate(ids)
            ),
            key=lambda item: (item[0], item[1]),
        )
    ]


def _drop_chat_state(cid):
    user_chats.pop((cid, True), None)
    user_chats.pop((cid, False), None)
    user_chats.pop(cid, None)
    forced_skill.pop(cid, None)
    injected_skills.pop(cid, None)
    chat_turns.pop(cid, None)
    chat_last_active.pop(cid, None)
    plain_mode_chats.discard(cid)
    lock = _chat_locks.get(cid)
    if lock is None:
        return
    if lock.acquire(blocking=False):
        lock.release()
        _chat_locks.pop(cid, None)
    # A lock held by another thread is evicted when that chat goes idle.


def _prune_state(keep_chat_id=None):
    """Evict the oldest/LRU per-chat state beyond the cap (bounded growth)."""
    with _state_lock:
        ids = _tracked_chat_ids()
        excess = len(ids) - MAX_TRACKED_CHATS
        evict = [cid for cid in ids if cid != keep_chat_id][: max(0, excess)]
        for cid in evict:
            _drop_chat_state(cid)
        now = time.time()
        for uid in list(message_times):
            times = message_times[uid]
            while times and now - times[0] > 3600:
                times.popleft()
            if not times:
                message_times.pop(uid, None)
                last_message_at.pop(uid, None)
        for uid in list(_unauth_last_reply):
            if (
                now - _unauth_last_reply[uid]
                > max(1, UNAUTHORIZED_REPLY_COOLDOWN) * 2
            ):
                _unauth_last_reply.pop(uid, None)
        with _mcp_approval_lock:
            for aid in list(_mcp_approvals):
                if now - _mcp_approvals[aid]["created"] > MCP_APPROVAL_TTL:
                    _mcp_approvals.pop(aid, None)


def get_chat(chat_id, with_tools=True):
    key = (chat_id, with_tools)
    with _state_lock:
        existing = user_chats.get(key)
    if existing is not None:
        return existing
    created = client.chats.create(
        model=MODEL,
        config=types.GenerateContentConfig(
            system_instruction=effective_system_prompt(chat_id),
            temperature=0.3,
            tools=SEARCH_TOOLS if with_tools else None,
        ),
    )
    with _state_lock:
        return user_chats.setdefault(key, created)


def clear_chat(chat_id):
    with chat_lock(chat_id):  # wait for any in-flight turn on this chat
        with _state_lock:
            user_chats.pop((chat_id, True), None)
            user_chats.pop((chat_id, False), None)
            user_chats.pop(chat_id, None)
            chat_turns.pop(chat_id, None)
            plain_mode_chats.discard(chat_id)


def rate_limited(user_id):
    """Per-user rate limit; the whole check is serialized on _state_lock (N10)."""
    now = time.time()
    with _state_lock:
        if now - last_message_at.get(user_id, 0) < COOLDOWN_SECONDS:
            return True
        times = message_times[user_id]
        while times and now - times[0] > 3600:
            times.popleft()
        if len(times) >= RATE_LIMIT_PER_HOUR:
            return True
        times.append(now)
        last_message_at[user_id] = now
        return False


def _scrub_outgoing(text):
    return _redact_literal_secrets(text, literal_secrets=_active_literal_secrets())


def send_long(message, text):
    return _send_long(
        bot,
        message,
        text,
        max_chunks=MAX_REPLY_CHUNKS,
        truncation_note=TRUNCATION_NOTE,
        log_fn=log_error,
        scrub_fn=_scrub_outgoing,
    )


def reply(message, text):
    _send_reply(bot, message, text, log_fn=log_error, scrub_fn=_scrub_outgoing)


def _send_typing_action(chat_id):
    _send_typing(bot, chat_id, log_fn=log_error)


def format_response(response):
    return _format_response(
        response,
        max_reply_chars=MAX_REPLY_CHARS,
        truncation_note=TRUNCATION_NOTE,
    )


def _is_rate_limit_error(error):
    code = getattr(error, "code", None) or getattr(error, "status_code", None)
    status = getattr(error, "status", None)
    if code == 429 or status == "RESOURCE_EXHAUSTED":
        return True
    msg = str(error)
    return "429" in msg or "RESOURCE_EXHAUSTED" in msg


def _mcp_search_fallback(prompt, chat_id):
    """Answer via MCP search tools when Gemini search quota is exhausted.

    Returns the reply text, or None when no MCP server is reachable so the
    caller can fall back to a plain (searchless) answer.
    """
    try:
        declarations, _mapping = mcp_declarations()
        if not declarations:
            return None
        return ask_mcp(prompt, chat_id=chat_id)
    except Exception as error:
        log_error("mcp-fallback", error)
        return None


def ask_agent(chat_id, prompt, force_search=False):
    with chat_lock(chat_id):
        _touch_chat(chat_id)
        _prune_state(keep_chat_id=chat_id)
        with _state_lock:
            turns = chat_turns.get(chat_id, 0)
        if turns >= MAX_CHAT_TURNS:
            clear_chat(chat_id)
            with _state_lock:
                injected_skills.pop(chat_id, None)
        raw_lower = prompt.lower()
        has_url = "http://" in raw_lower or "https://" in raw_lower
        prompt, pending = apply_skills(
            chat_id, prompt, force_search=force_search
        )
        with _state_lock:
            plain = chat_id in plain_mode_chats and not force_search
        if plain and has_url:
            # Search quota is exhausted but the user sent a link: try the
            # MCP search/fetch tools before answering without the page.
            fallback = _mcp_search_fallback(prompt, chat_id)
            if fallback:
                with _state_lock:
                    if pending:
                        injected_skills.setdefault(chat_id, set()).update(pending)
                    chat_turns[chat_id] = chat_turns.get(chat_id, 0) + 1
                return fallback + (
                    "\n\n(ملاحظة: بحث Gemini متوقف بسبب "
                    "الحصة، فاستخدمت بحث MCP البديل.)"
                )
        try:
            reply_text = format_response(
                get_chat(chat_id, with_tools=not plain).send_message(prompt)
            )
        except Exception as error:
            if plain or not _is_rate_limit_error(error):
                raise
            # Search grounding may exhaust its own quota. Switch this chat
            # to plain mode stickily so context stays in one history.
            log_error("agent-tools-quota, switching to plain", error)
            with _state_lock:
                plain_mode_chats.add(chat_id)
                # The tools history cannot be reused by the plain chat: drop it so
                # the two histories can never silently diverge.
                user_chats.pop((chat_id, True), None)
            fallback = _mcp_search_fallback(prompt, chat_id)
            if fallback:
                reply_text = fallback + (
                    "\n\n(ملاحظة: بحث Gemini متوقف بسبب "
                    "الحصة، فاستخدمت بحث MCP البديل؛ "
                    "اكتب /clear لإعادة المحاولة بالبحث.)"
                )
            else:
                try:
                    reply_text = format_response(
                        get_chat(chat_id, with_tools=False).send_message(prompt)
                    )
                except Exception:
                    with _state_lock:
                        plain_mode_chats.discard(chat_id)
                    raise
                reply_text += (
                    "\n\n(ملاحظة: بحث الويب متوقف مؤقتًا بسبب الحصة "
                    "وبدأت سياقًا جديدًا؛ اكتب /clear لإعادة "
                    "المحاولة بالبحث.)"
                )
        with _state_lock:
            if pending:
                injected_skills.setdefault(chat_id, set()).update(pending)
            chat_turns[chat_id] = chat_turns.get(chat_id, 0) + 1
        return reply_text


def run_code(prompt, chat_id=None):
    response = client.models.generate_content(
        model=MODEL,
        contents=(
            SKILLS["coding"]["instructions"] + "\n\n"
            "اكتب كود Python ونفّذه بأداة تنفيذ الكود لحل هذا الطلب، "
            "ثم اشرح النتيجة باختصار وبنفس لغة الطلب:\n\n" + prompt
        ),
        config=types.GenerateContentConfig(
            system_instruction=effective_system_prompt(chat_id),
            temperature=0.2,
            tools=CODE_TOOLS,
        ),
    )
    return format_response(response)


HELP_TEXT = (
    "أهلاً بك! أنا وكيلك الذكي.\n\n"
    "• اكتب أي سؤال: أبحث بالويب وأقرأ الروابط تلقائيًا عند الحاجة.\n"
    "• /search <سؤال>: بحث صريح مع المصادر.\n"
    "• /code <طلب>: أكتب كود Python وأنفّذه ببيئة Google المعزولة.\n"
    "• /mcp <طلب>: تنفيذ بأدوات MCP (Parallel: بحث وقراءة صفحات)، و/mcp tools لعرض الأدوات.\n"
    "• /skills: عرض المهارات المتاحة (تُفعّل تلقائيًا حسب طلبك).\n"
    "• /agents: حالة ملف تعليمات AGENTS.md.\n"
    "• /skill <اسم>: تثبيت مهارة، و/skill off للإلغاء.\n"
    "• /remember <نص>: حفظ ملاحظة بالذاكرة الدائمة (تبقى بعد إعادة التشغيل).\n"
    "• /memory: عرض الذاكرة، و/forget <رقم|all>: مسح ملاحظة أو الكل.\n"
    "• /clear: تصفير محادثة الجلسة (الذاكرة الدائمة تبقى).\n"
    "• /myid: عرض معرّف حسابك.\n"
    "• /status: حالة البوت (owner فقط).\n"
    "• /claim: تثبيت نفسك مالكًا للبوت (أول مرة فقط).\n"
    "• /models: عرض نماذج Gemini المتاحة لمفتاحك.\n"
    "• /help: هذه الرسالة."
)


@bot.message_handler(commands=["start", "help"])
def send_help(message):
    if not gate(message):
        return
    reply(message, HELP_TEXT)


@bot.message_handler(commands=["myid"])
def send_my_id(message):
    uid = _valid_sender_id(message)
    if uid is None:
        return
    if not is_authorized(message):
        now = time.time()
        with _state_lock:
            last = _unauth_last_reply.get(("myid", uid), 0)
            if now - last < UNAUTHORIZED_REPLY_COOLDOWN:
                return
            _unauth_last_reply[("myid", uid)] = now
    reply(message, f"معرّف حسابك: {uid}")


@bot.message_handler(commands=["claim"])
def claim_owner(message):
    uid = _valid_sender_id(message)
    if uid is None:
        return
    if ALLOWED_USER_IDS:
        reply(message, "قائمة السماح مضبوطة أصلًا من الإعدادات.")
        return
    if getattr(message.chat, "type", "private") != "private":
        reply(message, "اكتب /claim بمحادثة خاصة مع البوت.")
        return
    # D3: optional claim token, constant-time comparison + brute-force throttle.
    parts = (message.text or "").split(maxsplit=1)
    provided = parts[1].strip() if len(parts) > 1 else ""
    if OWNER_CLAIM_TOKEN:
        if rate_limited(("claim", uid)):
            reply(message, "محاولات كثيرة. انتظر قليلًا ثم جرّب مرة ثانية.")
            return
        if not provided or not hmac.compare_digest(provided, OWNER_CLAIM_TOKEN):
            reply(message, "توكن غير صحيح أو مفقود. استخدم /claim <token>.")
            return
    elif not ALLOW_OWNER_CLAIM_BOOTSTRAP:
        reply(
            message,
            "التسجيل التلقائي للمالك معطّل افتراضيًا. اضبط ALLOWED_USER_IDS "
            "أو OWNER_CLAIM_TOKEN أو ALLOW_OWNER_CLAIM_BOOTSTRAP=true.",
        )
        return
    with _owner_lock:
        owner, owner_corrupt = _owner_state()
        if owner_corrupt:
            print(
                "SECURITY: owner.json is unreadable/corrupt; refusing /claim.",
                flush=True,
            )
            reply(message, "ملف المالك تالف — تعذّر التثبيت تلقائيًا. راجع السجلات.")
            return
        if owner is None:
            _atomic_write_text(
                OWNER_FILE, json.dumps({"owner_id": uid}), private=True
            )
            reply(message, "تم ✅ صرت مالك البوت، وغيرك ما يكدر يستخدمه.")
        elif owner == uid:
            reply(message, "أنت المالك أصلًا ✅")
        else:
            reply(message, "هذا البوت إله مالك أصلًا.")


_NON_CHAT_MODEL_RE = re.compile(
    r"(?:^|/)(?:text-)?embedding|imagen|veo|lyria|chirp|^aqa$|-aqa$",
    re.IGNORECASE,
)


def _is_chat_model(model):
    name = (getattr(model, "name", "") or "").replace("models/", "")
    if not name:
        return False
    actions = getattr(model, "supported_actions", None)
    if actions:
        return "generateContent" in actions
    return not _NON_CHAT_MODEL_RE.search(name)


@bot.message_handler(commands=["models"])
def list_models(message):
    if not gate(message):
        return
    if rate_limited(message.from_user.id):
        reply(message, "مهلًا شوية، وصلت حد الرسائل المؤقت. جرّب بعد قليل.")
        return
    try:
        names = []
        for model in client.models.list():
            if _is_chat_model(model):
                names.append(
                    (getattr(model, "name", "") or "").replace("models/", "")
                )
        if not names:
            reply(message, "ما لقيت نماذج متاحة حاليًا لمفتاحك.")
            return
        text = "النماذج المتاحة لمفتاحك:\n" + "\n".join(
            "- " + n for n in names[:60]
        )
        if len(names) > 60:
            text += f"\n…و{len(names) - 60} نموذجًا آخر."
        if send_long(message, text) == 0:
            reply(message, "ما قدرت أرسل قائمة النماذج، جرّب مرة ثانية.")
    except Exception as error:
        log_error("models", error)
        reply(message, "ما قدرت أعرض النماذج، جرّب مرة ثانية.")


@bot.message_handler(commands=["clear"])
def clear_memory(message):
    if not gate(message):
        return
    cid = message.chat.id
    with chat_lock(cid):
        clear_chat(cid)
        with _state_lock:
            injected_skills.pop(cid, None)
    reply(message, "تم تصفير محادثة الجلسة (الذاكرة الدائمة باقية). ابدأ سؤال جديد.")


@bot.message_handler(commands=["remember"])
def remember_command(message):
    if not gate(message):
        return
    _, _, text = (message.text or "").partition(" ")
    ok, msg_text = remember_note(message.chat.id, text)
    if ok:
        clear_chat(message.chat.id)
    reply(message, msg_text)


@bot.message_handler(commands=["memory"])
def memory_command(message):
    if not gate(message):
        return
    notes = memory_notes(message.chat.id)
    if not notes:
        reply(message, "ذاكرتك الدائمة فارغة. احفظ ملاحظة بـ /remember <نص>.")
        return
    lines = ["ذاكرتك الدائمة:"]
    lines += [f"{i}. {note}" for i, note in enumerate(notes, 1)]
    lines.append("\nلمسح ملاحظة: /forget <رقم> ، ولمسح الكل: /forget all")
    if send_long(message, "\n".join(lines)) == 0:
        reply(message, "ما قدرت أرسل الذاكرة، جرّب مرة ثانية.")


@bot.message_handler(commands=["forget"])
def forget_command(message):
    if not gate(message):
        return
    _, _, arg = (message.text or "").partition(" ")
    msg_text = forget_notes(message.chat.id, arg.strip().lower())
    clear_chat(message.chat.id)
    reply(message, msg_text)


@bot.message_handler(commands=["agents"])
def agents_status(message):
    if not gate(message):
        return
    content = load_agents_md()
    if not content:
        reply(message, "ملف AGENTS.md غير موجود بجانب main.py.")
        return
    headings = [
        line.strip() for line in content.splitlines() if line.strip().startswith("#")
    ]
    reply(
        message,
        f"AGENTS.md محمّل ({len(content)} حرف) ويُطبّق على كل محادثة جديدة.\n"
        "أقسامه: " + "، ".join(h.lstrip("# ") for h in headings)
        + "\nبعد تعديله باللوحة اكتب /clear لتطبيقه.",
    )


@bot.message_handler(commands=["skills"])
def list_skills(message):
    if not gate(message):
        return
    # Name on its own LTR line, Arabic title/description on the next line:
    # mixing both on one line scrambles order in Telegram's bidi rendering.
    lines = [f"المهارات المتاحة ({len(SKILLS)}) — تُفعّل تلقائيًا حسب طلبك:"]
    for i, (name, skill) in enumerate(SKILLS.items(), 1):
        lines.append(f"\n{i}. {name}")
        lines.append(f"{skill['title']}: {skill['description']}")
    lines.append("\nلتثبيت مهارة اكتب /skill ثم اسمها، وللإلغاء اكتب /skill off")
    if send_long(message, "\n".join(lines)) == 0:
        reply(message, "ما قدرت أرسل قائمة المهارات، جرّب مرة ثانية.")


@bot.message_handler(commands=["skill"])
def set_skill(message):
    if not gate(message):
        return
    _, _, arg = (message.text or "").partition(" ")
    arg = arg.strip().lower()
    if not arg:
        list_skills(message)
        return
    cid = message.chat.id
    if arg in ("off", "auto", "إلغاء"):
        with chat_lock(cid):
            with _state_lock:
                forced_skill.pop(cid, None)
            _touch_chat(cid)
        reply(message, "تم إلغاء تثبيت المهارة، رجع الاختيار التلقائي.")
        return
    if arg not in SKILLS:
        reply(message, "ما عندي مهارة بهذا الاسم. اكتب /skills لعرض القائمة.")
        return
    with chat_lock(cid):
        with _state_lock:
            forced_skill[cid] = arg
            injected_skills.pop(cid, None)
        _touch_chat(cid)
        _prune_state(keep_chat_id=cid)
    reply(message, f"تم تثبيت مهارة: {SKILLS[arg]['title']}")


@bot.message_handler(commands=["mcp"])
def handle_mcp(message):
    if not gate(message):
        return
    _, _, prompt = (message.text or "").partition(" ")
    prompt = prompt.strip()
    if not prompt or prompt.lower() == "tools":
        if rate_limited(message.from_user.id):
            reply(message, "مهلًا شوية، وصلت حد الرسائل المؤقت. جرّب بعد قليل.")
            return
        declarations, mapping = mcp_declarations(refresh=True)
        if not declarations:
            reply(message, "ما قدرت أتصل بأي خادم MCP حاليًا.")
            return
        lines = ["أدوات MCP المتاحة:"]
        for _function_name, (server, tool_name) in mapping.items():
            lines.append(f"• {server.name}: {tool_name}")
        lines.append("\nللاستخدام: /mcp <طلبك>")
        send_long(message, "\n".join(lines))
        return
    if len(prompt) > MAX_INPUT_CHARS:
        reply(message, "الرسالة طويلة جدًا، اختصرها أو قسّمها.")
        return
    if rate_limited(message.from_user.id):
        reply(message, "مهلًا شوية، وصلت حد الرسائل المؤقت. جرّب بعد قليل.")
        return
    _send_typing_action(message.chat.id)
    try:
        answer = ask_mcp(prompt, message.chat.id)
    except Exception as error:
        log_error("mcp", error)
        reply(message, "صار خطأ مؤقت بأدوات MCP، جرّب مرة ثانية.")
        return
    if send_long(message, answer) == 0:
        reply(message, "ما قدرت أرسل الرد، جرّب مرة ثانية.")


@bot.message_handler(commands=["approve"])
def approve_mcp_tool(message):
    if not gate(message):
        return
    _, _, arg = (message.text or "").partition(" ")
    arg = arg.strip()
    resolved = resolve_mcp_approval(arg, chat_id=message.chat.id)
    if resolved is None:
        reply(message, "لا يوجد طلب موافقة بهذا المعرّف أو انتهت صلاحيته.")
        return
    server = None
    for srv in MCP_SERVERS:
        if srv.name == resolved["server"]:
            server = srv
            break
    if server is None:
        reply(message, "الخادم غير متاح حاليًا.")
        return
    _send_typing_action(message.chat.id)
    try:
        result = server.call_tool(resolved["tool"], resolved["arguments"])
    except Exception as error:
        log_error("mcp-approve", error)
        kind = type(error).__name__.lower()
        if "timeout" in kind or "urlerror" in kind or "connection" in kind:
            result = (
                "الأداة ربما نُفّذت (مهلة/انقطاع) — تحقق قبل "
                "إعادة المحاولة."
            )
        else:
            result = "فشل تنفيذ الأداة، جرّب صياغة ثانية."
    if send_long(message, result) == 0:
        reply(message, "تم التنفيذ لكن تعذّر إرسال النتيجة.")


@bot.message_handler(commands=["deny"])
def deny_mcp_tool(message):
    if not gate(message):
        return
    _, _, arg = (message.text or "").partition(" ")
    arg = arg.strip()
    if resolve_mcp_approval(arg, chat_id=message.chat.id) is None:
        reply(message, "لا يوجد طلب موافقة بهذا المعرّف أو انتهت صلاحيته.")
        return
    reply(message, "تم إلغاء طلب الموافقة.")


@bot.message_handler(commands=["search", "code"])
def handle_tool_command(message):
    if not gate(message):
        return
    command, _, prompt = (message.text or "").partition(" ")
    cmd = command.split("@", 1)[0].lower()
    prompt = prompt.strip()
    if not prompt:
        reply(message, f"اكتب الطلب بعد الأمر، مثال: {cmd} ما الجديد؟")
        return
    handle_prompt(
        message, prompt, force_search=cmd == "/search", code_mode=cmd == "/code"
    )


@bot.message_handler(func=lambda message: bool(message.text))
def handle_message(message):
    if not gate(message):
        return
    text = message.text.strip()
    for prefix in (
        "تذكّر أن ",
        "تذكر أن ",
        "تذكّر ان ",
        "تذكر ان ",
        "احفظ أن ",
        "احفظ ان ",
    ):
        if text.startswith(prefix):
            ok, msg_text = remember_note(message.chat.id, text[len(prefix) :])
            if ok:
                clear_chat(message.chat.id)
            reply(message, msg_text)
            return
    handle_prompt(message, text)


def handle_prompt(message, prompt, force_search=False, code_mode=False):
    if len(prompt) > MAX_INPUT_CHARS:
        reply(message, "الرسالة طويلة جدًا، اختصرها أو قسّمها.")
        return
    if rate_limited(message.from_user.id):
        reply(message, "مهلًا شوية، وصلت حد الرسائل المؤقت. جرّب بعد قليل.")
        return
    _send_typing_action(message.chat.id)
    try:
        if code_mode:
            answer = run_code(prompt, message.chat.id)
        elif force_search:
            answer = ask_agent(
                message.chat.id,
                "ابحث بالويب الآن وتحقق من المصادر قبل الإجابة عن: " + prompt,
                force_search=True,
            )
        else:
            answer = ask_agent(message.chat.id, prompt)
    except Exception as error:
        log_error("agent", error)
        if _is_rate_limit_error(error):
            reply(
                message,
                "حصّة Gemini المجانية خلصت مؤقتًا (429). "
                "جرّب بعد شوية، أو اكتب /models لعرض النماذج المتاحة.",
            )
        else:
            reply(message, "صار خطأ مؤقت أثناء المعالجة، جرّب مرة ثانية.")
        return
    if send_long(message, answer) == 0:
        reply(message, "ما قدرت أرسل الرد، جرّب مرة ثانية.")


@bot.message_handler(commands=["status"])
def status_command(message):
    if not gate(message):
        return
    uid = message.from_user.id
    cid = message.chat.id
    uptime = int(time.time() - STARTED_AT)
    notes = memory_notes(cid)
    now = time.time()
    with _state_lock:
        times = message_times.get(uid)
        if times:
            while times and now - times[0] > 3600:
                times.popleft()
            used = len(times)
        else:
            used = 0
        rl_headroom = max(0, RATE_LIMIT_PER_HOUR - used)
        plain = cid in plain_mode_chats
    with _mcp_decl_lock:
        cached = _mcp_declarations
    mcp_tools_status = (
        str(len(cached[1])) if cached is not None else "not loaded (use /mcp tools)"
    )
    lines = [
        "حالة البوت:",
        f"• uptime: {uptime}s",
        f"• model: {MODEL}",
        f"• plain mode: {'on' if plain else 'off'}",
        f"• memory notes: {len(notes)}",
        f"• rate-limit headroom: {rl_headroom}/{RATE_LIMIT_PER_HOUR}",
        "• MCP servers: " + ", ".join(s.name for s in MCP_SERVERS),
        f"• MCP tools loaded: {mcp_tools_status}",
    ]
    send_long(message, "\n".join(lines))


@bot.message_handler(
    content_types=[
        "photo",
        "voice",
        "audio",
        "document",
        "video",
        "sticker",
        "animation",
        "video_note",
        "location",
        "contact",
    ]
)
def handle_non_text(message):
    if gate(message):
        reply(
            message,
            "حاليًا أتعامل مع النصوص فقط. اكتب طلبك نصًا أو الصق رابطًا وأقرأه لك.",
        )


if __name__ == "__main__":
    print(
        "الوكيل شغال: بحث + روابط + تنفيذ كود + مهارات ("
        + ", ".join(SKILLS)
        + ") + AGENTS.md "
        + ("محمّل" if load_agents_md() else "غير موجود")
        + " + ذاكرة دائمة + MCP ("
        + ", ".join(server.name for server in MCP_SERVERS)
        + ")...",
        flush=True,
    )
    bot.infinity_polling()
