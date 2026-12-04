"""Offline test harness for main.py.

Everything external is faked before ``main`` is imported: the Telegram SDK, the
Gemini SDK, and all state files point at ``tmp_path``. No test may perform a
network call or read real credentials.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------- fake SDKs ---
class _Kw:
    """Permissive stand-in for the Gemini SDK's keyword-only request types."""

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)

    def __repr__(self):
        return f"{type(self).__name__}({sorted(self.__dict__)})"


class _Part(_Kw):
    @classmethod
    def from_function_response(cls, name, response):
        return cls(function_response={"name": name, "response": response})


class _FakeTypes(types.ModuleType):
    def __init__(self):
        super().__init__("google.genai.types")
        self.FunctionDeclaration = _Kw
        self.Tool = _Kw
        self.GenerateContentConfig = _Kw
        self.Content = _Kw
        self.Part = _Part
        self.GoogleSearch = _Kw
        self.UrlContext = _Kw
        self.ToolCodeExecution = _Kw


def make_response(text="", code_outputs=(), sources=()):
    parts = []
    if text:
        parts.append(SimpleNamespace(text=text, code_execution_result=None))
    for output in code_outputs:
        parts.append(SimpleNamespace(
            text=None,
            code_execution_result=SimpleNamespace(output=output),
        ))
    grounding = None
    if sources:
        grounding = SimpleNamespace(grounding_chunks=[
            SimpleNamespace(web=SimpleNamespace(uri=url)) for url in sources
        ])
    candidate = SimpleNamespace(
        content=SimpleNamespace(parts=parts),
        grounding_metadata=grounding,
        url_context_metadata=None,
    )
    return SimpleNamespace(text=text, candidates=[candidate])


class FakeSession:
    def __init__(self, client, model, config):
        self.client = client
        self.model = model
        self.config = config
        self.prompts = []

    def send_message(self, prompt):
        self.prompts.append(prompt)
        self.client.sends.append((id(self), prompt))
        return self.client.next_result()


class FakeClient:
    """Stands in for ``genai.Client``; records calls, replays a scripted queue."""

    def __init__(self):
        self.chats = SimpleNamespace(create=self._create)
        self.models = SimpleNamespace(list=self._list,
                                      generate_content=self._generate)
        self.reset()

    def reset(self):
        self.queue = []
        self.sends = []
        self.gen_calls = []
        self.sessions = []

    def next_result(self):
        if self.queue:
            item = self.queue.pop(0)
            if isinstance(item, BaseException):
                raise item
            if callable(item):
                return item()
            return item
        return make_response("رد افتراضي")

    def _create(self, model, config):
        session = FakeSession(self, model, config)
        self.sessions.append(session)
        return session

    def _list(self):
        return [
            SimpleNamespace(name="models/gemini-3.5-flash-lite",
                            supported_actions=["generateContent"]),
            SimpleNamespace(name="models/embedding-001",
                            supported_actions=["embedContent"]),
        ]

    def _generate(self, model, contents, config):
        self.gen_calls.append(SimpleNamespace(
            model=model, contents=contents, config=config))
        return self.next_result()


FAKE_CLIENT = FakeClient()


class FakeTeleBot:
    instance = None

    def __init__(self, token):
        self.token = token
        self.handlers = []
        self.calls = []
        self.actions = []
        self.fail_after = None
        FakeTeleBot.instance = self

    def message_handler(self, **kwargs):
        def decorate(function):
            self.handlers.append((kwargs, function))
            return function
        return decorate

    def reply_to(self, message, text, **kwargs):
        if self.fail_after is not None and len(self.calls) >= self.fail_after:
            raise RuntimeError("telegram unavailable")
        self.calls.append(text)
        return SimpleNamespace(message_id=len(self.calls))

    def send_chat_action(self, chat_id, action):
        self.actions.append(action)

    def infinity_polling(self, *args, **kwargs):  # pragma: no cover - never run
        raise AssertionError("tests must not start polling")


def install_fakes():
    telebot_mod = types.ModuleType("telebot")
    telebot_mod.TeleBot = FakeTeleBot
    sys.modules["telebot"] = telebot_mod

    google_mod = types.ModuleType("google")
    genai_mod = types.ModuleType("google.genai")
    genai_mod.Client = lambda api_key=None, **kwargs: FAKE_CLIENT
    genai_mod.types = _FakeTypes()
    google_mod.genai = genai_mod
    sys.modules["google"] = google_mod
    sys.modules["google.genai"] = genai_mod
    sys.modules["google.genai.types"] = genai_mod.types


@pytest.fixture(scope="session")
def _main_module():
    os.environ["TELEGRAM_TOKEN"] = "123456:TEST-TOKEN"
    os.environ["GEMINI_API_KEY"] = "test-gemini-key"
    os.environ["ALLOWED_USER_IDS"] = "42"
    install_fakes()
    sys.path.insert(0, str(ROOT))
    import main  # noqa: PLC0415 - imported after fakes are installed

    return main


@pytest.fixture
def bot_mod(_main_module, tmp_path, monkeypatch):
    """Per-test module state: temp files, cleared caches, reset fake client."""
    m = _main_module
    monkeypatch.setattr(m, "MEMORY_FILE", tmp_path / "memory.json")
    monkeypatch.setattr(m, "OWNER_FILE", tmp_path / "owner.json")
    monkeypatch.setattr(m, "MCP_CONFIG_FILE", tmp_path / "mcp.json")
    monkeypatch.setattr(m, "ALLOWED_USER_IDS", {42})
    monkeypatch.setattr(m, "ALLOW_OWNER_CLAIM_BOOTSTRAP", False)
    monkeypatch.setattr(m, "MCP_ALLOW_PRIVATE_URLS", False)

    m.user_chats.clear()
    m.message_times.clear()
    m.last_message_at.clear()
    m.chat_turns.clear()
    m.chat_last_active.clear()
    m._activity_seq = 0
    m.plain_mode_chats.clear()
    m._chat_locks.clear()
    m.forced_skill.clear()
    m.injected_skills.clear()
    m._mcp_declarations = None
    m._mcp_declarations_at = 0.0
    m._unauth_last_reply.clear()
    m._mcp_approvals.clear()

    m.client.reset()
    m.bot.calls.clear()
    m.bot.actions.clear()
    m.bot.fail_after = None
    return m


def make_message(text="مرحبا", user_id=42, chat_id=99, chat_type="private"):
    return SimpleNamespace(
        text=text,
        from_user=SimpleNamespace(id=user_id, is_bot=False),
        chat=SimpleNamespace(id=chat_id, type=chat_type),
        message_id=1,
    )


def run_startup(tmp_path, env_extra, bot_py=None, py_file="main.py"):
    """Import main.py in a pristine process: real SDKs, env-only config."""
    work = tmp_path / "startup"
    work.mkdir()
    shutil.copy2(ROOT / py_file, work / py_file)
    pkg = ROOT / "nodaroo"
    if pkg.is_dir():
        shutil.copytree(pkg, work / "nodaroo")
    if bot_py is not None:
        (work / "bot.py").write_text(bot_py, encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-c",
         "import main; print('IMPORT_OK', sorted(main.ALLOWED_USER_IDS))"],
        cwd=work, env=env, capture_output=True, text=True, timeout=90,
    )
