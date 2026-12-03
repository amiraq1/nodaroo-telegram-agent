"""Startup configuration: env-only deployments, bot.py fallback, validation."""

from conftest import run_startup

TOKEN = "123456:FAKE-TOKEN"
KEY = "fake-gemini-key"


def test_env_only_startup_without_allowed_ids(tmp_path):
    """A deployment that sets only the two required secrets must boot."""
    result = run_startup(tmp_path, {"TELEGRAM_TOKEN": TOKEN,
                                    "GEMINI_API_KEY": KEY})
    assert result.returncode == 0, result.stderr
    assert "IMPORT_OK []" in result.stdout


def test_env_only_startup_with_allowed_ids(tmp_path):
    result = run_startup(tmp_path, {"TELEGRAM_TOKEN": TOKEN,
                                    "GEMINI_API_KEY": KEY,
                                    "ALLOWED_USER_IDS": "42, 43"})
    assert result.returncode == 0, result.stderr
    assert "IMPORT_OK [42, 43]" in result.stdout


def test_missing_api_key_refuses_startup(tmp_path):
    result = run_startup(tmp_path, {"TELEGRAM_TOKEN": TOKEN})
    assert result.returncode != 0
    assert "GEMINI_API_KEY" in result.stderr


def test_malformed_allowed_ids_refuse_startup(tmp_path):
    """A typo must not silently fail open to 'anyone may /claim'."""
    result = run_startup(tmp_path, {"TELEGRAM_TOKEN": TOKEN,
                                    "GEMINI_API_KEY": KEY,
                                    "ALLOWED_USER_IDS": "amiraq"})
    assert result.returncode != 0
    assert "ALLOWED_USER_IDS" in result.stderr


def test_bot_py_fallback_when_no_env(tmp_path):
    bot_py = (f'TELEGRAM_TOKEN = "{TOKEN}"\n'
              f'GEMINI_API_KEY = "{KEY}"\n'
              'ALLOWED_USER_IDS = "7"\n')
    result = run_startup(tmp_path, {}, bot_py=bot_py)
    assert result.returncode == 0, result.stderr
    assert "IMPORT_OK [7]" in result.stdout


def test_env_takes_precedence_over_bot_py(tmp_path):
    bot_py = ('TELEGRAM_TOKEN = "999:OTHER"\n'
              'GEMINI_API_KEY = "other-key"\n'
              'ALLOWED_USER_IDS = "7"\n')
    result = run_startup(tmp_path, {"TELEGRAM_TOKEN": TOKEN,
                                    "GEMINI_API_KEY": KEY,
                                    "ALLOWED_USER_IDS": "8"},
                         bot_py=bot_py)
    assert result.returncode == 0, result.stderr
    assert "IMPORT_OK [8]" in result.stdout
