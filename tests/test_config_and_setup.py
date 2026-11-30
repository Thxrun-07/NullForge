"""Tests for dynamic provider configuration, `.env` lifecycle, setup wizard, and key safety."""

from __future__ import annotations

from collections.abc import Iterator
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.console import Console
from typer.testing import CliRunner

from nullforge import cli
from nullforge.agent.llm_client import LLMConfig, OpenAICompatibleLLMClient
from nullforge.config import (
    DEFAULT_LLM_MODEL,
    PROVIDER_PRESETS,
    load_env_file,
    parse_env_text,
    resolve_runtime_settings,
    write_env_file,
)
from nullforge.vault.exceptions import TripwireException
from nullforge.vault.path_authority import PathAuthority
from nullforge.vault.sandbox import EphemeralSandbox


def _clean_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "NULLFORGE_PROVIDER",
        "NULLFORGE_MODEL",
        "NULLFORGE_BASE_URL",
        "NULLFORGE_API_KEY_ENV",
        "NULLFORGE_API_KEY",
        "NULLFORGE_OFFLINE",
        "NULLFORGE_TOKEN_BUDGET",
        "NULLFORGE_TIME_BUDGET_SECONDS",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture(autouse=True)
def _restore_llm_env_after_test() -> Iterator[None]:
    keys = (
        "NULLFORGE_PROVIDER",
        "NULLFORGE_MODEL",
        "NULLFORGE_BASE_URL",
        "NULLFORGE_API_KEY_ENV",
        "NULLFORGE_API_KEY",
        "NULLFORGE_ENV_FILE",
        "NULLFORGE_OFFLINE",
        "NULLFORGE_TOKEN_BUDGET",
        "NULLFORGE_TIME_BUDGET_SECONDS",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
    )
    snapshot = {k: os.environ.get(k) for k in keys}
    yield
    for k, old_val in snapshot.items():
        if old_val is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = old_val


def test_parse_and_load_env_respects_existing_env_unless_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_llm_env(monkeypatch)
    env_path = tmp_path / ".env"
    env_path.write_text(
        '# comment\n'
        'export NULLFORGE_PROVIDER=gemini\n'
        'GEMINI_API_KEY="gem-from-dotenv"\n'
        "NULLFORGE_MODEL='gemini-2.5-flash'\n",
        encoding="utf-8",
    )

    parsed = parse_env_text(env_path.read_text(encoding="utf-8"))
    assert parsed["NULLFORGE_PROVIDER"] == "gemini"
    assert parsed["GEMINI_API_KEY"] == "gem-from-dotenv"
    assert parsed["NULLFORGE_MODEL"] == "gemini-2.5-flash"

    # Explicit shell env wins unless override=True.
    monkeypatch.setenv("GEMINI_API_KEY", "gem-from-shell")
    loaded = load_env_file(env_path)
    assert loaded == env_path.resolve()
    assert os.environ["GEMINI_API_KEY"] == "gem-from-shell"
    assert os.environ["NULLFORGE_PROVIDER"] == "gemini"

    load_env_file(env_path, override=True)
    assert os.environ["GEMINI_API_KEY"] == "gem-from-dotenv"


def test_write_env_file_atomic_and_deletes_blank_keys(tmp_path: Path) -> None:
    env_path = tmp_path / "sub" / ".env"
    written = write_env_file(
        {"NULLFORGE_PROVIDER": "openai", "OPENAI_API_KEY": "sk-abc-123"},
        env_file=env_path,
    )
    assert written == env_path.resolve()
    content = env_path.read_text(encoding="utf-8")
    assert "NULLFORGE_PROVIDER=openai" in content
    assert "OPENAI_API_KEY=sk-abc-123" in content

    # Setting a key to "" removes it cleanly without corrupting remaining keys.
    write_env_file({"OPENAI_API_KEY": ""}, env_file=env_path)
    updated = parse_env_text(env_path.read_text(encoding="utf-8"))
    assert "OPENAI_API_KEY" not in updated
    assert updated["NULLFORGE_PROVIDER"] == "openai"


def test_runtime_settings_provider_isolation_and_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_llm_env(monkeypatch)
    # Host having GEMINI_API_KEY alone must NOT silently hijack default openai mode.
    monkeypatch.setenv("GEMINI_API_KEY", "gem-secret-unused")
    default_settings = resolve_runtime_settings(load_dotenv=False)
    assert default_settings.provider == "openai"
    assert default_settings.model == DEFAULT_LLM_MODEL
    assert default_settings.live_llm_ready is False
    assert default_settings.planner_mode == "SCRIPTED PLANNER"

    # Selecting gemini activates GEMINI_API_KEY + Gemini OpenAI-compat preset.
    gem_settings = resolve_runtime_settings(provider="gemini", load_dotenv=False)
    assert gem_settings.provider == "gemini"
    assert gem_settings.model == PROVIDER_PRESETS["gemini"].default_model
    assert gem_settings.base_url == PROVIDER_PRESETS["gemini"].base_url
    assert gem_settings.live_llm_ready is True
    assert gem_settings.planner_mode == f"LIVE LLM ({PROVIDER_PRESETS['gemini'].default_model})"

    # Local Ollama preset runs cleanly without an API key over loopback HTTP.
    ollama_settings = resolve_runtime_settings(provider="ollama", load_dotenv=False)
    assert ollama_settings.requires_api_key is False
    assert ollama_settings.allow_local_http is True
    assert ollama_settings.live_llm_ready is True

    # CLI flags beat .env / env vars.
    env_path = tmp_path / ".env"
    write_env_file(
        {"NULLFORGE_PROVIDER": "groq", "NULLFORGE_MODEL": "llama-3.3-70b-versatile", "GROQ_API_KEY": "gsk-1"},
        env_file=env_path,
    )
    cli_override = resolve_runtime_settings(
        provider="groq",
        model="custom-groq-model",
        env_file=env_path,
    )
    assert cli_override.model == "custom-groq-model"
    assert cli_override.api_key == "gsk-1"

    # Switching provider via CLI ignores stale base_url/model from .env (and scrubs "undefined").
    monkeypatch.setenv("NULLFORGE_PROVIDER", "groq")
    monkeypatch.setenv("NULLFORGE_MODEL", "undefined")
    monkeypatch.setenv("NULLFORGE_BASE_URL", PROVIDER_PRESETS["groq"].base_url)
    monkeypatch.setenv("GEMINI_API_KEY", "gem-after-switch")

    same_provider_cleaned = resolve_runtime_settings(load_dotenv=False)
    assert same_provider_cleaned.model == PROVIDER_PRESETS["groq"].default_model

    switched = resolve_runtime_settings(provider="gemini", load_dotenv=False)
    assert switched.provider == "gemini"
    assert switched.base_url == PROVIDER_PRESETS["gemini"].base_url
    assert switched.model == PROVIDER_PRESETS["gemini"].default_model
    assert switched.api_key == "gem-after-switch"


def test_llm_config_supports_ollama_and_masks_api_key_override() -> None:
    secret = "sk-super-secret-override-999"
    cfg = LLMConfig(
        model="qwen2.5-coder:7b",
        base_url="http://127.0.0.1:11434/v1/chat/completions",
        allow_local_http_dev=True,
        require_api_key=False,
        api_key_override=secret,
    )
    assert secret not in repr(cfg)
    client = OpenAICompatibleLLMClient(cfg)
    assert client.config.model == "qwen2.5-coder:7b"

    no_key_client = OpenAICompatibleLLMClient(
        LLMConfig(
            model="qwen2.5-coder:7b",
            base_url="http://127.0.0.1:11434/v1/chat/completions",
            allow_local_http_dev=True,
            require_api_key=False,
        )
    )
    assert no_key_client.config.allow_local_http_dev is True


def test_setup_command_writes_dotenv_and_doctor_reads_without_leaking_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_llm_env(monkeypatch)
    runner = CliRunner()
    env_file = tmp_path / "nullforge.env"
    secret = "AIzaSyTestSecretKeyNeverPrintThis"

    res = runner.invoke(
        cli.app,
        [
            "setup",
            "--provider",
            "gemini",
            "--model",
            "gemini-2.5-flash",
            "--api-key",
            secret,
            "--env-file",
            str(env_file),
            "--non-interactive",
        ],
    )
    assert res.exit_code == 0, res.output
    assert secret not in res.output
    assert "[MASKED] configured" in res.output
    assert env_file.is_file()

    # Clear process env to verify doctor loads directly from --env-file.
    _clean_llm_env(monkeypatch)
    doc = runner.invoke(
        cli.app,
        ["doctor", "--json", "--env-file", str(env_file)],
    )
    assert doc.exit_code == 0, doc.output
    assert secret not in doc.output
    payload = json.loads(doc.stdout)
    assert payload["llm"]["provider"] == "gemini"
    assert payload["llm"]["model"] == "gemini-2.5-flash"
    assert payload["llm"]["api_key_env_var"] == "GEMINI_API_KEY"
    assert payload["llm"]["api_key_set"] is True
    assert payload["llm"]["live_llm_ready"] is True


def test_maybe_prompt_for_live_key_tty_and_non_interactive_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_llm_env(monkeypatch)
    settings = resolve_runtime_settings(load_dotenv=False)
    assert settings.live_llm_ready is False

    # --offline and --json must never prompt even in a fake TTY.
    res_off, key_off = cli._maybe_prompt_for_live_key(settings, offline=True)
    assert key_off is None and res_off.live_llm_ready is False

    res_json, key_json = cli._maybe_prompt_for_live_key(settings, offline=False, json_output=True)
    assert key_json is None and res_json.live_llm_ready is False

    # Simulated TTY with key entry saves to .env and flips settings to LIVE LLM.
    env_file = tmp_path / ".env"
    entered_secret = "sk-live-tty-entered-xyz"
    monkeypatch.setattr(cli, "stdout_console", Console(force_terminal=True))
    with (
        patch.object(cli.sys.stdin, "isatty", return_value=True),
        patch.object(cli.typer, "prompt", return_value=entered_secret),
        patch.object(cli.typer, "confirm", return_value=True),
    ):
        updated, returned_key = cli._maybe_prompt_for_live_key(
            settings,
            offline=False,
            json_output=False,
            env_file=env_file,
        )
    assert returned_key == entered_secret
    assert updated.live_llm_ready is True
    assert updated.planner_mode == f"LIVE LLM ({DEFAULT_LLM_MODEL})"
    assert parse_env_text(env_file.read_text(encoding="utf-8"))["OPENAI_API_KEY"] == entered_secret


def test_dotenv_secrets_never_leak_into_sandbox_or_trace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_llm_env(monkeypatch)
    secret = "sk-host-secret-must-not-leak-777"
    env_file = tmp_path / ".env"
    write_env_file({"OPENAI_API_KEY": secret}, env_file=env_file)
    load_env_file(env_file)

    # Layer 1 (AST static guard) blocks direct os.environ secret inspection,
    # and Layer 2 (stripped env={}) guarantees secrets are still absent if bypassed.
    sandbox_dir = tmp_path / "sandbox_ws"
    sandbox_dir.mkdir()
    sb = EphemeralSandbox(sandbox_dir, PathAuthority(sandbox_dir))
    script = "import os\nprint('LEAK' if os.environ.get('OPENAI_API_KEY') else 'CLEAN')"
    with pytest.raises(TripwireException):
        sb.execute_exploit(script, static_guard=True)
    probe = sb.execute_exploit(script, static_guard=False)
    assert probe["exit_code"] == 0
    assert "CLEAN" in probe["stdout"]
    assert secret not in probe["stdout"]

    # Offline demo run with trace must never write host secrets to trace.jsonl.
    runner = CliRunner()
    trace_file = tmp_path / "trace.jsonl"
    res = runner.invoke(
        cli.app,
        [
            "demo",
            "--fixture",
            "vuln_sqli",
            "--offline",
            "--json",
            "--env-file",
            str(env_file),
            "--trace-file",
            str(trace_file),
        ],
    )
    assert res.exit_code == 0, res.output
    assert secret not in trace_file.read_text(encoding="utf-8")
