"""Tests proving authentic HTTP 429 rate-limit handling & UI feedback across LLM/Agent/TUI/CLI."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from nullforge import cli
from nullforge.agent.agent_loop import AgentLoop, RemediationStatus
from nullforge.agent.llm_client import LLMConfig, LLMRateLimitError, OpenAICompatibleLLMClient
from nullforge.agent.logger import TraceLogger, verify_audit_log
from nullforge.agent.tool_dispatcher import ToolDispatcher
from nullforge.tui import TelemetryState
from nullforge.vault.adapter import VaultSecurityBackend


def _make_429_http_error(body: str, retry_after: str | None = None) -> urllib.error.HTTPError:
    hdrs: dict[str, str] = {}
    if retry_after is not None:
        hdrs["Retry-After"] = retry_after
    return urllib.error.HTTPError(
        url="https://api.openai.com/v1/chat/completions",
        code=429,
        msg="Too Many Requests",
        hdrs=hdrs,  # type: ignore[arg-type]
        fp=io.BytesIO(body.encode("utf-8")),
    )


def test_llm_client_retries_short_429_then_succeeds() -> None:
    attempts = 0
    payload = {
        "choices": [{"message": {"content": "ok", "tool_calls": []}, "finish_reason": "stop"}],
        "usage": {"total_tokens": 12},
    }

    class _FakeResp:
        status = 200

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def geturl(self) -> str:
            return "https://api.openai.com/v1/chat/completions"

        def read(self) -> bytes:
            return json.dumps(payload).encode("utf-8")

    def _opener(_req: Any, timeout: float = 5.0) -> _FakeResp:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise _make_429_http_error('{"error": {"message": "burst limit"}}', retry_after="0.2")
        return _FakeResp()

    client = OpenAICompatibleLLMClient(
        LLMConfig(api_key_override="sk-test-key-1234", max_retries=1),
        http_opener=_opener,
    )
    resp = client.generate([{"role": "user", "content": "hi"}], [])
    assert attempts == 2
    assert resp.content == "ok"


def test_llm_client_raises_redacted_rate_limit_error_when_exhausted() -> None:
    secret = "sk-secret-rate-limit-leak-test"

    def _always_429(_req: Any, timeout: float = 5.0) -> Any:
        raise _make_429_http_error(
            json.dumps({"error": {"message": f"Quota exceeded for key {secret}"}}),
            retry_after="30",
        )

    client = OpenAICompatibleLLMClient(
        LLMConfig(api_key_override=secret, max_retries=1),
        http_opener=_always_429,
    )
    with pytest.raises(LLMRateLimitError) as exc_info:
        client.generate([{"role": "user", "content": "hi"}], [])

    err = exc_info.value
    assert err.status_code == 429
    assert err.retry_after == 30.0
    assert "API rate limit reached (HTTP 429)" in str(err)
    assert secret not in str(err)


def test_agent_loop_logs_rate_limit_and_tui_state_surfaces_banner(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    tests_dir = tmp_path / "tests"
    src_dir.mkdir()
    tests_dir.mkdir()
    (src_dir / "app.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")
    (tests_dir / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    def _always_429(_req: Any, timeout: float = 5.0) -> Any:
        raise _make_429_http_error(
            '{"error": {"message": "Requests per minute limit reached"}}',
            retry_after="12",
        )

    llm = OpenAICompatibleLLMClient(
        LLMConfig(api_key_override="sk-live-test-429-only", max_retries=0),
        http_opener=_always_429,
    )
    trace_file = tmp_path / "trace.jsonl"
    telem_events: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm_client=llm,
        dispatcher=ToolDispatcher(VaultSecurityBackend(tmp_path), repo_root=tmp_path),
        trace_logger=TraceLogger(trace_file),
        telemetry_callback=telem_events.append,
    )

    with pytest.raises(SystemExit) as exc_info:
        loop.run("src/app.py")
    assert exc_info.value.code == 1
    assert loop.last_result is not None
    assert loop.last_result.status == RemediationStatus.ERROR
    assert "API rate limit reached (HTTP 429)" in (loop.last_result.error or "")

    audit = verify_audit_log(trace_file)
    assert audit.valid is True, audit.error

    # Feed recorded telemetry directly into TUI TelemetryState to prove UI parity.
    state = TelemetryState(target_name="src/app.py", planner_mode="LIVE LLM", trace_path=trace_file)
    for ev in telem_events:
        state.ingest_event(ev)

    assert state.final_status == "RATE_LIMITED"
    assert state.proof_verdict == "API RATE LIMIT REACHED"
    assert "API RATE LIMIT REACHED" in state.tripwire_banner
    assert state.exit_code == 3


def test_cli_demo_plain_displays_rate_limit_banner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trace_file = tmp_path / "trace.jsonl"
    monkeypatch.setenv("OPENAI_API_KEY", "sk-cli-429-test-token")
    monkeypatch.setenv("NULLFORGE_NO_PROMPT", "1")

    def _fail_429(self: Any, messages: Any, tools: Any) -> Any:
        raise LLMRateLimitError(
            "API rate limit reached (HTTP 429) (retry after 15.0s): RPM quota exceeded",
            status_code=429,
            retry_after=15.0,
        )

    monkeypatch.setattr(OpenAICompatibleLLMClient, "generate", _fail_429)

    runner = CliRunner()
    res = runner.invoke(
        cli.app,
        [
            "demo",
            "--fixture",
            "vuln_sqli",
            "--plain",
            "--trace-file",
            str(trace_file),
        ],
    )
    assert res.exit_code == 3, res.output
    assert "API RATE LIMIT REACHED" in res.output
    assert "RPM quota exceeded" in res.output
