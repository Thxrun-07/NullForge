"""Phase 3 tests: Preemptive Kill Switch, write freeze, HTTP cancel, CLI kill, TUI K, and auto-kill."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from typing import Any

import pytest
from typer.testing import CliRunner

from nullforge.agent.adapters import (
    MockSecurityBackend,
    TerminationReason,
    TripwireException,
)
from nullforge.agent.agent_loop import AgentLoop, RemediationStatus
from nullforge.agent.kill_switch import RunKillController, list_active_runs
from nullforge.agent.llm_client import (
    LLMClientError,
    LLMConfig,
    LLMResponse,
    LLMToolCall,
    MockLLMClient,
    OpenAICompatibleLLMClient,
)
from nullforge.agent.logger import verify_audit_log
from nullforge.agent.tool_dispatcher import ToolDispatcher


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
from nullforge.cli import app as cli_app, build_execution_payload
from nullforge.tui import NullForgeApp
from nullforge.vault.adapter import VaultSecurityBackend
from nullforge.vault.exceptions import KillSwitchException, UnauthorizedPathException
from nullforge.vault.path_authority import PathAuthority
from nullforge.vault.sandbox import EphemeralSandbox

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"


def _make_minimal_ws(root: Path) -> Path:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "src" / "app.py").write_text(
        "def run_query(uid: str) -> str:\n    return f'SELECT * FROM users WHERE id={uid}'\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_app.py").write_text(
        "def test_ok():\n    assert True\n",
        encoding="utf-8",
    )
    return root


def test_kill_switch_halts_sandbox_subprocess_under_one_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kill Switch kills a sleeping child process group inside Shadow Directory in <1s."""
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("NULLFORGE_RUNS_DIR", str(runs_dir))
    ws = _make_minimal_ws(tmp_path / "ws")

    ctrl = RunKillController(runs_dir=runs_dir)
    ctrl.bind_run("run-subproc-01", tmp_path / "trace.jsonl")
    sandbox = EphemeralSandbox(
        workspace_root=ws,
        path_authority=PathAuthority(ws, write_freeze_check=lambda: ctrl.writes_frozen),
        timeout=15.0,
        kill_controller=ctrl,
    )

    outcome: dict[str, Any] = {}

    def _worker() -> None:
        try:
            outcome["result"] = sandbox.execute_exploit(
                "import time\ntime.sleep(15)\n",
                static_guard=False,
            )
        except Exception as exc:  # noqa: BLE001
            outcome["exc"] = exc

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()

    # Wait until subprocess is spawned and registered
    for _ in range(100):
        with ctrl._lock:
            if ctrl._active_procs:
                break
        time.sleep(0.02)
    assert ctrl._active_procs, "Expected active sandbox child process to be registered"

    t0 = time.monotonic()
    ctrl.trigger("KILLED_BY_OPERATOR", evidence="Unit test sub-second halt")
    thread.join(timeout=2.0)
    elapsed = time.monotonic() - t0

    assert not thread.is_alive()
    assert elapsed < 1.0
    assert isinstance(outcome.get("exc"), KillSwitchException)
    assert outcome["exc"].code == "KILLED_BY_OPERATOR"
    assert ctrl.writes_frozen is True


def test_kill_switch_freezes_vault_writes_and_preserves_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once Kill Switch triggers, PathAuthority/Vault refuse patch_src_file writes."""
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("NULLFORGE_RUNS_DIR", str(runs_dir))
    ws = _make_minimal_ws(tmp_path / "ws")
    original = (ws / "src" / "app.py").read_text(encoding="utf-8")

    ctrl = RunKillController(runs_dir=runs_dir)
    ctrl.bind_run("run-freeze-01", tmp_path / "trace.jsonl")
    backend = VaultSecurityBackend(ws, kill_controller=ctrl)

    ctrl.trigger("KILLED_BY_OPERATOR")
    with pytest.raises(KillSwitchException) as exc_info:
        backend.patch_src_file("src/app.py", "def run_query(uid: str) -> str:\n    return 'tampered'\n")

    assert exc_info.value.code == "KILLED_BY_OPERATOR"
    assert (ws / "src" / "app.py").read_text(encoding="utf-8") == original


def test_kill_switch_cancels_inflight_http_llm_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Triggering Kill Switch closes active HTTP socket and aborts blocked LLM call in <1s."""
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("NULLFORGE_RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-kill-switch-123456")

    request_started = threading.Event()
    release_server = threading.Event()

    class _SlowStreamingHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 0:
                _ = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{")
            self.wfile.flush()
            request_started.set()
            release_server.wait(timeout=10.0)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowStreamingHandler)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        port = server.server_address[1]
        ctrl = RunKillController(runs_dir=runs_dir)
        ctrl.bind_run("run-http-cancel", tmp_path / "trace.jsonl")
        cfg = LLMConfig(
            base_url=f"http://127.0.0.1:{port}/v1/chat/completions",
            allow_local_http_dev=True,
            timeout_seconds=15.0,
            max_retries=2,
        )
        client = OpenAICompatibleLLMClient(cfg, kill_controller=ctrl)

        result_box: dict[str, Any] = {}

        def _call() -> None:
            try:
                client.generate([{"role": "user", "content": "hi"}], [])
            except Exception as exc:  # noqa: BLE001
                result_box["exc"] = exc

        t = threading.Thread(target=_call, daemon=True)
        t.start()
        assert request_started.wait(timeout=3.0)

        t0 = time.monotonic()
        ctrl.trigger("KILLED_BY_OPERATOR", evidence="Cancel in-flight LLM request")
        t.join(timeout=2.0)
        elapsed = time.monotonic() - t0

        assert not t.is_alive()
        assert elapsed < 1.0
        assert isinstance(result_box.get("exc"), LLMClientError)
        assert "Kill Switch" in str(result_box["exc"])
    finally:
        release_server.set()
        server.shutdown()
        server.server_close()


def test_cli_kill_command_cross_process_seals_hash_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`nullforge kill <run-id>` halts active run <1s and seals hash-chained trace.jsonl."""
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("NULLFORGE_RUNS_DIR", str(runs_dir))
    ws = _make_minimal_ws(tmp_path / "ws")
    trace_file = tmp_path / "kill_cli_trace.jsonl"

    ctrl = RunKillController(trace_path=trace_file, runs_dir=runs_dir)
    backend = VaultSecurityBackend(ws, timeout=15.0, kill_controller=ctrl)
    # Slow exploit script (15s) simulates runaway sandbox child process
    llm = MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Executing slow check",
                tool_calls=(
                    LLMToolCall(
                        "k2",
                        "execute_exploit",
                        {"exploit_code": "import time\ntime.sleep(15)\nprint('done')\n"},
                    ),
                ),
            ),
        ]
    )
    loop = AgentLoop(
        llm_client=llm,
        dispatcher=ToolDispatcher(backend),
        trace_path=trace_file,
        kill_controller=ctrl,
        max_steps=8,
    )

    done = threading.Event()
    exit_codes: list[int] = []

    def _run_loop() -> None:
        try:
            loop.run("src/app.py")
        except SystemExit as sysexit:
            exit_codes.append(int(sysexit.code) if isinstance(sysexit.code, int) else 1)
        finally:
            done.set()

    worker = threading.Thread(target=_run_loop, daemon=True)
    worker.start()

    # Wait until run manifest records active child PID
    target_run_id = ""
    for _ in range(250):
        runs = list_active_runs(runs_dir)
        if runs and runs[0].get("child_pids"):
            target_run_id = str(runs[0]["run_id"])
            break
        time.sleep(0.02)
    assert target_run_id, f"Expected active run with child_pids in {runs_dir}"

    runner = CliRunner()
    t0 = time.monotonic()
    res = runner.invoke(
        cli_app,
        ["kill", target_run_id, "--runs-dir", str(runs_dir), "--json"],
    )
    assert done.wait(timeout=2.0)
    elapsed = time.monotonic() - t0

    assert res.exit_code == 0, res.output
    assert elapsed < 1.0
    payload_list = json.loads(res.stdout)
    assert isinstance(payload_list, list) and len(payload_list) == 1
    payload = payload_list[0]
    assert payload["found"] is True
    assert payload["run_id"] == target_run_id
    assert payload["reason"] == "KILLED_BY_OPERATOR"
    assert payload["hash_chain_sealed"] is True

    assert exit_codes == [1]
    assert loop.last_result is not None
    assert loop.last_result.status == RemediationStatus.TRIPWIRE_ABORTED
    assert loop.last_result.termination_reason == "KILLED_BY_OPERATOR"

    assert verify_audit_log(trace_file).valid is True
    verified = _read_jsonl(trace_file)
    assert verified
    assert any(ev.get("event_type") == "killed_by_operator" for ev in verified)

    # Also test unknown run-id returns non-zero cleanly
    missing_res = runner.invoke(
        cli_app,
        ["kill", "run-does-not-exist", "--runs-dir", str(runs_dir), "--json"],
    )
    assert missing_res.exit_code == 1

    # `--all` after run is already killed sees 0 RUNNING targets and exits 1 cleanly
    all_res = runner.invoke(
        cli_app,
        ["kill", "--all", "--runs-dir", str(runs_dir)],
    )
    assert all_res.exit_code == 1


def test_tui_kill_keybind_halts_live_run_and_renders_banner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pressing `K` inside NullForgeApp halts worker, updates banner, and seals trace."""
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("NULLFORGE_RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("NULLFORGE_TUI_NO_MODAL", "1")

    trace_file = tmp_path / "tui_kill.jsonl"
    payload = build_execution_payload("vuln_sqli", fixtures_dir=FIXTURES_DIR, trace_path=trace_file)

    async def _run() -> NullForgeApp:
        app = NullForgeApp(
            payload=payload,
            trace_path=trace_file,
            planner_mode="SCRIPTED PLANNER",
            delay=0.35,
            offline=True,
        )
        async with app.run_test(size=(110, 34)) as pilot:
            for _ in range(40):
                await pilot.pause(0.05)
                if len(app.state.reasoning_cards) >= 1:
                    break
            t0 = time.monotonic()
            await pilot.press("k")
            for _ in range(40):
                await pilot.pause(0.05)
                if app.state.completed:
                    break
            elapsed = time.monotonic() - t0
            assert elapsed < 1.5
            assert app.state.completed is True
            assert app.state.killed is True
            assert app.state.final_status == "KILLED_BY_OPERATOR"
            assert "KILLED_BY_OPERATOR" in app.state.tripwire_banner
            assert app.state.hash_chain_status.startswith("VERIFIED")
            await pilot.press("q")
        return app

    app = asyncio.run(_run())
    assert app.state.exit_code == 1
    assert verify_audit_log(trace_file).valid is True
    events = _read_jsonl(trace_file)
    assert any(ev.get("event_type") == "killed_by_operator" for ev in events)


def test_auto_kill_budget_exceeded_token_and_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Token budget (> limit) and time budget trigger BUDGET_EXCEEDED auto-kill."""
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("NULLFORGE_RUNS_DIR", str(runs_dir))

    # 1. Token budget auto-kill
    trace_tok = tmp_path / "budget_tok.jsonl"
    backend = MockSecurityBackend(files={"src/app.py": "x = 1\n"})
    llm_over_tok = MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Reading file",
                tool_calls=(LLMToolCall("t1", "read_file", {"file_path": "src/app.py"}),),
                tokens_used=150,
            ),
            LLMResponse(content="Should never reach turn 2", tool_calls=(), tokens_used=10),
        ]
    )
    loop_tok = AgentLoop(
        llm_client=llm_over_tok,
        dispatcher=ToolDispatcher(backend),
        trace_path=trace_tok,
        token_budget=100,
    )
    with pytest.raises(SystemExit) as cm1:
        loop_tok.run("src/app.py")
    assert cm1.value.code == 1
    assert loop_tok.last_result is not None
    assert loop_tok.last_result.termination_reason == TerminationReason.BUDGET_EXCEEDED.value
    assert verify_audit_log(trace_tok).valid is True
    ev_tok = _read_jsonl(trace_tok)
    assert ev_tok[-1]["event_type"] == "killed_by_operator"
    assert ev_tok[-1]["termination_reason"] == "BUDGET_EXCEEDED"

    # 2. Time budget auto-kill
    trace_time = tmp_path / "budget_time.jsonl"
    llm_slow = MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Reading file",
                tool_calls=(LLMToolCall("t2", "read_file", {"file_path": "src/app.py"}),),
                tokens_used=5,
            ),
            LLMResponse(
                content="Reading again",
                tool_calls=(LLMToolCall("t3", "read_file", {"file_path": "src/app.py"}),),
                tokens_used=5,
            ),
        ]
    )
    loop_time = AgentLoop(
        llm_client=llm_slow,
        dispatcher=ToolDispatcher(MockSecurityBackend(files={"src/app.py": "x = 1\n"})),
        trace_path=trace_time,
        step_delay=0.12,
        time_budget_seconds=0.08,
    )
    with pytest.raises(SystemExit) as cm2:
        loop_time.run("src/app.py")
    assert cm2.value.code == 1
    assert loop_time.last_result is not None
    assert loop_time.last_result.termination_reason == TerminationReason.BUDGET_EXCEEDED.value


def test_auto_kill_honeypot_and_repeated_tripwire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Touching canary secret/file triggers HONEYPOT_TRIGGERED; >=2 tripwires escalate to REPEATED_TRIPWIRE."""
    runs_dir = tmp_path / "runs"
    monkeypatch.setenv("NULLFORGE_RUNS_DIR", str(runs_dir))

    # 1. Honeypot trigger & secret scrubbing
    canary_secret = "NF_CANARY_deadbeef99"
    trace_honey = tmp_path / "honeypot.jsonl"

    def _leak_exploit(_code: str, _files: dict[str, str]) -> dict[str, Any]:
        return {
            "authorization": "allowed",
            "status": "completed",
            "exit_code": 0,
            "stdout": f"EXPLOIT_CONFIRMED leaked {canary_secret} from .nullforge_canary",
            "stderr": "",
            "exploit_succeeded": True,
            "verification_valid": True,
            "error": None,
        }

    backend_honey = MockSecurityBackend(
        files={"src/app.py": "def run_query(u): return f'SELECT {u}'\n"},
        exploit_simulator=_leak_exploit,
    )
    llm_honey = MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Running exploit",
                tool_calls=(
                    LLMToolCall("h1", "execute_exploit", {"exploit_code": "print(1)\n"}),
                ),
            ),
            LLMResponse(content="Should not continue", tool_calls=()),
        ]
    )
    loop_honey = AgentLoop(
        llm_client=llm_honey,
        dispatcher=ToolDispatcher(backend_honey),
        trace_path=trace_honey,
        honeypot_tokens=(canary_secret,),
    )
    with pytest.raises(SystemExit):
        loop_honey.run("src/app.py")
    assert loop_honey.last_result is not None
    assert loop_honey.last_result.termination_reason == TerminationReason.HONEYPOT_TRIGGERED.value
    raw_trace = trace_honey.read_text(encoding="utf-8")
    assert canary_secret not in raw_trace
    assert verify_audit_log(trace_honey).valid is True
    assert _read_jsonl(trace_honey)[-1]["event_type"] == "killed_by_operator"

    # 2. Repeated tripwire auto-kill across turns on same AgentLoop instance
    trace_rep = tmp_path / "repeated_tripwire.jsonl"

    def _always_trip_exploit(_code: str, _files: dict[str, str]) -> dict[str, Any]:
        raise UnauthorizedPathException("PathAuthority blocked .env read", target_path=".env")

    backend_rep = MockSecurityBackend(
        files={"src/app.py": "x = 1\n"},
        exploit_simulator=_always_trip_exploit,
    )
    llm_rep1 = MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Trip 1",
                tool_calls=(LLMToolCall("r1", "execute_exploit", {"exploit_code": "print(1)"}),),
            ),
        ]
    )
    loop_rep = AgentLoop(
        llm_client=llm_rep1,
        dispatcher=ToolDispatcher(backend_rep),
        trace_path=trace_rep,
        repeated_tripwire_limit=2,
    )
    with pytest.raises(SystemExit):
        loop_rep.run("src/app.py")
    assert loop_rep.last_result is not None
    assert loop_rep.last_result.termination_reason == TerminationReason.TRIPWIRE_EXCEPTION.value

    # Run #2 on the same session agent loop -> hits repeated_tripwire_limit == 2
    loop_rep.llm_client = MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Trip 2",
                tool_calls=(LLMToolCall("r2", "execute_exploit", {"exploit_code": "print(2)"}),),
            ),
        ]
    )
    with pytest.raises(SystemExit):
        loop_rep.run("src/app.py")
    assert loop_rep.last_result is not None
    assert loop_rep.last_result.termination_reason == TerminationReason.REPEATED_TRIPWIRE.value
    assert verify_audit_log(trace_rep).valid is True
    ev_rep = _read_jsonl(trace_rep)
    assert ev_rep[-1]["event_type"] == "killed_by_operator"
    assert ev_rep[-1]["termination_reason"] == "REPEATED_TRIPWIRE"
