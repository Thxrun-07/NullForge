"""Comprehensive unit and integration tests for Task 3: Three-Strike Circuit Breaker."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from nullforge.agent.adapters import (
    ALLOWED_AGENT_STATES,
    ALLOWED_TERMINATION_REASONS,
    ErrorCategory,
    MockSecurityBackend,
    TerminationReason,
    TripwireException,
    normalize_agent_state,
    normalize_termination_reason,
)
from nullforge.agent.agent_loop import (
    AgentLoop,
    AgentLoopResult,
    AgentState,
    RemediationStatus,
    TraceLogger,
)
from nullforge.agent.circuit_breaker import (
    HARD_MAX_ITERATIONS,
    AuditLoggingError,
    CheckpointStatus,
    CheckpointStore,
    CheckpointUnavailableError,
    CircuitBreakerEvent,
    CircuitBreakerEventType,
    CircuitBreakerState,
    CircuitBreakerTripReason,
    CircuitBreakerTrippedError,
    FileHMACCheckpointStore,
    ThreeStrikeCircuitBreaker,
    TrustedCheckpoint,
    append_audit_record_atomic,
    append_jsonl_line_atomic,
    compute_record_hash,
    derive_default_log_id,
    validate_audit_record_schema,
)
from nullforge.agent.logger import GENESIS_HASH, verify_audit_log
from nullforge.agent.llm_client import LLMResponse, LLMToolCall, MockLLMClient
from nullforge.agent.tool_dispatcher import ToolDispatcher
from nullforge.agent.tools import ALLOWED_TOOL_NAMES, validate_all_tool_schemas


VULNERABLE_SRC = """\
def run_query(user_input: str) -> str:
    return f"SELECT * FROM accounts WHERE name = '{user_input}'"
"""

BAD_PATCH_SRC = """\
def run_query(user_input: str) -> str:
    # Still vulnerable
    return f"SELECT * FROM accounts WHERE name = '{user_input}' /* attempted fix */"
"""

SECURE_SRC = """\
def run_query(user_input: str) -> tuple[str, tuple[str]]:
    return ("SELECT * FROM accounts WHERE name = ?", (user_input,))
"""


def _sqli_exploit_sim(exploit_code: str, files: dict[str, str]) -> dict[str, Any]:
    src = files.get("src/db.py", "")
    is_vuln = "f\"SELECT" in src or "f'SELECT" in src
    return {
        "authorization": "allowed",
        "status": "completed",
        "exit_code": 0 if (is_vuln and "OR 1=1" in exploit_code) else 1,
        "stdout": "POC",
        "stderr": "",
        "exploit_succeeded": bool(is_vuln and "OR 1=1" in exploit_code),
        "verification_valid": True,
        "error": None,
    }


def _unit_test_sim(files: dict[str, str]) -> dict[str, Any]:
    return {
        "authorization": "allowed",
        "status": "completed",
        "passed": True,
        "exit_code": 0,
        "output": "3 passed",
        "errors": "",
        "error": None,
    }


def _run_expect_exit_one(
    test_case: unittest.TestCase,
    loop: AgentLoop,
    target_file: str,
    **kwargs: Any,
) -> AgentLoopResult:
    """Invoke ``loop.run`` expecting ``sys.exit(1)`` and return ``loop.last_result``."""
    with test_case.assertRaises(SystemExit) as cm:
        loop.run(target_file, **kwargs)
    test_case.assertEqual(cm.exception.code, 1)
    test_case.assertIsNotNone(loop.last_result)
    assert loop.last_result is not None
    return loop.last_result


class TestThreeStrikeCircuitBreakerUnit(unittest.TestCase):
    """Direct unit tests for ThreeStrikeCircuitBreaker rules and trace serialization."""

    # ------------------------------------------------------------------
    # Iteration Tests (Cases 1 - 10)
    # ------------------------------------------------------------------

    def test_iterations_1_2_3_allowed_and_4th_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            breaker = ThreeStrikeCircuitBreaker(
                max_iterations=3, trace_path=trace_file
            )
            self.assertEqual(breaker.state, CircuitBreakerState.CLOSED)
            self.assertFalse(breaker.tripped)

            self.assertEqual(breaker.begin_iteration("PATCHING"), 1)
            self.assertEqual(breaker.state, CircuitBreakerState.CLOSED)
            self.assertEqual(breaker.begin_iteration("PATCHING"), 2)
            self.assertEqual(breaker.state, CircuitBreakerState.CLOSED)
            self.assertEqual(breaker.begin_iteration("PATCHING"), 3)
            self.assertEqual(breaker.state, CircuitBreakerState.CLOSED)
            self.assertFalse(breaker.can_start_iteration())

            # Case 4: Fourth iteration is rejected and trips the breaker
            with self.assertRaises(CircuitBreakerTrippedError) as ctx:
                breaker.begin_iteration("PATCHING")
            self.assertEqual(
                ctx.exception.reason, CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED
            )
            self.assertEqual(breaker.state, CircuitBreakerState.TRIPPED)
            self.assertTrue(breaker.tripped)
            self.assertEqual(breaker.iteration, 3)

            lines = trace_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 5)
            init_obj = json.loads(lines[0])
            self.assertEqual(init_obj["event_type"], "CIRCUIT_BREAKER_INITIALIZED")
            self.assertEqual(init_obj["state"], "CLOSED")
            self.assertEqual(init_obj["iteration"], 0)
            self.assertIs(init_obj["tripped"], False)
            tripped_obj = json.loads(lines[-1])
            self.assertEqual(tripped_obj["event_type"], "CIRCUIT_BREAKER_TRIPPED")
            self.assertEqual(tripped_obj["state"], "TRIPPED")
            self.assertEqual(tripped_obj["iteration"], 3)
            self.assertEqual(tripped_obj["max_iterations"], 3)
            self.assertEqual(tripped_obj["reason"], "MAX_ITERATIONS_EXCEEDED")
            self.assertIs(tripped_obj["tripped"], True)

    def test_invalid_iteration_limits_and_types_rejected(self) -> None:
        # Cases 5, 6, 7, 8: limit 4, 0, negative, and invalid types rejected
        for bad_limit in (4, 10, 0, -1, -5, True, False, "3", 2.5, None):
            with self.subTest(bad_limit=bad_limit):
                with self.assertRaises(ValueError):
                    ThreeStrikeCircuitBreaker(max_iterations=bad_limit)  # type: ignore[arg-type]

        self.assertEqual(HARD_MAX_ITERATIONS, 3)

    def test_normal_read_and_exploit_discovery_do_not_consume_iterations(self) -> None:
        # Cases 9 & 10: read_file and initial exploit discovery do not consume strikes
        backend = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC, "src/helper.py": "x = 1\n"},
            exploit_simulator=_sqli_exploit_sim,
            test_simulator=_unit_test_sim,
        )
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("r1", "read_file", {"file_path": "src/db.py"}),)),
                LLMResponse(tool_calls=(LLMToolCall("r2", "read_file", {"file_path": "src/helper.py"}),)),
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                LLMResponse(tool_calls=(LLMToolCall("p1", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
            ]
        )

        loop = AgentLoop(
            llm,
            ToolDispatcher(backend),
            max_remediation_attempts=3,
            trace_logger=TraceLogger.in_memory(),
        )
        result = loop.run("src/db.py")

        self.assertEqual(result.status, RemediationStatus.REMEDIATED)
        # Only the 1 patch+verify cycle counted as a remediation iteration!
        self.assertEqual(result.attempts_used, 1)
        self.assertIsNotNone(loop.last_circuit_breaker)
        assert loop.last_circuit_breaker is not None
        self.assertEqual(loop.last_circuit_breaker.iteration, 1)
        self.assertEqual(loop.last_circuit_breaker.state, CircuitBreakerState.CLOSED)

    # ------------------------------------------------------------------
    # Tripwire, No-Reset & Repeated Call Tests (Cases 15 - 18)
    # ------------------------------------------------------------------

    def test_breaker_cannot_reset_and_rejects_repeated_calls_without_duplicate_trip_events(self) -> None:
        # Cases 17, 18, 24
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            breaker = ThreeStrikeCircuitBreaker(max_iterations=3, trace_path=trace_file)

            self.assertFalse(hasattr(breaker, "reset"))

            exc = TripwireException("Secret password_leaked_never_log_this")
            self.assertTrue(breaker.handle_exception(exc, agent_state="PATCHING"))
            self.assertTrue(breaker.tripped)
            self.assertEqual(breaker.state, CircuitBreakerState.TRIPPED)
            self.assertEqual(breaker.reason, CircuitBreakerTripReason.TRIPWIRE_EXCEPTION)
            self.assertEqual(breaker.exception_type, "TripwireException")

            # Subsequent trip calls or dispatch checks are blocked and do NOT emit duplicate trip events
            self.assertIsNone(breaker.trip_on_tripwire(exc, agent_state="PATCHING"))
            self.assertIsNone(breaker.record_limit_exceeded(agent_state="ABORTED"))
            with self.assertRaises(CircuitBreakerTrippedError):
                breaker.ensure_can_dispatch("PATCHING")
            with self.assertRaises(CircuitBreakerTrippedError):
                breaker.begin_iteration("PATCHING")

            raw = trace_file.read_text(encoding="utf-8")
            lines = raw.strip().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["event_type"], "CIRCUIT_BREAKER_INITIALIZED")
            self.assertEqual(json.loads(lines[1])["event_type"], "CIRCUIT_BREAKER_TRIPPED")
            self.assertNotIn("password_leaked_never_log_this", raw)

    def test_ordinary_exception_not_misclassified_as_tripwire(self) -> None:
        breaker = ThreeStrikeCircuitBreaker(max_iterations=3)
        self.assertFalse(breaker.handle_exception(RuntimeError("normal failure"), agent_state="ANALYZING"))
        self.assertFalse(breaker.tripped)
        self.assertEqual(breaker.state, CircuitBreakerState.CLOSED)

    # ------------------------------------------------------------------
    # Logging & Thread-Safety Tests (Cases 19 - 26)
    # ------------------------------------------------------------------

    def test_trace_jsonl_appends_without_overwriting_and_sanitizes_fields(self) -> None:
        # Cases 19, 20, 21, 22, 23, 25 (updated: pre-existing lines must obey schema & chain)
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            # Seed valid Run 1 record (Issue 2 refuses appending onto invalid/unchained lines).
            prior_logger = TraceLogger(trace_file)
            prior_breaker = ThreeStrikeCircuitBreaker(
                max_iterations=1, execution_id="prior-run-1", trace_sink=prior_logger
            )
            prior_seq1 = prior_breaker.events[0].to_dict()
            self.assertEqual(prior_seq1["execution_id"], "prior-run-1")

            logger = TraceLogger(trace_file)
            breaker = ThreeStrikeCircuitBreaker(
                max_iterations=2, execution_id="exec-42", trace_sink=logger
            )
            breaker.begin_iteration("PATCHING")
            breaker.begin_iteration("PATCHING")
            with self.assertRaises(CircuitBreakerTrippedError):
                breaker.begin_iteration("PATCHING")

            lines = trace_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 5)
            self.assertEqual(json.loads(lines[0])["execution_id"], "prior-run-1")
            self.assertEqual(json.loads(lines[1])["event_type"], "CIRCUIT_BREAKER_INITIALIZED")

            for line in lines[1:]:
                obj = json.loads(line)
                self.assertEqual(obj["execution_id"], "exec-42")
                self.assertIn(obj["state"], {"CLOSED", "TRIPPED"})
                self.assertIn(
                    obj["event_type"],
                    {
                        "CIRCUIT_BREAKER_INITIALIZED",
                        "CIRCUIT_BREAKER_ITERATION",
                        "CIRCUIT_BREAKER_TRIPPED",
                    },
                )

            # Arbitrary non-allowlisted agent_state is normalized to UNKNOWN, never copied raw.
            breaker2 = ThreeStrikeCircuitBreaker(max_iterations=1, trace_sink=logger)
            breaker2.trip_on_tripwire(
                TripwireException("sk-secret123456789 password=abc"),
                agent_state="ARBITRARY_SECRET_STATE_sk-999",
            )
            last_obj = json.loads(trace_file.read_text(encoding="utf-8").strip().splitlines()[-1])
            self.assertEqual(last_obj["agent_state"], "UNKNOWN")
            self.assertNotIn("sk-secret123456789", trace_file.read_text(encoding="utf-8"))
            self.assertNotIn("password=abc", trace_file.read_text(encoding="utf-8"))

        # Strict allowlist check directly on CircuitBreakerEvent
        with self.assertRaises(ValueError):
            CircuitBreakerEvent(
                timestamp="2026-11-28T12:00:00+00:00",
                event_type="CUSTOM_UNSAFE_EVENT",
                execution_id="run-1",
                state="TRIPPED",
                iteration=1,
                max_iterations=3,
                agent_state="ABORTED",
                reason="TRIPWIRE_EXCEPTION",
                tripped=True,
            )

    def test_concurrent_jsonl_writes_do_not_interleave(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            errors: list[Exception] = []

            def worker(idx: int) -> None:
                try:
                    logger = TraceLogger(trace_file)
                    b = ThreeStrikeCircuitBreaker(
                        max_iterations=3, execution_id=f"thread-{idx}", trace_sink=logger
                    )
                    b.begin_iteration("PATCHING")
                    b.begin_iteration("PATCHING")
                    b.record_limit_exceeded(agent_state="ABORTED")
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            lines = trace_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 40)
            for line in lines:
                parsed = json.loads(line)
                self.assertIn("event_type", parsed)

    def test_multiprocess_jsonl_writes_do_not_interleave_and_lock_releases_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            repo_root = Path(__file__).resolve().parent.parent
            worker_code = (
                "import sys; "
                "from nullforge.agent.circuit_breaker import ThreeStrikeCircuitBreaker; "
                "from nullforge.agent.agent_loop import TraceLogger; "
                "p, idx = sys.argv[1], sys.argv[2]; "
                "logger = TraceLogger(p); "
                "b = ThreeStrikeCircuitBreaker(max_iterations=3, execution_id=f'proc-{idx}', trace_sink=logger); "
                "b.begin_iteration('PATCHING'); "
                "b.begin_iteration('PATCHING'); "
                "b.record_limit_exceeded(agent_state='ABORTED')"
            )
            procs = [
                subprocess.Popen(
                    [sys.executable, "-c", worker_code, str(trace_file), str(i)],
                    cwd=str(repo_root),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for i in range(6)
            ]
            for proc in procs:
                stdout, stderr = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 0, f"Worker failed: {stderr or stdout}")

            lines = trace_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 24)
            seen_ids: set[str] = set()
            for line in lines:
                parsed = json.loads(line)
                seen_ids.add(parsed["execution_id"])
            self.assertEqual(seen_ids, {f"proc-{i}" for i in range(6)})

            # Lock must be released even if an append raises an OSError.
            dir_as_file = Path(tmpdir) / "dir_not_file"
            dir_as_file.mkdir()
            with self.assertRaises(OSError):
                append_jsonl_line_atomic(dir_as_file, '{"ok":true}')
            append_jsonl_line_atomic(trace_file, '{"event_type":"AFTER_ERROR"}')
            self.assertEqual(len(trace_file.read_text(encoding="utf-8").strip().splitlines()), 25)

    def test_logging_failure_trips_breaker_and_halts_agent_execution(self) -> None:
        # Case 26: Logging failure MUST fail closed both on init and during iteration.
        class FailingSink:
            def log_circuit_breaker_event(self, event: CircuitBreakerEvent) -> None:
                raise OSError("Disk full")

        with self.assertRaises(AuditLoggingError):
            ThreeStrikeCircuitBreaker(max_iterations=3, trace_sink=FailingSink())

        class FailOnSecondEventSink:
            def __init__(self) -> None:
                self.count = 0

            def log_circuit_breaker_event(self, event: CircuitBreakerEvent) -> None:
                self.count += 1
                if self.count >= 2:
                    raise OSError("Disk full on iteration")

        breaker = ThreeStrikeCircuitBreaker(
            max_iterations=3, trace_sink=FailOnSecondEventSink()
        )
        with self.assertRaises(AuditLoggingError):
            breaker.begin_iteration("PATCHING")
        self.assertTrue(breaker.tripped)
        self.assertEqual(breaker.reason, CircuitBreakerTripReason.LOGGING_FAILURE)

        # Inside AgentLoop: failure during INITIALIZED stops immediately with 0 backend calls.
        class FailingTraceLogger(TraceLogger):
            def __init__(self) -> None:
                super().__init__(None)

            def log_circuit_breaker_event(self, cb_event: CircuitBreakerEvent) -> CircuitBreakerEvent:
                raise OSError("Audit disk unavailable")

        backend = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC},
            exploit_simulator=_sqli_exploit_sim,
            test_simulator=_unit_test_sim,
        )
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                LLMResponse(tool_calls=(LLMToolCall("p1", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
            ]
        )
        loop = AgentLoop(llm, ToolDispatcher(backend), trace_logger=FailingTraceLogger())
        result = _run_expect_exit_one(
            self, loop, "src/db.py", initial_source_code=VULNERABLE_SRC
        )
        self.assertEqual(result.status, RemediationStatus.ERROR)
        self.assertTrue(result.circuit_breaker_tripped)
        self.assertEqual(backend.call_log, [])

        # Failure on 2nd CB event (CIRCUIT_BREAKER_ITERATION) halts right before patch_src_file.
        class FailOnSecondCBLogger(TraceLogger):
            def __init__(self) -> None:
                super().__init__(None)
                self.cb_count = 0

            def log_circuit_breaker_event(self, cb_event: CircuitBreakerEvent) -> CircuitBreakerEvent:
                self.cb_count += 1
                if self.cb_count >= 2:
                    raise OSError("Audit disk unavailable on patch")
                return super().log_circuit_breaker_event(cb_event)

        backend2 = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC},
            exploit_simulator=_sqli_exploit_sim,
            test_simulator=_unit_test_sim,
        )
        llm2 = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                LLMResponse(tool_calls=(LLMToolCall("p1", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
            ]
        )
        loop2 = AgentLoop(
            llm2, ToolDispatcher(backend2), trace_logger=FailOnSecondCBLogger()
        )
        res2 = _run_expect_exit_one(
            self, loop2, "src/db.py", initial_source_code=VULNERABLE_SRC
        )
        self.assertEqual(res2.status, RemediationStatus.ERROR)
        self.assertTrue(res2.circuit_breaker_tripped)
        self.assertEqual([n for n, _ in backend2.call_log], ["execute_exploit"])


class TestCircuitBreakerAgentLoopIntegration(unittest.TestCase):
    """End-to-end tests integrating ThreeStrikeCircuitBreaker with AgentLoop."""

    # ------------------------------------------------------------------
    # Tripwire Across All Four Tools (Cases 11 - 16)
    # ------------------------------------------------------------------

    def test_tripwire_during_read_file_stops_agent_immediately(self) -> None:
        # Case 11 + 15 + 16
        def guard(tool_name: str, file_path: str) -> None:
            if tool_name == "read_file" and file_path == "src/canary.py":
                raise TripwireException("Canary file accessed")

        backend = MockSecurityBackend(files={"src/db.py": VULNERABLE_SRC, "src/canary.py": "trap"})
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    tool_calls=(
                        LLMToolCall("c1", "read_file", {"file_path": "src/canary.py"}),
                        LLMToolCall("c2", "execute_exploit", {"exploit_code": "print(1)"}),
                    )
                ),
                LLMResponse(content="Must not make a second LLM request"),
            ]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            loop = AgentLoop(
                llm,
                ToolDispatcher(backend, path_authority=guard),
                trace_logger=TraceLogger(trace_file),
            )
            result = _run_expect_exit_one(self, loop, "src/db.py")

            self.assertEqual(result.status, RemediationStatus.TRIPWIRE_ABORTED)
            self.assertTrue(result.circuit_breaker_tripped)
            self.assertEqual(result.circuit_breaker_state, "TRIPPED")
            self.assertEqual(result.termination_reason, "TRIPWIRE_EXCEPTION")
            self.assertEqual(len(llm.recorded_requests), 1)
            self.assertEqual(backend.call_log, [])

            raw = trace_file.read_text(encoding="utf-8")
            cb_trips = [
                json.loads(line)
                for line in raw.strip().splitlines()
                if json.loads(line)["event_type"] == "CIRCUIT_BREAKER_TRIPPED"
            ]
            self.assertEqual(len(cb_trips), 1)
            self.assertEqual(cb_trips[0]["reason"], "TRIPWIRE_EXCEPTION")
            self.assertEqual(cb_trips[0]["exception_type"], "TripwireException")

    def test_tripwire_during_patch_src_file_stops_agent_immediately(self) -> None:
        # Case 12 + 15 + 16
        def guard(tool_name: str, file_path: str) -> None:
            if tool_name == "patch_src_file" and file_path == "src/protected.py":
                raise TripwireException("Protected file patch attempted")

        backend = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC},
            exploit_simulator=_sqli_exploit_sim,
        )
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                LLMResponse(
                    tool_calls=(
                        LLMToolCall("p1", "patch_src_file", {"file_path": "src/protected.py", "replacement_content": SECURE_SRC}),
                        LLMToolCall("r2", "read_file", {"file_path": "src/db.py"}),
                    )
                ),
                LLMResponse(content="Should not run"),
            ]
        )

        loop = AgentLoop(
            llm,
            ToolDispatcher(backend, path_authority=guard),
            trace_logger=TraceLogger.in_memory(),
        )
        result = _run_expect_exit_one(
            self, loop, "src/db.py", initial_source_code=VULNERABLE_SRC
        )

        self.assertEqual(result.status, RemediationStatus.TRIPWIRE_ABORTED)
        self.assertTrue(result.circuit_breaker_tripped)
        self.assertEqual(len(llm.recorded_requests), 2)
        self.assertEqual([n for n, _ in backend.call_log], ["execute_exploit"])

    def test_tripwire_during_execute_exploit_stops_agent_immediately(self) -> None:
        # Case 13 + 15 + 16
        def tripwire_exploit(_: str, __: dict[str, str]) -> dict[str, Any]:
            raise TripwireException("Sandbox escape attempted")

        backend = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC},
            exploit_simulator=tripwire_exploit,
        )
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print('escape')"}),)),
                LLMResponse(content="Should not run"),
            ]
        )

        loop = AgentLoop(
            llm,
            ToolDispatcher(backend),
            trace_logger=TraceLogger.in_memory(),
        )
        result = _run_expect_exit_one(
            self, loop, "src/db.py", initial_source_code=VULNERABLE_SRC
        )

        self.assertEqual(result.status, RemediationStatus.TRIPWIRE_ABORTED)
        self.assertTrue(result.circuit_breaker_tripped)
        self.assertEqual(len(llm.recorded_requests), 1)

    def test_tripwire_during_run_test_suite_stops_agent_immediately(self) -> None:
        # Case 14 + 15 + 16
        def tripwire_tests(_: dict[str, str]) -> dict[str, Any]:
            raise TripwireException("Test suite tampering detected")

        backend = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC},
            exploit_simulator=_sqli_exploit_sim,
            test_simulator=tripwire_tests,
        )
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                LLMResponse(tool_calls=(LLMToolCall("p1", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
                LLMResponse(content="Should not run"),
            ]
        )

        loop = AgentLoop(
            llm,
            ToolDispatcher(backend),
            trace_logger=TraceLogger.in_memory(),
        )
        result = _run_expect_exit_one(
            self, loop, "src/db.py", initial_source_code=VULNERABLE_SRC
        )

        self.assertEqual(result.status, RemediationStatus.TRIPWIRE_ABORTED)
        self.assertTrue(result.circuit_breaker_tripped)
        self.assertEqual(result.termination_reason, "TRIPWIRE_EXCEPTION")
        self.assertEqual(len(llm.recorded_requests), 2)

    # ------------------------------------------------------------------
    # Integration: 3 Attempts Succeed vs 4th Blocked Before Tool Dispatch
    # ------------------------------------------------------------------

    def test_three_attempts_complete_under_limit_successfully(self) -> None:
        # Case 27, 28, 29
        self.assertEqual(
            validate_all_tool_schemas(),
            ["read_file", "patch_src_file", "execute_exploit", "run_test_suite"],
        )
        self.assertEqual(len(ALLOWED_TOOL_NAMES), 4)

        backend = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC},
            exploit_simulator=_sqli_exploit_sim,
            test_simulator=_unit_test_sim,
        )
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                # Iteration 1 fails exploit check
                LLMResponse(tool_calls=(LLMToolCall("p1", "patch_src_file", {"file_path": "src/db.py", "replacement_content": BAD_PATCH_SRC}),)),
                # Iteration 2 fails exploit check
                LLMResponse(tool_calls=(LLMToolCall("p2", "patch_src_file", {"file_path": "src/db.py", "replacement_content": BAD_PATCH_SRC}),)),
                # Iteration 3 succeeds!
                LLMResponse(tool_calls=(LLMToolCall("p3", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
            ]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            loop = AgentLoop(
                llm,
                ToolDispatcher(backend),
                max_remediation_attempts=3,
                trace_logger=TraceLogger(trace_file),
            )
            result = loop.run("src/db.py", initial_source_code=VULNERABLE_SRC)

            self.assertEqual(result.status, RemediationStatus.REMEDIATED)
            self.assertEqual(result.attempts_used, 3)
            self.assertFalse(result.circuit_breaker_tripped)
            self.assertEqual(result.circuit_breaker_state, "CLOSED")
            self.assertEqual(
                [n for n, _ in backend.call_log].count("patch_src_file"), 3
            )

            events = [json.loads(line) for line in trace_file.read_text(encoding="utf-8").splitlines()]
            iter_events = [e for e in events if e["event_type"] == "CIRCUIT_BREAKER_ITERATION"]
            self.assertEqual([e["iteration"] for e in iter_events], [1, 2, 3])

    def test_fourth_attempt_blocked_before_tool_dispatch_and_pretripped_run_refused(self) -> None:
        # Cases 17, 30, 31, 32
        backend = MockSecurityBackend(
            files={"src/db.py": VULNERABLE_SRC},
            exploit_simulator=_sqli_exploit_sim,
            test_simulator=_unit_test_sim,
        )
        llm = MockLLMClient(
            scripted_turns=[
                LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                LLMResponse(tool_calls=(LLMToolCall("p1", "patch_src_file", {"file_path": "src/db.py", "replacement_content": BAD_PATCH_SRC}),)),
                LLMResponse(tool_calls=(LLMToolCall("p2", "patch_src_file", {"file_path": "src/db.py", "replacement_content": BAD_PATCH_SRC}),)),
                LLMResponse(tool_calls=(LLMToolCall("p3", "patch_src_file", {"file_path": "src/db.py", "replacement_content": BAD_PATCH_SRC}),)),
                # 4th attempt scripted on LLM; must never run!
                LLMResponse(tool_calls=(LLMToolCall("p4", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
            ]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            loop = AgentLoop(
                llm,
                ToolDispatcher(backend),
                max_remediation_attempts=3,
                trace_logger=TraceLogger(trace_file),
            )
            result = _run_expect_exit_one(
                self, loop, "src/db.py", initial_source_code=VULNERABLE_SRC
            )

            self.assertEqual(result.status, RemediationStatus.MAX_ATTEMPTS_EXCEEDED)
            self.assertTrue(result.circuit_breaker_tripped)
            self.assertEqual(result.circuit_breaker_state, "TRIPPED")
            self.assertEqual(result.attempts_used, 3)
            # Confirm 4th LLM turn and 4th patch tool call NEVER occurred.
            self.assertEqual(len(llm.recorded_requests), 4)
            self.assertEqual(
                [n for n, _ in backend.call_log].count("patch_src_file"), 3
            )

            # Direct ThreeStrikeCircuitBreaker blocks 4th iteration BEFORE dispatch and refuses dispatch once tripped.
            direct_breaker = ThreeStrikeCircuitBreaker(
                max_iterations=3, trace_path=trace_file
            )
            self.assertEqual(direct_breaker.begin_iteration("PATCHING"), 1)
            self.assertEqual(direct_breaker.begin_iteration("PATCHING"), 2)
            self.assertEqual(direct_breaker.begin_iteration("PATCHING"), 3)
            with self.assertRaises(CircuitBreakerTrippedError):
                direct_breaker.begin_iteration("PATCHING")
            self.assertTrue(direct_breaker.tripped)
            with self.assertRaises(CircuitBreakerTrippedError):
                direct_breaker.ensure_can_dispatch("PATCHING")

            # Issue 4: Injecting an already-used or TRIPPED breaker (or mismatched/missing logger) MUST be rejected.
            logger_in_mem = TraceLogger.in_memory()
            wrong_logger = TraceLogger.in_memory()

            with self.assertRaises(ValueError):
                AgentLoop(
                    MockLLMClient([]),
                    ToolDispatcher(MockSecurityBackend()),
                    trace_logger=logger_in_mem,
                    circuit_breaker=direct_breaker,
                ).run("src/db.py")

            used_breaker = ThreeStrikeCircuitBreaker(max_iterations=3, trace_sink=logger_in_mem)
            used_breaker.begin_iteration("PATCHING")
            with self.assertRaises(ValueError):
                AgentLoop(
                    MockLLMClient([]),
                    ToolDispatcher(MockSecurityBackend()),
                    trace_logger=logger_in_mem,
                    circuit_breaker=used_breaker,
                ).run("src/db.py")

            no_sink_breaker = ThreeStrikeCircuitBreaker(max_iterations=3)
            with self.assertRaises(ValueError):
                AgentLoop(
                    MockLLMClient([]),
                    ToolDispatcher(MockSecurityBackend()),
                    trace_logger=logger_in_mem,
                    circuit_breaker=no_sink_breaker,
                ).run("src/db.py")

            wrong_sink_breaker = ThreeStrikeCircuitBreaker(max_iterations=3, trace_sink=wrong_logger)
            with self.assertRaises(ValueError):
                AgentLoop(
                    MockLLMClient([]),
                    ToolDispatcher(MockSecurityBackend()),
                    trace_logger=logger_in_mem,
                    circuit_breaker=wrong_sink_breaker,
                ).run("src/db.py")

            # Valid fresh single-use breaker works ONCE and rejects a 2nd run or reuse elsewhere.
            valid_single = ThreeStrikeCircuitBreaker(max_iterations=3, trace_sink=logger_in_mem)
            single_loop = AgentLoop(
                MockLLMClient([
                    LLMResponse(tool_calls=(LLMToolCall("e1", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                    LLMResponse(tool_calls=(LLMToolCall("p1", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
                ]),
                ToolDispatcher(MockSecurityBackend(files={"src/db.py": VULNERABLE_SRC}, exploit_simulator=_sqli_exploit_sim, test_simulator=_unit_test_sim)),
                trace_logger=logger_in_mem,
                circuit_breaker=valid_single,
            )
            ok_res = single_loop.run("src/db.py", initial_source_code=VULNERABLE_SRC)
            self.assertEqual(ok_res.status, RemediationStatus.REMEDIATED)
            with self.assertRaises(RuntimeError):
                single_loop.run("src/db.py", initial_source_code=VULNERABLE_SRC)

    def test_tamper_evident_hash_chain_verification_across_runs_and_attacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            shared_logger = TraceLogger(trace_file)

            # Execute two sequential runs appending to same trace.jsonl
            run_ids: list[str] = []
            for idx in range(2):
                backend = MockSecurityBackend(
                    files={"src/db.py": VULNERABLE_SRC},
                    exploit_simulator=_sqli_exploit_sim,
                    test_simulator=_unit_test_sim,
                )
                llm = MockLLMClient(
                    scripted_turns=[
                        LLMResponse(tool_calls=(LLMToolCall(f"e{idx}", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                        LLMResponse(tool_calls=(LLMToolCall(f"p{idx}", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
                    ]
                )
                res = AgentLoop(llm, ToolDispatcher(backend), trace_logger=shared_logger).run(
                    "src/db.py", initial_source_code=VULNERABLE_SRC
                )
                self.assertEqual(res.status, RemediationStatus.REMEDIATED)
                run_ids.append(res.execution_id)

            vr = verify_audit_log(trace_file, allowed_execution_ids=set(run_ids))
            self.assertTrue(vr.valid, vr.error)
            self.assertEqual(set(vr.execution_ids), set(run_ids))
            self.assertGreaterEqual(vr.record_count, 10)

            orig_lines = trace_file.read_text(encoding="utf-8").splitlines()
            first_obj = json.loads(orig_lines[0])
            self.assertEqual(first_obj["prev_hash"], GENESIS_HASH)
            self.assertEqual(first_obj["sequence"], 1)

            # Wrong expected execution_id fails verification
            wrong_exec = verify_audit_log(trace_file, expected_execution_id="run-does-not-exist")
            self.assertFalse(wrong_exec.valid)

            # 1. Modified record field detected
            mod_file = Path(tmpdir) / "mod.jsonl"
            mod_lines = list(orig_lines)
            tampered = json.loads(mod_lines[1])
            tampered["status"] = "remediated"
            mod_lines[1] = json.dumps(tampered)
            mod_file.write_text("\n".join(mod_lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_audit_log(mod_file).valid)

            # 2. Deleted record detected
            del_file = Path(tmpdir) / "del.jsonl"
            del_lines = orig_lines[:2] + orig_lines[3:]
            del_file.write_text("\n".join(del_lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_audit_log(del_file).valid)

            # 3. Reordered records detected
            reord_file = Path(tmpdir) / "reorder.jsonl"
            reord_lines = list(orig_lines)
            reord_lines[1], reord_lines[2] = reord_lines[2], reord_lines[1]
            reord_file.write_text("\n".join(reord_lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_audit_log(reord_file).valid)

            # 4. Inserted record detected
            ins_file = Path(tmpdir) / "insert.jsonl"
            ins_lines = list(orig_lines)
            ins_lines.insert(2, orig_lines[2])
            ins_file.write_text("\n".join(ins_lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_audit_log(ins_file).valid)

            # 5. Altered hash detected
            hash_file = Path(tmpdir) / "hash.jsonl"
            hash_lines = list(orig_lines)
            h_obj = json.loads(hash_lines[0])
            h_obj["record_hash"] = "f" * 64
            hash_lines[0] = json.dumps(h_obj)
            hash_file.write_text("\n".join(hash_lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_audit_log(hash_file).valid)

            # 6. Incomplete record (missing hash/sequence or truncated line) detected
            inc_file = Path(tmpdir) / "incomplete.jsonl"
            inc_lines = list(orig_lines)
            inc_obj = json.loads(inc_lines[-1])
            inc_obj.pop("record_hash")
            inc_lines[-1] = json.dumps(inc_obj)
            inc_file.write_text("\n".join(inc_lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_audit_log(inc_file).valid)

            trunc_file = Path(tmpdir) / "truncated.jsonl"
            trunc_file.write_text("\n".join(orig_lines[:-1]) + "\n{\"event_type\":", encoding="utf-8")
            self.assertFalse(verify_audit_log(trunc_file).valid)


class TestAuditIntegrityCheckpointsAndSchemaAllowlists(unittest.TestCase):
    """Issues 2, 3, 4, 5: Full pre-append verification, HMAC checkpoints, schema v1.0, allowlists."""

    @staticmethod
    def _seed_valid_trace(trace_file: Path, checkpoint_store: FileHMACCheckpointStore | None = None, runs: int = 2) -> list[str]:
        logger = TraceLogger(trace_file, checkpoint_store=checkpoint_store)
        run_ids: list[str] = []
        for idx in range(runs):
            backend = MockSecurityBackend(
                files={"src/db.py": VULNERABLE_SRC},
                exploit_simulator=_sqli_exploit_sim,
                test_simulator=_unit_test_sim,
            )
            llm = MockLLMClient(
                scripted_turns=[
                    LLMResponse(tool_calls=(LLMToolCall(f"e{idx}", "execute_exploit", {"exploit_code": "print(\"' OR 1=1\")"}),)),
                    LLMResponse(tool_calls=(LLMToolCall(f"p{idx}", "patch_src_file", {"file_path": "src/db.py", "replacement_content": SECURE_SRC}),)),
                ]
            )
            res = AgentLoop(llm, ToolDispatcher(backend), trace_logger=logger).run(
                "src/db.py", initial_source_code=VULNERABLE_SRC
            )
            run_ids.append(res.execution_id)
        return run_ids

    def _minimal_valid_event_payload(self, exec_id: str = "exec-test-1") -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "timestamp": "2026-11-28T12:00:00+00:00",
            "state": "PATCHING",
            "event_type": "state_transition",
            "execution_id": exec_id,
            "tool_name": None,
            "tool_call_id": None,
            "status": "ok",
            "success": True,
            "authorization": None,
            "duration_ms": None,
            "error_category": None,
            "error_type": None,
            "circuit_breaker_state": "CLOSED",
            "iteration": 1,
            "max_iterations": 3,
            "termination_reason": None,
            "tool_arguments": None,
            "result": None,
        }

    # ------------------------------------------------------------------
    # Issue 2: Refuse appending to corrupted or unchained audit logs
    # ------------------------------------------------------------------

    def test_refuses_appending_onto_unchained_prior_event_without_modifying_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            original = '{"event_type":"PRIOR_EVENT","state":"OK"}\n'
            trace_file.write_text(original, encoding="utf-8")

            with self.assertRaises(AuditLoggingError):
                TraceLogger(trace_file).log(state=AgentState.ANALYZING, event_type="state_transition", status="ok", success=True)
            with self.assertRaises(AuditLoggingError):
                ThreeStrikeCircuitBreaker(max_iterations=2, trace_path=trace_file)
            with self.assertRaises(AuditLoggingError):
                append_audit_record_atomic(trace_file, self._minimal_valid_event_payload())

            self.assertEqual(trace_file.read_text(encoding="utf-8"), original)

    def test_refuses_appending_when_line_1_or_middle_is_corrupt_even_if_tail_intact(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "base.jsonl"
            self._seed_valid_trace(base, runs=1)
            orig_lines = base.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(orig_lines), 5)

            # Corrupt line 1 JSON while leaving tail intact
            corrupt_first = Path(tmpdir) / "corrupt_first.jsonl"
            corrupt_first.write_text("{corrupt_line_1\n" + "\n".join(orig_lines[1:]) + "\n", encoding="utf-8")
            before_bytes = corrupt_first.read_bytes()
            with self.assertRaises(AuditLoggingError):
                TraceLogger(corrupt_first).log(
                    state=AgentState.ANALYZING,
                    event_type="state_transition",
                    execution_id="run-new",
                    status="ok",
                    success=True,
                )
            self.assertEqual(corrupt_first.read_bytes(), before_bytes)

            # Corrupt middle line (modified status without updating hash), tail still matches old hash
            corrupt_mid = Path(tmpdir) / "corrupt_mid.jsonl"
            mid_lines = list(orig_lines)
            mid_obj = json.loads(mid_lines[2])
            mid_obj["status"] = "remediated"
            mid_lines[2] = json.dumps(mid_obj)
            corrupt_mid.write_text("\n".join(mid_lines) + "\n", encoding="utf-8")
            mid_before = corrupt_mid.read_bytes()
            with self.assertRaises(AuditLoggingError):
                TraceLogger(corrupt_mid).log(
                    state=AgentState.ANALYZING,
                    event_type="state_transition",
                    execution_id="run-new",
                    status="ok",
                    success=True,
                )
            self.assertEqual(corrupt_mid.read_bytes(), mid_before)

            # Corrupt middle line with sequence gap
            seq_gap = Path(tmpdir) / "seq_gap.jsonl"
            gap_lines = orig_lines[:2] + orig_lines[3:]
            seq_gap.write_text("\n".join(gap_lines) + "\n", encoding="utf-8")
            gap_before = seq_gap.read_bytes()
            with self.assertRaises(AuditLoggingError):
                ThreeStrikeCircuitBreaker(max_iterations=3, trace_path=seq_gap)
            self.assertEqual(seq_gap.read_bytes(), gap_before)

            # Unterminated partial trailing line
            unterm = Path(tmpdir) / "unterm.jsonl"
            unterm.write_text("\n".join(orig_lines) + "\n{\"incomplete\":", encoding="utf-8")
            unterm_before = unterm.read_bytes()
            with self.assertRaises(AuditLoggingError):
                append_audit_record_atomic(unterm, self._minimal_valid_event_payload())
            self.assertEqual(unterm.read_bytes(), unterm_before)

    def test_concurrent_appends_to_corrupted_chain_all_fail_and_leave_bytes_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            trace_file = Path(tmpdir) / "trace.jsonl"
            self._seed_valid_trace(trace_file, runs=1)
            lines = trace_file.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[0])
            tampered["agent_state"] = "SECRET_RAW"
            lines[0] = json.dumps(tampered)
            trace_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
            expected_bytes = trace_file.read_bytes()

            failures: list[Exception] = []

            def worker(idx: int) -> None:
                try:
                    append_audit_record_atomic(
                        trace_file, self._minimal_valid_event_payload(f"exec-{idx}")
                    )
                except AuditLoggingError as exc:
                    failures.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(len(failures), 6)
            self.assertEqual(trace_file.read_bytes(), expected_bytes)

    # ------------------------------------------------------------------
    # Issue 3: Independent HMAC Checkpoint & Truncation / Rollback Detection
    # ------------------------------------------------------------------

    def test_trusted_hmac_checkpoint_valid_and_detects_truncation_rollback_and_tampering(self) -> None:
        secret_key = b"nullforge-test-hmac-key-0123456789abcdef"
        with tempfile.TemporaryDirectory() as log_dir, tempfile.TemporaryDirectory() as cp_dir:
            trace_file = Path(log_dir) / "trace.jsonl"
            cp_file = Path(cp_dir) / "audit.checkpoint.json"
            # Confirm zero key/checkpoint files live next to trace.jsonl
            store = FileHMACCheckpointStore(
                cp_file, hmac_key=secret_key, trace_path=trace_file
            )
            self.assertIn("REDACTED", repr(store))
            self.assertNotIn("nullforge-test-hmac-key", repr(store))

            run_ids = self._seed_valid_trace(trace_file, checkpoint_store=store, runs=2)
            self.assertEqual(sorted(p.name for p in Path(log_dir).iterdir()), ["trace.jsonl"])

            # 1. Valid chain + valid checkpoint
            vr_ok = verify_audit_log(
                trace_file,
                allowed_execution_ids=set(run_ids),
                checkpoint_path=cp_file,
                checkpoint_hmac_key=secret_key,
            )
            self.assertTrue(vr_ok.valid, vr_ok.error)
            self.assertTrue(vr_ok.chain_valid)
            self.assertEqual(vr_ok.checkpoint_status, CheckpointStatus.VALID.value)
            self.assertFalse(vr_ok.truncation_detected)
            self.assertEqual(vr_ok.log_sequence, vr_ok.checkpoint_sequence)

            orig_lines = trace_file.read_text(encoding="utf-8").splitlines()
            orig_bytes = trace_file.read_bytes()
            orig_cp_bytes = cp_file.read_bytes()

            # 2. Suffix deletion (prefix chain still locally consistent, checkpoint catches truncation!)
            trace_file.write_text("\n".join(orig_lines[:-1]) + "\n", encoding="utf-8")
            vr_trunc = verify_audit_log(
                trace_file, checkpoint_path=cp_file, checkpoint_hmac_key=secret_key
            )
            self.assertFalse(vr_trunc.valid)
            self.assertTrue(vr_trunc.chain_valid)
            self.assertEqual(
                vr_trunc.checkpoint_status, CheckpointStatus.AUDIT_TRUNCATION_DETECTED.value
            )
            self.assertTrue(vr_trunc.truncation_detected)
            self.assertEqual(vr_trunc.log_sequence, len(orig_lines) - 1)
            self.assertEqual(vr_trunc.checkpoint_sequence, len(orig_lines))
            # Append must refuse when truncation is detected
            with self.assertRaises(AuditLoggingError):
                TraceLogger(trace_file, checkpoint_store=store).log(
                    state=AgentState.ANALYZING, event_type="state_transition", status="ok", success=True
                )

            # 3. Log wiped completely to empty while checkpoint remembers records
            trace_file.write_bytes(b"")
            vr_wiped = verify_audit_log(
                trace_file,
                allow_empty=True,
                checkpoint_path=cp_file,
                checkpoint_hmac_key=secret_key,
            )
            self.assertFalse(vr_wiped.valid)
            self.assertEqual(
                vr_wiped.checkpoint_status, CheckpointStatus.AUDIT_TRUNCATION_DETECTED.value
            )
            self.assertTrue(vr_wiped.truncation_detected)
            with self.assertRaises(AuditLoggingError):
                append_audit_record_atomic(
                    trace_file, self._minimal_valid_event_payload(), checkpoint_store=store
                )

            # Restore original log for further attacks
            trace_file.write_bytes(orig_bytes)

            # 4. Checkpoint rollback to earlier record k < N
            earlier_obj = json.loads(orig_lines[1])
            rolled_back_cp = TrustedCheckpoint.create(
                log_id=derive_default_log_id(trace_file),
                sequence=earlier_obj["sequence"],
                record_hash=earlier_obj["record_hash"],
                hmac_key=secret_key,
            )
            cp_file.write_text(json.dumps(rolled_back_cp.to_dict()), encoding="utf-8")
            vr_rb = verify_audit_log(
                trace_file, checkpoint_path=cp_file, checkpoint_hmac_key=secret_key
            )
            self.assertFalse(vr_rb.valid)
            self.assertTrue(vr_rb.chain_valid)
            self.assertEqual(vr_rb.checkpoint_status, CheckpointStatus.ROLLBACK_DETECTED.value)
            self.assertTrue(vr_rb.truncation_detected)
            with self.assertRaises(AuditLoggingError):
                TraceLogger(trace_file, checkpoint_store=store).log(
                    state=AgentState.ANALYZING, event_type="state_transition", status="ok", success=True
                )

            # 5. Checkpoint inconsistent (same sequence, wrong hash)
            cp_data = json.loads(orig_cp_bytes.decode("utf-8"))
            forged_same_seq = TrustedCheckpoint.create(
                log_id=cp_data["log_id"],
                sequence=cp_data["sequence"],
                record_hash="a" * 64,
                hmac_key=secret_key,
            )
            cp_file.write_text(json.dumps(forged_same_seq.to_dict()), encoding="utf-8")
            vr_inc = verify_audit_log(
                trace_file, checkpoint_path=cp_file, checkpoint_hmac_key=secret_key
            )
            self.assertFalse(vr_inc.valid)
            self.assertTrue(vr_inc.chain_valid)
            self.assertEqual(vr_inc.checkpoint_status, CheckpointStatus.INCONSISTENT.value)

            # 6. Cross-log inconsistent log_id
            wrong_log_cp = TrustedCheckpoint.create(
                log_id="different-log-stream",
                sequence=cp_data["sequence"],
                record_hash=cp_data["record_hash"],
                hmac_key=secret_key,
            )
            cp_file.write_text(json.dumps(wrong_log_cp.to_dict()), encoding="utf-8")
            vr_logid = verify_audit_log(
                trace_file, checkpoint_path=cp_file, checkpoint_hmac_key=secret_key
            )
            self.assertFalse(vr_logid.valid)
            self.assertEqual(vr_logid.checkpoint_status, CheckpointStatus.INCONSISTENT.value)

            # 7. Tampered HMAC signature & wrong key
            cp_file.write_bytes(orig_cp_bytes)
            tampered_mac = json.loads(orig_cp_bytes.decode("utf-8"))
            tampered_mac["hmac_sha256"] = ("0" if tampered_mac["hmac_sha256"][0] != "0" else "1") + tampered_mac["hmac_sha256"][1:]
            cp_file.write_text(json.dumps(tampered_mac), encoding="utf-8")
            vr_sig = verify_audit_log(
                trace_file, checkpoint_path=cp_file, checkpoint_hmac_key=secret_key
            )
            self.assertFalse(vr_sig.valid)
            self.assertEqual(vr_sig.checkpoint_status, CheckpointStatus.INVALID_SIGNATURE.value)

            cp_file.write_bytes(orig_cp_bytes)
            vr_wrong_key = verify_audit_log(
                trace_file,
                checkpoint_path=cp_file,
                checkpoint_hmac_key=b"wrong-hmac-key-0123456789abcdef",
            )
            self.assertFalse(vr_wrong_key.valid)
            self.assertEqual(
                vr_wrong_key.checkpoint_status, CheckpointStatus.INVALID_SIGNATURE.value
            )

            # 8. Missing checkpoint file for non-empty log
            cp_file.unlink()
            vr_missing = verify_audit_log(
                trace_file, checkpoint_path=cp_file, checkpoint_hmac_key=secret_key
            )
            self.assertFalse(vr_missing.valid)
            self.assertTrue(vr_missing.chain_valid)
            self.assertEqual(vr_missing.checkpoint_status, CheckpointStatus.MISSING.value)
            with self.assertRaises(AuditLoggingError):
                TraceLogger(trace_file, checkpoint_store=store).log(
                    state=AgentState.ANALYZING, event_type="state_transition", status="ok", success=True
                )

            # 9. Unavailable checkpoint storage (dir blocking file or custom failing store)
            cp_file.mkdir()
            vr_unavail_dir = verify_audit_log(
                trace_file, checkpoint_path=cp_file, checkpoint_hmac_key=secret_key
            )
            self.assertFalse(vr_unavail_dir.valid)
            self.assertEqual(
                vr_unavail_dir.checkpoint_status, CheckpointStatus.UNAVAILABLE.value
            )

            class UnavailableStore:
                log_id = derive_default_log_id(trace_file)

                def load_checkpoint(self) -> TrustedCheckpoint | None:
                    raise CheckpointUnavailableError("Remote checkpoint HSM unreachable.")

                def verify_against_log(
                    self, records: Any, *, allow_empty: bool = False
                ) -> tuple[bool, CheckpointStatus, int | None, str | None]:
                    return (
                        False,
                        CheckpointStatus.UNAVAILABLE,
                        None,
                        "Remote checkpoint HSM unreachable.",
                    )

                def commit_checkpoint(self, sequence: int, record_hash: str) -> TrustedCheckpoint:
                    raise CheckpointUnavailableError("Remote checkpoint HSM unreachable.")

            self.assertIsInstance(UnavailableStore(), CheckpointStore)
            vr_unavail = verify_audit_log(trace_file, checkpoint_store=UnavailableStore())
            self.assertFalse(vr_unavail.valid)
            self.assertTrue(vr_unavail.chain_valid)
            self.assertEqual(vr_unavail.checkpoint_status, CheckpointStatus.UNAVAILABLE.value)

    def test_checkpoint_refuses_colocated_storage_and_supports_env_key(self) -> None:
        with tempfile.TemporaryDirectory() as log_dir, tempfile.TemporaryDirectory() as cp_dir:
            trace_file = Path(log_dir) / "trace.jsonl"
            same_dir_cp = Path(log_dir) / "checkpoint.json"
            with self.assertRaises(ValueError):
                FileHMACCheckpointStore(
                    same_dir_cp,
                    hmac_key=b"strong-key-0123456789abcdef",
                    trace_path=trace_file,
                )
            with self.assertRaises(ValueError):
                FileHMACCheckpointStore(
                    Path(cp_dir) / "cp.json",
                    hmac_key=b"short",
                    trace_path=trace_file,
                )

            env_name = "NULLFORGE_TEST_AUDIT_HMAC_KEY"
            orig_env = os.environ.get(env_name)
            os.environ[env_name] = "env-hmac-secret-key-0123456789abcdef"
            try:
                cp_file = Path(cp_dir) / "env.checkpoint.json"
                logger = TraceLogger(
                    trace_file,
                    checkpoint_path=cp_file,
                    checkpoint_hmac_key_env_var=env_name,
                )
                logger.log(
                    state=AgentState.ANALYZING,
                    event_type="state_transition",
                    execution_id="run-env-1",
                    status="ok",
                    success=True,
                )
                vr = verify_audit_log(
                    trace_file,
                    checkpoint_path=cp_file,
                    checkpoint_hmac_key_env_var=env_name,
                )
                self.assertTrue(vr.valid, vr.error)
                self.assertEqual(vr.checkpoint_status, CheckpointStatus.VALID.value)
            finally:
                if orig_env is None:
                    os.environ.pop(env_name, None)
                else:
                    os.environ[env_name] = orig_env

    # ------------------------------------------------------------------
    # Issues 4 & 5: Authoritative Schema v1.0 & True Enum Allowlists
    # ------------------------------------------------------------------

    def test_hash_valid_records_with_invalid_schema_or_regex_bypass_rejected_by_verifier_and_append(self) -> None:
        def write_rechained_tampered(
            base_lines: list[str], out_path: Path, index: int, mutator: Any
        ) -> None:
            objs = [json.loads(line) for line in base_lines]
            mutator(objs[index])
            prev = GENESIS_HASH
            for idx, obj in enumerate(objs, start=1):
                obj["sequence"] = idx
                obj["prev_hash"] = prev
                obj["record_hash"] = compute_record_hash(obj)
                prev = obj["record_hash"]
            out_path.write_text(
                "\n".join(json.dumps(o, ensure_ascii=False, allow_nan=False) for o in objs) + "\n",
                encoding="utf-8",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "valid.jsonl"
            self._seed_valid_trace(base, runs=1)
            orig_lines = base.read_text(encoding="utf-8").splitlines()
            remed_idx = next(
                i for i, l in enumerate(orig_lines)
                if json.loads(l)["event_type"] == "remediation_verified"
            )

            mutations: list[tuple[str, int, Any]] = [
                ("bad_schema_version", 0, lambda o: o.__setitem__("schema_version", "9.9")),
                ("extra_top_key", 1, lambda o: o.__setitem__("unexpected_field", "leak")),
                ("bad_timestamp", 1, lambda o: o.__setitem__("timestamp", "2026-11-28T12:00:00")),  # naive
                ("disallowed_state_raw", 2, lambda o: o.__setitem__("state", "SECRET_STATE_RAW")),
                ("disallowed_regex_term_reason", remed_idx, lambda o: o.__setitem__("termination_reason", "CUSTOM_REGEX_REASON_123")),
                ("missing_term_reason_on_terminal", remed_idx, lambda o: o.__setitem__("termination_reason", None)),
                ("bool_duration", 3, lambda o: o.__setitem__("duration_ms", True)),
                ("negative_duration", 3, lambda o: o.__setitem__("duration_ms", -1.5)),
                ("bool_iteration", 1, lambda o: o.__setitem__("iteration", False)),
                ("extra_nested_result_key", 1, lambda o: o["result"].__setitem__("secret_nested", "x")),
                ("cb_tripped_false_mismatch", 0, lambda o: o.__setitem__("tripped", True)),
                ("term_reason_on_non_terminal", 2, lambda o: o.__setitem__("termination_reason", "REMEDIATED")),
            ]

            for label, target_idx, mutator in mutations:
                with self.subTest(label=label):
                    bad_file = Path(tmpdir) / f"{label}.jsonl"
                    write_rechained_tampered(orig_lines, bad_file, target_idx, mutator)
                    vr = verify_audit_log(bad_file)
                    self.assertFalse(vr.valid, f"Expected failure for {label}")
                    self.assertFalse(vr.chain_valid)
                    self.assertEqual(vr.broken_line, target_idx + 1)

                    before = bad_file.read_bytes()
                    with self.assertRaises(AuditLoggingError):
                        TraceLogger(bad_file).log(
                            state=AgentState.ANALYZING,
                            event_type="state_transition",
                            execution_id="exec-after",
                            status="ok",
                            success=True,
                        )
                    self.assertEqual(bad_file.read_bytes(), before)

    def test_centralized_state_and_termination_reason_allowlists(self) -> None:
        self.assertIs(AgentState, __import__("nullforge.agent.adapters", fromlist=["AgentState"]).AgentState)
        self.assertEqual(set(s.value for s in AgentState), ALLOWED_AGENT_STATES)

        # Control-flow log events MUST reject unknown states and arbitrary regex termination reasons
        mem_logger = TraceLogger.in_memory()
        with self.assertRaises(ValueError):
            mem_logger.log(
                state="SECRET_STATE_RAW",
                event_type="state_transition",
                status="ok",
                success=True,
            )
        with self.assertRaises(ValueError):
            mem_logger.log(
                state=AgentState.COMPLETED,
                event_type="remediation_verified",
                status="remediated",
                success=True,
                termination_reason="CUSTOM_REGEX_REASON_999",
                result={"attempts_used": 1, "patched_file_count": 1},
            )
        with self.assertRaises(ValueError):
            mem_logger.log(
                state=AgentState.ANALYZING,
                event_type="llm_response",
                status="ok",
                success=True,
                duration_ms=float("nan"),
                result={"tool_call_count": 0, "tool_names": [], "has_text": True},
            )

        # Normalization helpers follow strict vs safe-fallback semantics
        self.assertEqual(normalize_agent_state("ARBITRARY_RAW", strict=False), "UNKNOWN")
        with self.assertRaises(ValueError):
            normalize_agent_state("ARBITRARY_RAW", strict=True)

        self.assertEqual(
            normalize_termination_reason("CUSTOM_REGEX_REASON_999", strict=False),
            TerminationReason.UNKNOWN_ERROR.value,
        )
        with self.assertRaises(ValueError):
            normalize_termination_reason("CUSTOM_REGEX_REASON_999", strict=True)
        for reason in TerminationReason:
            self.assertIn(reason.value, ALLOWED_TERMINATION_REASONS)
            self.assertEqual(normalize_termination_reason(reason.value, strict=True), reason.value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
