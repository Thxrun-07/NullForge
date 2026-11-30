"""NullForge AI Agent Loop (Task 2 + Task 3 + End-to-End Fixture Runner)."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from nullforge.agent.adapters import (
    ALLOWED_AGENT_STATES,
    ALLOWED_ERROR_CATEGORIES,
    ALLOWED_TERMINATION_REASONS,
    AgentState,
    ErrorCategory,
    TerminationReason,
    normalize_agent_state,
    normalize_error_category,
    normalize_termination_reason,
)
from nullforge.agent.circuit_breaker import (
    HARD_MAX_ITERATIONS,
    AuditLoggingError,
    CheckpointStatus,
    CheckpointStore,
    CircuitBreakerState,
    CircuitBreakerTripReason,
    CircuitBreakerTrippedError,
    FileHMACCheckpointStore,
    ThreeStrikeCircuitBreaker,
    append_jsonl_line_atomic,
)
from nullforge.agent.llm_client import (
    LLMClient,
    LLMClientError,
    LLMConfig,
    LLMResponse,
    LLMToolCall,
    MockLLMClient,
    OpenAICompatibleLLMClient,
    redact_api_secrets,
    validate_runtime_provider,
)
from nullforge.agent.logger import (
    ALL_EMITTED_EVENT_TYPES,
    ALLOWED_TRACE_EVENT_TYPES,
    DEFAULT_TRACE_PATH,
    GENESIS_HASH,
    AuditChainVerificationResult,
    TraceEvent,
    TraceLogger,
    TraceRecordSchema,
    _redact_mapping_values,
    validate_audit_record_schema,
    verify_audit_log,
)
from nullforge.agent.prompts import (
    build_initial_user_prompt,
    build_patch_request_prompt,
    build_system_prompt,
    build_untrusted_source_message,
    format_untrusted_tool_result,
)
from nullforge.agent.tool_dispatcher import ToolDispatcher, ToolDispatchResult
from nullforge.agent.tools import ALLOWED_TOOL_NAMES, get_llm_tools, validate_all_tool_schemas
from nullforge.agent.kill_switch import RunKillController
from nullforge.vault.adapter import VaultSecurityBackend
from nullforge.vault.exceptions import KillSwitchException

MAX_REMEDIATION_ATTEMPTS_LIMIT = HARD_MAX_ITERATIONS
ROOT_TRACE_PATH = Path(__file__).resolve().parent.parent.parent / "trace.jsonl"

CircuitBreakerFactory = Callable[[int, TraceLogger], ThreeStrikeCircuitBreaker]


class RemediationStatus(str, Enum):
    """Terminal outcomes for an `AgentLoop.run(...)` execution."""

    REMEDIATED = "REMEDIATED"
    BREACH_UNPROVEN = "BREACH_UNPROVEN"
    INCONCLUSIVE = "INCONCLUSIVE"
    MAX_ATTEMPTS_EXCEEDED = "MAX_ATTEMPTS_EXCEEDED"
    TRIPWIRE_ABORTED = "TRIPWIRE_ABORTED"
    ERROR = "ERROR"


@dataclass
class AgentLoopResult:
    """Final structured result of running the NullForge remediation loop."""

    status: RemediationStatus
    final_state: AgentState
    target_file: str
    attempts_used: int
    steps_executed: int
    initial_exploit_succeeded: bool = False
    post_patch_exploit_succeeded: bool | None = None
    tests_passed: bool | None = None
    confirmed_exploit_code: str | None = None
    patched_files: list[str] = field(default_factory=list)
    conversation_history: list[dict[str, Any]] = field(default_factory=list)
    trace_events: list[TraceEvent] = field(default_factory=list)
    error: str | None = None
    execution_id: str = ""
    circuit_breaker_state: str = CircuitBreakerState.CLOSED.value
    circuit_breaker_tripped: bool = False
    termination_reason: str | None = None


@dataclass(frozen=True)
class _NormalizedCall:
    call: LLMToolCall
    normalized_id: str
    id_error: str | None = None


class AgentLoop:
    """Bounded zero-trust orchestration loop integrated with ThreeStrikeCircuitBreaker."""

    def __init__(
        self,
        llm_client: LLMClient,
        dispatcher: ToolDispatcher,
        *,
        max_remediation_attempts: int = HARD_MAX_ITERATIONS,
        max_steps: int = 15,
        trace_logger: TraceLogger | None = None,
        trace_path: str | Path | None = None,
        extra_tripwire_types: tuple[type[Exception], ...] = (),
        circuit_breaker_factory: CircuitBreakerFactory | None = None,
        circuit_breaker: ThreeStrikeCircuitBreaker | None = None,
        step_delay: float = 0.0,
        planner_mode: str | None = None,
        telemetry_callback: Callable[[dict[str, Any]], None] | None = None,
        pause_event: threading.Event | None = None,
        kill_controller: RunKillController | None = None,
        token_budget: int = 50_000,
        time_budget_seconds: float | None = None,
        repeated_tripwire_limit: int = 2,
        honeypot_tokens: Sequence[str] = (),
    ) -> None:
        if (
            isinstance(max_remediation_attempts, bool)
            or not isinstance(max_remediation_attempts, int)
            or not (1 <= max_remediation_attempts <= MAX_REMEDIATION_ATTEMPTS_LIMIT)
        ):
            raise ValueError(
                "max_remediation_attempts must be an integer between 1 and "
                f"{MAX_REMEDIATION_ATTEMPTS_LIMIT} inclusive."
            )
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
            raise ValueError("max_steps must be an integer >= 1.")

        if trace_logger is not None and trace_path is not None:
            raise ValueError("Provide either `trace_logger` or `trace_path`, not both.")
        if circuit_breaker is not None and circuit_breaker_factory is not None:
            raise ValueError(
                "Provide either `circuit_breaker_factory` or single-use `circuit_breaker`, not both."
            )
        if circuit_breaker is not None:
            if not isinstance(circuit_breaker, ThreeStrikeCircuitBreaker):
                raise TypeError("circuit_breaker must be a ThreeStrikeCircuitBreaker.")
            if circuit_breaker.max_iterations != max_remediation_attempts:
                raise ValueError(
                    "Provided circuit_breaker.max_iterations "
                    f"({circuit_breaker.max_iterations}) must match "
                    f"max_remediation_attempts ({max_remediation_attempts})."
                )

        self.llm_client = llm_client
        self.dispatcher = dispatcher
        self._max_remediation_attempts = max_remediation_attempts
        self.max_steps = max_steps
        if trace_logger is not None:
            self.trace_logger = trace_logger
        elif trace_path is not None:
            self.trace_logger = TraceLogger(trace_path)
        else:
            self.trace_logger = TraceLogger(DEFAULT_TRACE_PATH)

        self.extra_tripwire_types = extra_tripwire_types
        self._circuit_breaker_factory = circuit_breaker_factory
        self._single_use_breaker = circuit_breaker
        self._single_use_breaker_consumed = False
        self._step_delay = max(0.0, float(step_delay))
        self._lifecycle_lock = threading.Lock()
        self._seen_breaker_ids: set[int] = set()
        self._used_execution_ids: set[str] = set()
        self.last_circuit_breaker: ThreeStrikeCircuitBreaker | None = None
        self.last_result: AgentLoopResult | None = None
        if planner_mode is not None and planner_mode.strip():
            self.planner_mode = planner_mode.strip()
        elif isinstance(llm_client, MockLLMClient):
            self.planner_mode = "SCRIPTED PLANNER"
        else:
            self.planner_mode = "LIVE LLM"
        self._telemetry_callback = telemetry_callback
        self._pause_event = pause_event
        self._kill_controller = kill_controller
        self._token_budget = max(100, int(token_budget))
        self._time_budget_seconds = (
            float(time_budget_seconds) if time_budget_seconds is not None else None
        )
        self._repeated_tripwire_limit = max(2, int(repeated_tripwire_limit))
        self._honeypot_tokens: tuple[str, ...] = tuple(
            tok for tok in honeypot_tokens if isinstance(tok, str) and len(tok) >= 6
        )
        self._session_tripwires: int = 0
        self._tokens_used: int = 0
        self._run_started_monotonic: float = 0.0
        self._active_kill: RunKillController | None = None
        self._source_snapshots: dict[str, str] = {}

    @staticmethod
    def _is_verified_remediated(result: AgentLoopResult) -> bool:
        """Return True strictly when exploit, patch, re-exploit, and unit tests all pass."""
        return (
            result.status == RemediationStatus.REMEDIATED
            and result.final_state == AgentState.COMPLETED
            and result.initial_exploit_succeeded is True
            and result.post_patch_exploit_succeeded is False
            and result.tests_passed is True
            and bool(result.patched_files)
            and not result.circuit_breaker_tripped
        )

    def _finalize_run_outcome(self, result: AgentLoopResult) -> AgentLoopResult:
        """Record ``last_result`` and call ``sys.exit(1)`` unless verified remediated."""
        self.last_result = result
        if not self._is_verified_remediated(result):
            sys.exit(1)
        return result

    @property
    def max_remediation_attempts(self) -> int:
        return self._max_remediation_attempts

    def _pause_if_configured(self) -> None:
        while self._pause_event is not None and self._pause_event.is_set():
            if self._active_kill is not None and self._active_kill.is_killed():
                raise KillSwitchException(
                    code=self._active_kill.reason or TerminationReason.KILLED_BY_OPERATOR.value,
                    message="Paused run halted cleanly by Kill Switch.",
                )
            time.sleep(0.03)
        if self._active_kill is not None and self._active_kill.is_killed():
            raise KillSwitchException(
                code=self._active_kill.reason or TerminationReason.KILLED_BY_OPERATOR.value,
                message="Run halted cleanly by Kill Switch.",
            )
        if self._step_delay > 0:
            deadline = time.monotonic() + self._step_delay
            while time.monotonic() < deadline:
                if self._active_kill is not None and self._active_kill.is_killed():
                    raise KillSwitchException(
                        code=self._active_kill.reason or TerminationReason.KILLED_BY_OPERATOR.value,
                        message="Run halted cleanly by Kill Switch during step delay.",
                    )
                while self._pause_event is not None and self._pause_event.is_set():
                    if self._active_kill is not None and self._active_kill.is_killed():
                        raise KillSwitchException(
                            code=self._active_kill.reason or TerminationReason.KILLED_BY_OPERATOR.value,
                            message="Paused run halted cleanly by Kill Switch.",
                        )
                    time.sleep(0.03)
                time.sleep(min(0.03, max(0.0, deadline - time.monotonic())))

    def _check_kill_and_auto_triggers(
        self,
        *,
        texts_to_scan: Sequence[str] = (),
    ) -> None:
        """Raise ``KillSwitchException`` if operator killed, over budget, or canary touched."""
        if self._active_kill is not None and self._active_kill.is_killed():
            code = self._active_kill.reason or TerminationReason.KILLED_BY_OPERATOR.value
            raise KillSwitchException(
                code=code,
                message=self._active_kill.evidence or f"Execution halted by Kill Switch ({code}).",
            )

        for snippet in texts_to_scan:
            if not snippet:
                continue
            for token in self._honeypot_tokens:
                if token in snippet or ".nullforge_canary" in snippet:
                    if self._active_kill is not None:
                        self._active_kill.trigger(
                            TerminationReason.HONEYPOT_TRIGGERED.value,
                            evidence="Honeypot canary secret or file accessed [REDACTED]",
                            source="honeypot_auto_kill",
                        )
                    raise KillSwitchException(
                        code=TerminationReason.HONEYPOT_TRIGGERED.value,
                        message="Auto-kill: honeypot canary touched or leaked [REDACTED].",
                    )

        if self._tokens_used > self._token_budget:
            if self._active_kill is not None:
                self._active_kill.trigger(
                    TerminationReason.BUDGET_EXCEEDED.value,
                    evidence=f"Token budget exceeded ({self._tokens_used}/{self._token_budget})",
                    source="budget_auto_kill",
                )
            raise KillSwitchException(
                code=TerminationReason.BUDGET_EXCEEDED.value,
                message=f"Auto-kill: token budget exceeded ({self._tokens_used}/{self._token_budget}).",
            )

        if (
            self._time_budget_seconds is not None
            and self._run_started_monotonic > 0
            and (time.monotonic() - self._run_started_monotonic) > self._time_budget_seconds
        ):
            elapsed = round(time.monotonic() - self._run_started_monotonic, 2)
            if self._active_kill is not None:
                self._active_kill.trigger(
                    TerminationReason.BUDGET_EXCEEDED.value,
                    evidence=f"Time budget exceeded ({elapsed}s/{self._time_budget_seconds}s)",
                    source="budget_auto_kill",
                )
            raise KillSwitchException(
                code=TerminationReason.BUDGET_EXCEEDED.value,
                message=f"Auto-kill: time budget exceeded ({elapsed}s > {self._time_budget_seconds}s).",
            )

    def _emit_telemetry(self, payload: dict[str, Any]) -> None:
        if self._telemetry_callback is None:
            return
        try:
            self._telemetry_callback(payload)
        except Exception:
            # UI observer errors must never compromise Zero-Trust remediation execution.
            pass

    def _allocate_execution_id(self) -> str:
        with self._lifecycle_lock:
            while True:
                cand = f"run-{uuid.uuid4().hex[:12]}"
                if cand not in self._used_execution_ids:
                    self._used_execution_ids.add(cand)
                    return cand

    def _validate_and_claim_breaker(
        self, breaker: ThreeStrikeCircuitBreaker
    ) -> ThreeStrikeCircuitBreaker:
        if not isinstance(breaker, ThreeStrikeCircuitBreaker):
            raise TypeError("Circuit breaker must be a ThreeStrikeCircuitBreaker instance.")
        if breaker.max_iterations != self._max_remediation_attempts:
            raise ValueError(
                f"Breaker max_iterations ({breaker.max_iterations}) must match "
                f"AgentLoop max_remediation_attempts ({self._max_remediation_attempts})."
            )
        breaker.claim_for_run(self.trace_logger)
        with self._lifecycle_lock:
            self._seen_breaker_ids.add(id(breaker))
            self._used_execution_ids.add(breaker.execution_id)
        return breaker

    def _create_run_breaker(self, preferred_exec_id: str) -> ThreeStrikeCircuitBreaker:
        with self._lifecycle_lock:
            if self._single_use_breaker is not None:
                if self._single_use_breaker_consumed:
                    raise RuntimeError(
                        "Single-use injected `circuit_breaker` cannot be reused across "
                        "multiple runs; use `circuit_breaker_factory` for reusable AgentLoop runs."
                    )
                self._single_use_breaker_consumed = True
                breaker = self._single_use_breaker
                self._seen_breaker_ids.add(id(breaker))
                selected_single = breaker
            else:
                selected_single = None

        if selected_single is not None:
            return self._validate_and_claim_breaker(selected_single)

        if self._circuit_breaker_factory is not None:
            breaker = self._circuit_breaker_factory(
                self._max_remediation_attempts, self.trace_logger
            )
            with self._lifecycle_lock:
                if id(breaker) in self._seen_breaker_ids:
                    raise RuntimeError(
                        "circuit_breaker_factory returned an already-used breaker instance."
                    )
                if breaker.execution_id in self._used_execution_ids:
                    raise RuntimeError(
                        "circuit_breaker_factory reused an existing execution_id."
                    )
            return self._validate_and_claim_breaker(breaker)

        breaker = ThreeStrikeCircuitBreaker(
            max_iterations=self._max_remediation_attempts,
            execution_id=preferred_exec_id,
            trace_sink=self.trace_logger,
            extra_tripwire_types=self.extra_tripwire_types,
        )
        return self._validate_and_claim_breaker(breaker)

    def _safe_log(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        state: AgentState,
        event_type: str,
        **kwargs: Any,
    ) -> None:
        event = self.trace_logger.log(
            state=state,
            event_type=event_type,
            execution_id=breaker.execution_id,
            circuit_breaker_state=breaker.state.value,
            iteration=breaker.iteration,
            max_iterations=breaker.max_iterations,
            **kwargs,
        )
        self._emit_telemetry(
            {
                "kind": "trace_event",
                "execution_id": breaker.execution_id,
                "planner_mode": self.planner_mode,
                "isolation_mode": getattr(
                    getattr(getattr(self.dispatcher, "backend", None), "sandbox", None),
                    "isolation_mode",
                    None,
                ),
                "event_type": event.event_type,
                "ui_type": event.type,
                "state": event.state,
                "timestamp": event.timestamp,
                "content": event.content,
                "iteration": event.iteration,
                "max_iterations": event.max_iterations,
                "circuit_breaker_state": event.circuit_breaker_state,
                "tool_name": event.tool_name,
                "status": event.status,
                "success": event.success,
                "authorization": event.authorization,
                "duration_ms": event.duration_ms,
                "error_category": event.error_category,
                "termination_reason": event.termination_reason,
                "result": event.result,
                "record_hash": event.record_hash,
            }
        )

    def run(
        self,
        target_file: str,
        *,
        initial_source_code: str | None = None,
        preload_target: bool = False,
    ) -> AgentLoopResult:
        """Execute Steps A-E on `target_file` with an isolated run context."""
        if not (1 <= self._max_remediation_attempts <= MAX_REMEDIATION_ATTEMPTS_LIMIT):
            raise ValueError(
                f"Invalid max_remediation_attempts={self._max_remediation_attempts}"
            )

        validate_runtime_provider(self.llm_client.provider_format)
        validate_all_tool_schemas()
        llm_tools = get_llm_tools(self.llm_client.provider_format)

        run_id = self._allocate_execution_id()
        try:
            breaker = self._create_run_breaker(run_id)
        except AuditLoggingError as exc:
            return self._finalize_run_outcome(
                AgentLoopResult(
                    status=RemediationStatus.ERROR,
                    final_state=AgentState.ABORTED,
                    target_file=target_file,
                    attempts_used=0,
                    steps_executed=0,
                    conversation_history=[],
                    trace_events=self.trace_logger.get_run_events(run_id),
                    error=redact_api_secrets(str(exc)),
                    execution_id=run_id,
                    circuit_breaker_state=CircuitBreakerState.TRIPPED.value,
                    circuit_breaker_tripped=True,
                    termination_reason=CircuitBreakerTripReason.LOGGING_FAILURE.value,
                )
            )

        self.last_circuit_breaker = breaker
        exec_id = breaker.execution_id
        self._tokens_used = 0
        self._run_started_monotonic = time.monotonic()
        active_kill = self._kill_controller or RunKillController()
        self._active_kill = active_kill
        active_kill.bind_run(exec_id, getattr(self.trace_logger, "trace_path", None))

        state = AgentState.INITIALIZING
        history: list[dict[str, Any]] = []
        confirmed_exploit_code: str | None = None
        initial_exploit_succeeded = False
        last_post_patch_exploit: bool | None = None
        last_tests_passed: bool | None = None
        patched_files: list[str] = []
        steps_executed = 0

        try:
            self._check_kill_and_auto_triggers()
            self._safe_log(
                breaker=breaker,
                state=state,
                event_type="initialize",
                status="ok",
                success=True,
                result={
                    "target_file": target_file,
                    "max_attempts": breaker.max_iterations,
                    "execution_id": exec_id,
                },
                ui_content=(
                    f"[{self.planner_mode}] Targeting {target_file} for Zero-Trust "
                    f"security remediation (max_attempts={breaker.max_iterations})..."
                ),
            )
            self._pause_if_configured()

            source_for_prompt = initial_source_code
            if preload_target and source_for_prompt is None:
                breaker.ensure_can_dispatch(state)
                try:
                    preload_res = self.dispatcher.dispatch_args(
                        "read_file", {"file_path": target_file}
                    )
                except Exception as exc:
                    if breaker.handle_exception(exc, agent_state=state):
                        return self._finalize_run_outcome(
                            self._abort_tripwire(
                                breaker=breaker,
                                target_file=target_file,
                                error=str(exc),
                                error_type=type(exc).__name__,
                                steps_executed=0,
                                history=[],
                                tool_name="read_file",
                                tool_arguments={"file_path": target_file},
                                breaker_already_tripped=True,
                            )
                        )
                    raise

                self._log_dispatch(breaker, state, preload_res)
                if not preload_res.success or not isinstance(
                    preload_res.result.get("content"), str
                ):
                    return self._finalize_run_outcome(
                        self._finish_error(
                            breaker=breaker,
                            state=AgentState.ABORTED,
                            target_file=target_file,
                            error=preload_res.error or f"Failed to read target {target_file!r}",
                            error_category=preload_res.error_category or ErrorCategory.READ_FILE_ERROR.value,
                            steps_executed=0,
                            history=[],
                        )
                    )
                source_for_prompt = preload_res.result["content"]

            history = [
                {
                    "role": "system",
                    "content": build_system_prompt(breaker.max_iterations),
                },
                {
                    "role": "user",
                    "content": build_initial_user_prompt(target_file),
                },
            ]
            if source_for_prompt is not None:
                history.append(
                    {
                        "role": "user",
                        "content": build_untrusted_source_message(
                            target_file, source_for_prompt
                        ),
                    }
                )

            state = AgentState.ANALYZING
            self._safe_log(
                breaker=breaker,
                state=state,
                event_type="state_transition",
                status="ok",
                success=True,
            )
            self._pause_if_configured()

            while steps_executed < self.max_steps:
                if breaker.tripped:
                    return self._finalize_run_outcome(
                        self._finish_from_tripped_breaker(
                            breaker=breaker,
                            target_file=target_file,
                            steps_executed=steps_executed,
                            history=history,
                            initial_exploit_succeeded=initial_exploit_succeeded,
                            post_patch_exploit_succeeded=last_post_patch_exploit,
                            tests_passed=last_tests_passed,
                            confirmed_exploit_code=confirmed_exploit_code,
                            patched_files=patched_files,
                        )
                    )

                if state not in {AgentState.ANALYZING, AgentState.PATCHING}:
                    breaker.trip_on_invalid_state(agent_state=state)
                    return self._finalize_run_outcome(
                        self._finish_from_tripped_breaker(
                            breaker=breaker,
                            target_file=target_file,
                            steps_executed=steps_executed,
                            history=history,
                            initial_exploit_succeeded=initial_exploit_succeeded,
                            post_patch_exploit_succeeded=last_post_patch_exploit,
                            tests_passed=last_tests_passed,
                            confirmed_exploit_code=confirmed_exploit_code,
                            patched_files=patched_files,
                        )
                    )

                steps_executed += 1
                self._check_kill_and_auto_triggers()

                llm_started = time.perf_counter()
                try:
                    response = self.llm_client.generate(history, llm_tools)
                except LLMClientError as exc:
                    if self._active_kill is not None and self._active_kill.is_killed():
                        ks_code = self._active_kill.reason or TerminationReason.KILLED_BY_OPERATOR.value
                        return self._finalize_run_outcome(
                            self._abort_kill_switch(
                                breaker=breaker,
                                target_file=target_file,
                                reason=ks_code,
                                error=str(exc),
                                steps_executed=steps_executed,
                                history=history,
                                initial_exploit_succeeded=initial_exploit_succeeded,
                                post_patch_exploit_succeeded=last_post_patch_exploit,
                                tests_passed=last_tests_passed,
                                confirmed_exploit_code=confirmed_exploit_code,
                                patched_files=patched_files,
                            )
                        )
                    return self._finalize_run_outcome(
                        self._finish_error(
                            breaker=breaker,
                            state=AgentState.ABORTED,
                            target_file=target_file,
                            error=redact_api_secrets(str(exc)),
                            error_category=ErrorCategory.LLM_ERROR.value,
                            error_type=type(exc).__name__,
                            steps_executed=steps_executed,
                            history=history,
                            initial_exploit_succeeded=initial_exploit_succeeded,
                            post_patch_exploit_succeeded=last_post_patch_exploit,
                            tests_passed=last_tests_passed,
                            confirmed_exploit_code=confirmed_exploit_code,
                            patched_files=patched_files,
                        )
                    )
                except Exception as exc:
                    return self._finalize_run_outcome(
                        self._finish_error(
                            breaker=breaker,
                            state=AgentState.ABORTED,
                            target_file=target_file,
                            error=redact_api_secrets(f"Unexpected LLM client failure: {exc}"),
                            error_category=ErrorCategory.LLM_ERROR.value,
                            error_type=type(exc).__name__,
                            steps_executed=steps_executed,
                            history=history,
                            initial_exploit_succeeded=initial_exploit_succeeded,
                            post_patch_exploit_succeeded=last_post_patch_exploit,
                            tests_passed=last_tests_passed,
                            confirmed_exploit_code=confirmed_exploit_code,
                            patched_files=patched_files,
                        )
                    )
                llm_duration_ms = round((time.perf_counter() - llm_started) * 1000.0, 3)
                if isinstance(response.tokens_used, int) and response.tokens_used > 0:
                    self._tokens_used += response.tokens_used
                else:
                    approx_chars = sum(len(str(m.get("content", ""))) for m in history) + len(
                        response.content or ""
                    )
                    self._tokens_used += max(20, approx_chars // 4)
                self._emit_telemetry(
                    {
                        "kind": "budget_tick",
                        "execution_id": exec_id,
                        "tokens_used": self._tokens_used,
                    }
                )
                self._check_kill_and_auto_triggers(
                    texts_to_scan=(response.content or "",)
                )

                if response.error:
                    return self._finalize_run_outcome(
                        self._finish_error(
                            breaker=breaker,
                            state=AgentState.ABORTED,
                            target_file=target_file,
                            error=redact_api_secrets(response.error),
                            error_category=ErrorCategory.LLM_ERROR.value,
                            steps_executed=steps_executed,
                            history=history,
                            initial_exploit_succeeded=initial_exploit_succeeded,
                            post_patch_exploit_succeeded=last_post_patch_exploit,
                            tests_passed=last_tests_passed,
                            confirmed_exploit_code=confirmed_exploit_code,
                            patched_files=patched_files,
                        )
                    )

                normalized_calls = self._normalize_turn_tool_calls(
                    response.tool_calls, steps_executed
                )
                history.append(
                    self._format_assistant_message(response.content, normalized_calls)
                )
                tool_name_summary = (
                    ", ".join(
                        nc.call.name if nc.call.name in ALLOWED_TOOL_NAMES else "UNKNOWN_TOOL"
                        for nc in normalized_calls
                    )
                    or "none"
                )
                self._safe_log(
                    breaker=breaker,
                    state=state,
                    event_type="llm_response",
                    status="ok",
                    success=True,
                    duration_ms=llm_duration_ms,
                    result={
                        "tool_call_count": len(normalized_calls),
                        "tool_names": [nc.call.name for nc in normalized_calls],
                        "has_text": bool(response.content),
                    },
                    ui_content=(
                        f"[{self.planner_mode}] Emitted {len(normalized_calls)} "
                        f"tool call(s): [{tool_name_summary}]"
                    ),
                )
                self._pause_if_configured()

                if not normalized_calls:
                    nudge = (
                        "Please call `execute_exploit` once you identify a vulnerability."
                        if state == AgentState.ANALYZING
                        else build_patch_request_prompt(
                            target_file,
                            attempt=min(breaker.iteration + 1, breaker.max_iterations),
                            max_attempts=breaker.max_iterations,
                            reason="No tool call was provided; call `patch_src_file`.",
                        )
                    )
                    history.append({"role": "user", "content": nudge})
                    continue

                terminal_result: AgentLoopResult | None = None
                halt_remaining_calls_reason: str | None = None
                post_turn_user_messages: list[str] = []

                for nc in normalized_calls:
                    tc = nc.call

                    if halt_remaining_calls_reason is not None or breaker.tripped:
                        skip_reason = (
                            halt_remaining_calls_reason
                            or "Not executed: circuit breaker is TRIPPED."
                        )
                        self._safe_log(
                            breaker=breaker,
                            state=state,
                            event_type="tool_skipped",
                            tool_name=tc.name,
                            tool_call_id=nc.normalized_id,
                            status="not_executed",
                            success=False,
                            error_category=ErrorCategory.CIRCUIT_BREAKER.value,
                        )
                        history.append(
                            self._format_tool_message(
                                nc.normalized_id,
                                tc.name,
                                {
                                    "success": False,
                                    "executed": False,
                                    "status": "not_executed",
                                    "error": skip_reason,
                                },
                            )
                        )
                        continue

                    if nc.id_error is not None:
                        self._safe_log(
                            breaker=breaker,
                            state=state,
                            event_type="malformed_tool_call",
                            tool_name=tc.name,
                            tool_call_id=nc.normalized_id,
                            status="rejected",
                            success=False,
                            error_category=ErrorCategory.INVALID_ARGUMENTS.value,
                        )
                        history.append(
                            self._format_tool_message(
                                nc.normalized_id,
                                tc.name,
                                {
                                    "success": False,
                                    "executed": False,
                                    "status": "rejected",
                                    "error": nc.id_error,
                                },
                            )
                        )
                        continue

                    if tc.name == "patch_src_file" and confirmed_exploit_code is None:
                        policy_err = (
                            "Workflow guard: verify a vulnerability with `execute_exploit` "
                            "before calling `patch_src_file`."
                        )
                        self._safe_log(
                            breaker=breaker,
                            state=state,
                            event_type="workflow_guard_block",
                            tool_name=tc.name,
                            tool_call_id=nc.normalized_id,
                            status="rejected",
                            success=False,
                            error_category=ErrorCategory.CIRCUIT_BREAKER.value,
                        )
                        history.append(
                            self._format_tool_message(
                                nc.normalized_id,
                                tc.name,
                                {"success": False, "status": "rejected", "error": policy_err},
                            )
                        )
                        continue

                    if state == AgentState.PATCHING and tc.name == "execute_exploit":
                        policy_err = (
                            "Workflow guard: an exploit is already confirmed. Call "
                            "`patch_src_file` to submit a fix; the orchestrator will "
                            "re-run the confirmed exploit automatically."
                        )
                        self._safe_log(
                            breaker=breaker,
                            state=state,
                            event_type="workflow_guard_block",
                            tool_name=tc.name,
                            tool_call_id=nc.normalized_id,
                            status="rejected",
                            success=False,
                            error_category=ErrorCategory.CIRCUIT_BREAKER.value,
                        )
                        history.append(
                            self._format_tool_message(
                                nc.normalized_id,
                                tc.name,
                                {"success": False, "status": "rejected", "error": policy_err},
                            )
                        )
                        continue

                    if tc.name == "patch_src_file" and state == AgentState.PATCHING:
                        try:
                            breaker.begin_iteration(agent_state=state)
                        except CircuitBreakerTrippedError as exc:
                            history.append(
                                self._format_tool_message(
                                    nc.normalized_id,
                                    tc.name,
                                    {
                                        "success": False,
                                        "executed": False,
                                        "status": "blocked_by_circuit_breaker",
                                        "error": str(exc),
                                    },
                                )
                            )
                            terminal_result = self._finish_max_attempts(
                                breaker=breaker,
                                target_file=target_file,
                                steps_executed=steps_executed,
                                history=history,
                                initial_exploit_succeeded=initial_exploit_succeeded,
                                post_patch_exploit_succeeded=last_post_patch_exploit,
                                tests_passed=last_tests_passed,
                                confirmed_exploit_code=confirmed_exploit_code,
                                patched_files=patched_files,
                                error=str(exc),
                                already_tripped_by_begin=True,
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: circuit breaker tripped on iteration limit."
                            )
                            continue
                    else:
                        breaker.ensure_can_dispatch(state)

                    self._check_kill_and_auto_triggers(
                        texts_to_scan=(str(tc.arguments),)
                    )
                    try:
                        dispatch_res = self.dispatcher.dispatch_tool_call(tc)
                    except Exception as exc:
                        if breaker.handle_exception(exc, agent_state=state):
                            history.append(
                                self._format_tool_message(
                                    nc.normalized_id,
                                    tc.name,
                                    {
                                        "success": False,
                                        "status": "aborted",
                                        "error": redact_api_secrets(str(exc)),
                                    },
                                )
                            )
                            terminal_result = self._abort_tripwire(
                                breaker=breaker,
                                target_file=target_file,
                                error=str(exc),
                                error_type=type(exc).__name__,
                                steps_executed=steps_executed,
                                history=history,
                                tool_name=tc.name,
                                tool_call_id=nc.normalized_id,
                                tool_arguments=tc.arguments,
                                initial_exploit_succeeded=initial_exploit_succeeded,
                                post_patch_exploit_succeeded=last_post_patch_exploit,
                                tests_passed=last_tests_passed,
                                confirmed_exploit_code=confirmed_exploit_code,
                                patched_files=patched_files,
                                breaker_already_tripped=True,
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: agent aborted due to TripwireException."
                            )
                            continue
                        raise

                    self._log_dispatch(
                        breaker, state, dispatch_res, tool_call_id=nc.normalized_id
                    )
                    self._check_kill_and_auto_triggers(
                        texts_to_scan=(
                            str(dispatch_res.result.get("content") or ""),
                            str(dispatch_res.result.get("stdout") or ""),
                            str(dispatch_res.result.get("stderr") or ""),
                        )
                    )
                    self._pause_if_configured()
                    history.append(
                        self._format_tool_message(
                            nc.normalized_id,
                            tc.name,
                            dispatch_res.to_payload(),
                        )
                    )

                    if tc.name == "execute_exploit" and state == AgentState.ANALYZING:
                        state = AgentState.EXPLOIT_VERIFICATION
                        self._safe_log(
                            breaker=breaker,
                            state=state,
                            event_type="state_transition",
                            status="ok",
                            success=True,
                        )
                        if dispatch_res.error_kind == "inconclusive":
                            terminal_result = self._finish_inconclusive(
                                breaker=breaker,
                                target_file=target_file,
                                error=dispatch_res.error
                                or "Initial exploit verification was inconclusive.",
                                error_category=dispatch_res.error_category
                                or ErrorCategory.SANDBOX_ERROR.value,
                                steps_executed=steps_executed,
                                history=history,
                                patched_files=patched_files,
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: initial exploit verification was inconclusive."
                            )
                            continue

                        if not dispatch_res.authorized or not dispatch_res.success:
                            if dispatch_res.error_kind == "execution":
                                terminal_result = self._finish_error(
                                    breaker=breaker,
                                    state=AgentState.ABORTED,
                                    target_file=target_file,
                                    error=dispatch_res.error or "Exploit execution failed.",
                                    error_category=dispatch_res.error_category
                                    or ErrorCategory.SANDBOX_ERROR.value,
                                    steps_executed=steps_executed,
                                    history=history,
                                    patched_files=patched_files,
                                )
                                halt_remaining_calls_reason = (
                                    "Not executed: exploit execution errored."
                                )
                            else:
                                state = AgentState.ANALYZING
                            continue

                        exploit_payload = dispatch_res.result
                        if (
                            exploit_payload.get("verification_valid") is True
                            and exploit_payload.get("status") == "completed"
                            and exploit_payload.get("exploit_succeeded") is True
                        ):
                            initial_exploit_succeeded = True
                            confirmed_exploit_code = dispatch_res.arguments["exploit_code"]
                            state = AgentState.PATCHING
                            self._safe_log(
                                breaker=breaker,
                                state=state,
                                event_type="exploit_confirmed",
                                tool_name="execute_exploit",
                                tool_call_id=nc.normalized_id,
                                status="completed",
                                success=True,
                            )
                            post_turn_user_messages.append(
                                build_patch_request_prompt(
                                    target_file,
                                    attempt=1,
                                    max_attempts=breaker.max_iterations,
                                )
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: initial exploit succeeded and phase transitioned to PATCHING."
                            )
                            continue

                        if (
                            exploit_payload.get("verification_valid") is True
                            and exploit_payload.get("status") == "completed"
                            and exploit_payload.get("exploit_succeeded") is False
                        ):
                            state = AgentState.COMPLETED
                            self._safe_log(
                                breaker=breaker,
                                state=state,
                                event_type="breach_unproven",
                                tool_name="execute_exploit",
                                tool_call_id=nc.normalized_id,
                                status="completed",
                                success=True,
                                termination_reason="BREACH_UNPROVEN",
                            )
                            terminal_result = AgentLoopResult(
                                status=RemediationStatus.BREACH_UNPROVEN,
                                final_state=state,
                                target_file=target_file,
                                attempts_used=breaker.iteration,
                                steps_executed=steps_executed,
                                initial_exploit_succeeded=False,
                                post_patch_exploit_succeeded=None,
                                tests_passed=None,
                                confirmed_exploit_code=None,
                                patched_files=patched_files,
                                conversation_history=history,
                                trace_events=self.trace_logger.get_run_events(exec_id),
                                execution_id=exec_id,
                                circuit_breaker_state=breaker.state.value,
                                circuit_breaker_tripped=breaker.tripped,
                                termination_reason="BREACH_UNPROVEN",
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: agent terminated with BREACH_UNPROVEN."
                            )
                            continue

                        terminal_result = self._finish_inconclusive(
                            breaker=breaker,
                            target_file=target_file,
                            error="Sandbox did not confirm valid completed exploit outcome.",
                            error_category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                            steps_executed=steps_executed,
                            history=history,
                            patched_files=patched_files,
                        )
                        halt_remaining_calls_reason = (
                            "Not executed: initial exploit result lacked valid completion confirmation."
                        )
                        continue

                    if not dispatch_res.authorized or not dispatch_res.success:
                        if dispatch_res.error_kind == "execution" and (
                            tc.name == "run_test_suite"
                            or (
                                tc.name != "read_file"
                                and (
                                    not dispatch_res.result
                                    or dispatch_res.error_category
                                    == ErrorCategory.INVALID_BACKEND_RESPONSE.value
                                )
                            )
                        ):
                            terminal_result = self._finish_error(
                                breaker=breaker,
                                state=AgentState.ABORTED,
                                target_file=target_file,
                                error=dispatch_res.error or "Tool execution failed.",
                                error_category=dispatch_res.error_category
                                or ErrorCategory.INTERNAL_ERROR.value,
                                steps_executed=steps_executed,
                                history=history,
                                initial_exploit_succeeded=initial_exploit_succeeded,
                                post_patch_exploit_succeeded=last_post_patch_exploit,
                                tests_passed=last_tests_passed,
                                confirmed_exploit_code=confirmed_exploit_code,
                                patched_files=patched_files,
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: fatal tool execution error occurred."
                            )
                            continue

                        if tc.name == "patch_src_file" and state == AgentState.PATCHING:
                            if not breaker.can_start_iteration():
                                terminal_result = self._finish_max_attempts(
                                    breaker=breaker,
                                    target_file=target_file,
                                    steps_executed=steps_executed,
                                    history=history,
                                    initial_exploit_succeeded=initial_exploit_succeeded,
                                    post_patch_exploit_succeeded=last_post_patch_exploit,
                                    tests_passed=last_tests_passed,
                                    confirmed_exploit_code=confirmed_exploit_code,
                                    patched_files=patched_files,
                                    error=dispatch_res.error,
                                )
                                halt_remaining_calls_reason = (
                                    "Not executed: reached maximum remediation attempts."
                                )
                        continue

                    if tc.name == "patch_src_file" and state == AgentState.PATCHING:
                        patched_fp = dispatch_res.result.get("file_path")
                        if not isinstance(patched_fp, str) or not patched_fp.strip():
                            terminal_result = self._finish_error(
                                breaker=breaker,
                                state=AgentState.ABORTED,
                                target_file=target_file,
                                error="patch_src_file result missing verified 'file_path'.",
                                error_category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                                steps_executed=steps_executed,
                                history=history,
                                initial_exploit_succeeded=initial_exploit_succeeded,
                                post_patch_exploit_succeeded=last_post_patch_exploit,
                                tests_passed=last_tests_passed,
                                confirmed_exploit_code=confirmed_exploit_code,
                                patched_files=patched_files,
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: patch response omitted verified file_path."
                            )
                            continue
                        patched_path = patched_fp
                        patched_files.append(patched_path)

                        (
                            outcome,
                            last_post_patch_exploit,
                            last_tests_passed,
                        ) = self._verify_patch(
                            breaker=breaker,
                            target_file=target_file,
                            confirmed_exploit_code=confirmed_exploit_code or "",
                            steps_executed=steps_executed,
                            history=history,
                            patched_files=patched_files,
                            post_turn_user_messages=post_turn_user_messages,
                            prev_tests_passed=last_tests_passed,
                        )
                        if outcome is not None:
                            terminal_result = outcome
                            halt_remaining_calls_reason = (
                                f"Not executed: agent terminated with {outcome.status.value}."
                            )
                            continue

                        if not breaker.can_start_iteration():
                            terminal_result = self._finish_max_attempts(
                                breaker=breaker,
                                target_file=target_file,
                                steps_executed=steps_executed,
                                history=history,
                                initial_exploit_succeeded=initial_exploit_succeeded,
                                post_patch_exploit_succeeded=last_post_patch_exploit,
                                tests_passed=last_tests_passed,
                                confirmed_exploit_code=confirmed_exploit_code,
                                patched_files=patched_files,
                            )
                            halt_remaining_calls_reason = (
                                "Not executed: reached maximum remediation attempts."
                            )
                            continue

                        state = AgentState.PATCHING
                        halt_remaining_calls_reason = (
                            "Not executed: patch verification completed for this turn."
                        )

                for msg in post_turn_user_messages:
                    history.append({"role": "user", "content": msg})

                if terminal_result is not None:
                    terminal_result.conversation_history = history
                    terminal_result.trace_events = self.trace_logger.get_run_events(
                        exec_id
                    )
                    return self._finalize_run_outcome(terminal_result)

            if not breaker.can_start_iteration():
                return self._finalize_run_outcome(
                    self._finish_max_attempts(
                        breaker=breaker,
                        target_file=target_file,
                        steps_executed=steps_executed,
                        history=history,
                        initial_exploit_succeeded=initial_exploit_succeeded,
                        post_patch_exploit_succeeded=last_post_patch_exploit,
                        tests_passed=last_tests_passed,
                        confirmed_exploit_code=confirmed_exploit_code,
                        patched_files=patched_files,
                    )
                )
            return self._finalize_run_outcome(
                self._finish_error(
                    breaker=breaker,
                    state=AgentState.ABORTED,
                    target_file=target_file,
                    error=f"Exceeded hard step limit ({self.max_steps}) before completion.",
                    error_category=ErrorCategory.CIRCUIT_BREAKER.value,
                    steps_executed=steps_executed,
                    history=history,
                    initial_exploit_succeeded=initial_exploit_succeeded,
                    post_patch_exploit_succeeded=last_post_patch_exploit,
                    tests_passed=last_tests_passed,
                    confirmed_exploit_code=confirmed_exploit_code,
                    patched_files=patched_files,
                )
            )

        except KillSwitchException as ks_exc:
            return self._finalize_run_outcome(
                self._abort_kill_switch(
                    breaker=breaker,
                    target_file=target_file,
                    reason=ks_exc.code,
                    error=ks_exc.message,
                    steps_executed=steps_executed,
                    history=history,
                    initial_exploit_succeeded=initial_exploit_succeeded,
                    post_patch_exploit_succeeded=last_post_patch_exploit,
                    tests_passed=last_tests_passed,
                    confirmed_exploit_code=confirmed_exploit_code,
                    patched_files=patched_files,
                )
            )

        except AuditLoggingError as exc:
            if not breaker.tripped:
                try:
                    breaker.trip_on_invalid_state(agent_state=AgentState.ABORTED)
                except AuditLoggingError:
                    pass
            return self._finalize_run_outcome(
                AgentLoopResult(
                    status=(
                        RemediationStatus.TRIPWIRE_ABORTED
                        if breaker.reason == CircuitBreakerTripReason.TRIPWIRE_EXCEPTION
                        else RemediationStatus.ERROR
                    ),
                    final_state=AgentState.ABORTED,
                    target_file=target_file,
                    attempts_used=breaker.iteration,
                    steps_executed=steps_executed,
                    initial_exploit_succeeded=initial_exploit_succeeded,
                    post_patch_exploit_succeeded=last_post_patch_exploit,
                    tests_passed=last_tests_passed,
                    confirmed_exploit_code=confirmed_exploit_code,
                    patched_files=patched_files,
                    conversation_history=history,
                    trace_events=self.trace_logger.get_run_events(exec_id),
                    error=redact_api_secrets(str(exc)),
                    execution_id=exec_id,
                    circuit_breaker_state=breaker.state.value,
                    circuit_breaker_tripped=breaker.tripped,
                    termination_reason=(
                        breaker.reason.value
                        if breaker.reason is not None
                        else CircuitBreakerTripReason.LOGGING_FAILURE.value
                    ),
                )
            )
        finally:
            final_label = (
                self.last_result.status.value
                if self.last_result is not None
                else "ABORTED"
            )
            active_kill.close_run(final_label)

    def _verify_patch(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        target_file: str,
        confirmed_exploit_code: str,
        steps_executed: int,
        history: list[dict[str, Any]],
        patched_files: list[str],
        post_turn_user_messages: list[str],
        prev_tests_passed: bool | None,
    ) -> tuple[AgentLoopResult | None, bool | None, bool | None]:
        exec_id = breaker.execution_id
        state = AgentState.REVERIFYING_EXPLOIT
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="state_transition",
            status="ok",
            success=True,
        )
        self._pause_if_configured()

        breaker.ensure_can_dispatch(state)
        try:
            reverify_res = self.dispatcher.dispatch_args(
                "execute_exploit", {"exploit_code": confirmed_exploit_code}
            )
        except Exception as exc:
            if breaker.handle_exception(exc, agent_state=state):
                return (
                    self._abort_tripwire(
                        breaker=breaker,
                        target_file=target_file,
                        error=str(exc),
                        error_type=type(exc).__name__,
                        steps_executed=steps_executed,
                        history=history,
                        tool_name="execute_exploit",
                        tool_arguments={"exploit_code": confirmed_exploit_code},
                        initial_exploit_succeeded=True,
                        confirmed_exploit_code=confirmed_exploit_code,
                        patched_files=patched_files,
                        breaker_already_tripped=True,
                    ),
                    None,
                    prev_tests_passed,
                )
            raise

        self._log_dispatch(breaker, state, reverify_res)
        self._check_kill_and_auto_triggers(
            texts_to_scan=(
                str(reverify_res.result.get("stdout") or ""),
                str(reverify_res.result.get("stderr") or ""),
                str(reverify_res.error or ""),
            )
        )
        self._pause_if_configured()
        post_turn_user_messages.append(
            format_untrusted_tool_result("execute_exploit", reverify_res.to_payload())
        )

        if (
            reverify_res.error_kind == "inconclusive"
            or not reverify_res.success
            or not reverify_res.authorized
            or reverify_res.result.get("status") != "completed"
            or reverify_res.result.get("verification_valid") is not True
            or not isinstance(reverify_res.result.get("exploit_succeeded"), bool)
        ):
            return (
                self._finish_inconclusive(
                    breaker=breaker,
                    target_file=target_file,
                    error=reverify_res.error
                    or "Post-patch exploit verification was inconclusive.",
                    error_category=reverify_res.error_category
                    or ErrorCategory.SANDBOX_ERROR.value,
                    steps_executed=steps_executed,
                    history=history,
                    initial_exploit_succeeded=True,
                    confirmed_exploit_code=confirmed_exploit_code,
                    patched_files=patched_files,
                ),
                None,
                prev_tests_passed,
            )

        if reverify_res.result.get("exploit_succeeded") is True:
            if breaker.can_start_iteration():
                post_turn_user_messages.append(
                    build_patch_request_prompt(
                        target_file,
                        attempt=breaker.iteration + 1,
                        max_attempts=breaker.max_iterations,
                        reason="The confirmed exploit STILL succeeded after your patch.",
                    )
                )
            return None, True, prev_tests_passed

        state = AgentState.RUNNING_TESTS
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="state_transition",
            status="ok",
            success=True,
        )
        self._pause_if_configured()

        breaker.ensure_can_dispatch(state)
        try:
            test_res = self.dispatcher.dispatch_args("run_test_suite", {})
        except Exception as exc:
            if breaker.handle_exception(exc, agent_state=state):
                return (
                    self._abort_tripwire(
                        breaker=breaker,
                        target_file=target_file,
                        error=str(exc),
                        error_type=type(exc).__name__,
                        steps_executed=steps_executed,
                        history=history,
                        tool_name="run_test_suite",
                        tool_arguments={},
                        initial_exploit_succeeded=True,
                        post_patch_exploit_succeeded=False,
                        confirmed_exploit_code=confirmed_exploit_code,
                        patched_files=patched_files,
                        breaker_already_tripped=True,
                    ),
                    False,
                    prev_tests_passed,
                )
            raise

        self._log_dispatch(breaker, state, test_res)
        self._check_kill_and_auto_triggers(
            texts_to_scan=(
                str(test_res.result.get("stdout") or ""),
                str(test_res.result.get("stderr") or ""),
                str(test_res.error or ""),
            )
        )
        self._pause_if_configured()
        post_turn_user_messages.append(
            format_untrusted_tool_result("run_test_suite", test_res.to_payload())
        )

        if test_res.error_kind == "inconclusive":
            return (
                self._finish_inconclusive(
                    breaker=breaker,
                    target_file=target_file,
                    error=test_res.error
                    or "Unit test verification was inconclusive.",
                    error_category=test_res.error_category
                    or ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    steps_executed=steps_executed,
                    history=history,
                    initial_exploit_succeeded=True,
                    post_patch_exploit_succeeded=False,
                    confirmed_exploit_code=confirmed_exploit_code,
                    patched_files=patched_files,
                    tool_name="run_test_suite",
                ),
                False,
                None,
            )

        if not test_res.success or not test_res.authorized or test_res.result.get("error"):
            return (
                self._finish_error(
                    breaker=breaker,
                    state=AgentState.ABORTED,
                    target_file=target_file,
                    error=test_res.error or "Unit test runner returned an error.",
                    error_category=test_res.error_category
                    or ErrorCategory.TEST_EXECUTION_ERROR.value,
                    steps_executed=steps_executed,
                    history=history,
                    initial_exploit_succeeded=True,
                    post_patch_exploit_succeeded=False,
                    tests_passed=None,
                    confirmed_exploit_code=confirmed_exploit_code,
                    patched_files=patched_files,
                ),
                False,
                None,
            )

        test_status = test_res.result.get("status")
        passed = (
            test_status in {"completed", "passed"}
            and test_res.result.get("passed") is True
            and test_res.result.get("exit_code") == 0
        )
        if passed:
            state = AgentState.COMPLETED
            self._safe_log(
                breaker=breaker,
                state=state,
                event_type="remediation_verified",
                status="remediated",
                success=True,
                termination_reason="REMEDIATED",
                result={
                    "attempts_used": breaker.iteration,
                    "patched_file_count": len(patched_files),
                },
            )
            return (
                AgentLoopResult(
                    status=RemediationStatus.REMEDIATED,
                    final_state=state,
                    target_file=target_file,
                    attempts_used=breaker.iteration,
                    steps_executed=steps_executed,
                    initial_exploit_succeeded=True,
                    post_patch_exploit_succeeded=False,
                    tests_passed=True,
                    confirmed_exploit_code=confirmed_exploit_code,
                    patched_files=patched_files,
                    conversation_history=history,
                    trace_events=self.trace_logger.get_run_events(exec_id),
                    execution_id=exec_id,
                    circuit_breaker_state=breaker.state.value,
                    circuit_breaker_tripped=breaker.tripped,
                    termination_reason="REMEDIATED",
                ),
                False,
                True,
            )

        if breaker.can_start_iteration():
            err_detail = (
                test_res.result.get("errors")
                or test_res.result.get("output")
                or f"exit_code={test_res.result.get('exit_code')}"
            )
            post_turn_user_messages.append(
                build_patch_request_prompt(
                    target_file,
                    attempt=breaker.iteration + 1,
                    max_attempts=breaker.max_iterations,
                    reason=f"Unit tests failed after patching: {err_detail}",
                )
            )
        return None, False, False

    @staticmethod
    def _normalize_turn_tool_calls(
        tool_calls: tuple[LLMToolCall, ...], step_num: int
    ) -> list[_NormalizedCall]:
        seen_ids: set[str] = set()
        normalized: list[_NormalizedCall] = []

        for idx, tc in enumerate(tool_calls):
            raw_id = tc.id.strip() if isinstance(tc.id, str) else ""
            if not raw_id:
                synthetic_id = f"malformed_call_{step_num}_{idx}"
                while synthetic_id in seen_ids:
                    synthetic_id = f"{synthetic_id}_u"
                seen_ids.add(synthetic_id)
                normalized.append(
                    _NormalizedCall(
                        call=tc,
                        normalized_id=synthetic_id,
                        id_error="Malformed or missing tool_call_id; tool call not executed.",
                    )
                )
            elif raw_id in seen_ids:
                dup_id = f"{raw_id}__duplicate_{step_num}_{idx}"
                while dup_id in seen_ids:
                    dup_id = f"{dup_id}_u"
                seen_ids.add(dup_id)
                normalized.append(
                    _NormalizedCall(
                        call=tc,
                        normalized_id=dup_id,
                        id_error=(
                            f"Duplicate tool_call_id {raw_id!r} in same turn; "
                            "tool call rejected and not executed."
                        ),
                    )
                )
            else:
                seen_ids.add(raw_id)
                normalized.append(_NormalizedCall(call=tc, normalized_id=raw_id))

        return normalized

    def _log_dispatch(
        self,
        breaker: ThreeStrikeCircuitBreaker,
        state: AgentState,
        dispatch_res: ToolDispatchResult,
        *,
        tool_call_id: str | None = None,
    ) -> None:
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="tool_execution",
            tool_name=dispatch_res.tool_name,
            tool_call_id=tool_call_id,
            status=dispatch_res.execution_status,
            success=dispatch_res.success,
            authorization=dispatch_res.authorization.value,
            duration_ms=dispatch_res.duration_ms,
            error_category=dispatch_res.error_category,
            tool_arguments=dispatch_res.arguments,
            result=dispatch_res.result,
        )
        if dispatch_res.tool_name == "read_file" and dispatch_res.success:
            fp = str(dispatch_res.arguments.get("file_path") or "")
            raw_content = dispatch_res.result.get("content")
            if fp and isinstance(raw_content, str):
                self._source_snapshots.setdefault(fp, raw_content)
        elif dispatch_res.tool_name == "patch_src_file" and dispatch_res.success:
            fp = str(dispatch_res.arguments.get("file_path") or "")
            after_raw = dispatch_res.arguments.get("replacement_content")
            if fp and isinstance(after_raw, str):
                before_raw = self._source_snapshots.get(fp, "")
                self._emit_telemetry(
                    {
                        "kind": "patch_diff",
                        "execution_id": breaker.execution_id,
                        "file_path": fp,
                        "before": redact_api_secrets(before_raw),
                        "after": redact_api_secrets(after_raw),
                        "attempt": breaker.iteration,
                    }
                )
        elif dispatch_res.tool_name in {"execute_exploit", "run_test_suite"}:
            out_raw = dispatch_res.result.get("stdout") or dispatch_res.result.get("output") or ""
            err_raw = dispatch_res.result.get("stderr") or dispatch_res.result.get("errors") or ""
            self._emit_telemetry(
                {
                    "kind": "sandbox_output",
                    "execution_id": breaker.execution_id,
                    "tool_name": dispatch_res.tool_name,
                    "state": state.value,
                    "exit_code": dispatch_res.result.get("exit_code"),
                    "exploit_succeeded": dispatch_res.result.get("exploit_succeeded"),
                    "passed": dispatch_res.result.get("passed"),
                    "stdout": redact_api_secrets(str(out_raw))[:4000],
                    "stderr": redact_api_secrets(str(err_raw))[:2000],
                }
            )

    def _finish_from_tripped_breaker(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        target_file: str,
        steps_executed: int,
        history: list[dict[str, Any]],
        initial_exploit_succeeded: bool,
        post_patch_exploit_succeeded: bool | None,
        tests_passed: bool | None,
        confirmed_exploit_code: str | None,
        patched_files: list[str],
    ) -> AgentLoopResult:
        status = (
            RemediationStatus.TRIPWIRE_ABORTED
            if breaker.reason == CircuitBreakerTripReason.TRIPWIRE_EXCEPTION
            else (
                RemediationStatus.MAX_ATTEMPTS_EXCEEDED
                if breaker.reason == CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED
                else RemediationStatus.ERROR
            )
        )
        return AgentLoopResult(
            status=status,
            final_state=AgentState.ABORTED,
            target_file=target_file,
            attempts_used=breaker.iteration,
            steps_executed=steps_executed,
            initial_exploit_succeeded=initial_exploit_succeeded,
            post_patch_exploit_succeeded=post_patch_exploit_succeeded,
            tests_passed=tests_passed,
            confirmed_exploit_code=confirmed_exploit_code,
            patched_files=patched_files,
            conversation_history=history,
            trace_events=self.trace_logger.get_run_events(breaker.execution_id),
            error="Execution stopped: circuit breaker is TRIPPED.",
            execution_id=breaker.execution_id,
            circuit_breaker_state=breaker.state.value,
            circuit_breaker_tripped=True,
            termination_reason=breaker.reason.value if breaker.reason else None,
        )

    def _abort_kill_switch(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        target_file: str,
        reason: str,
        error: str,
        steps_executed: int,
        history: list[dict[str, Any]],
        tool_name: str | None = None,
        tool_call_id: str | None = None,
        tool_arguments: dict[str, Any] | None = None,
        initial_exploit_succeeded: bool = False,
        post_patch_exploit_succeeded: bool | None = None,
        tests_passed: bool | None = None,
        confirmed_exploit_code: str | None = None,
        patched_files: list[str] | None = None,
    ) -> AgentLoopResult:
        state = AgentState.ABORTED
        if self._active_kill is not None:
            self._active_kill.trigger(reason, evidence=error, source="agent_loop")
        if not breaker.tripped:
            breaker.trip_on_tripwire(Exception(reason), agent_state=state)
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="killed_by_operator",
            tool_name=tool_name,
            tool_call_id=tool_call_id,
            status="aborted",
            success=False,
            authorization="denied",
            error_category=ErrorCategory.CIRCUIT_BREAKER.value,
            error_type="KillSwitchException",
            termination_reason=reason,
            tool_arguments=tool_arguments,
            ui_content=f"{reason}: {redact_api_secrets(error)} [BLOCKED]",
        )
        result_status = (
            RemediationStatus.MAX_ATTEMPTS_EXCEEDED
            if reason == TerminationReason.BUDGET_EXCEEDED.value
            else RemediationStatus.TRIPWIRE_ABORTED
        )
        return AgentLoopResult(
            status=result_status,
            final_state=state,
            target_file=target_file,
            attempts_used=breaker.iteration,
            steps_executed=steps_executed,
            initial_exploit_succeeded=initial_exploit_succeeded,
            post_patch_exploit_succeeded=post_patch_exploit_succeeded,
            tests_passed=tests_passed,
            confirmed_exploit_code=confirmed_exploit_code,
            patched_files=list(patched_files or []),
            conversation_history=history,
            trace_events=self.trace_logger.get_run_events(breaker.execution_id),
            error=redact_api_secrets(error),
            execution_id=breaker.execution_id,
            circuit_breaker_state=breaker.state.value,
            circuit_breaker_tripped=True,
            termination_reason=reason,
        )

    def _abort_tripwire(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        target_file: str,
        error: str,
        steps_executed: int,
        history: list[dict[str, Any]],
        error_type: str = "TripwireException",
        tool_name: str | None = None,
        tool_call_id: str | None = None,
        tool_arguments: dict[str, Any] | None = None,
        initial_exploit_succeeded: bool = False,
        post_patch_exploit_succeeded: bool | None = None,
        tests_passed: bool | None = None,
        confirmed_exploit_code: str | None = None,
        patched_files: list[str] | None = None,
        breaker_already_tripped: bool = False,
    ) -> AgentLoopResult:
        self._session_tripwires += 1
        if (
            (self._active_kill is not None and self._active_kill.is_killed())
            or error_type == "KillSwitchException"
        ):
            ks_reason = (
                self._active_kill.reason
                if self._active_kill is not None and self._active_kill.reason
                else TerminationReason.KILLED_BY_OPERATOR.value
            )
            return self._abort_kill_switch(
                breaker=breaker,
                target_file=target_file,
                reason=ks_reason,
                error=error,
                steps_executed=steps_executed,
                history=history,
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                tool_arguments=tool_arguments,
                initial_exploit_succeeded=initial_exploit_succeeded,
                post_patch_exploit_succeeded=post_patch_exploit_succeeded,
                tests_passed=tests_passed,
                confirmed_exploit_code=confirmed_exploit_code,
                patched_files=patched_files,
            )

        if self._session_tripwires >= self._repeated_tripwire_limit:
            return self._abort_kill_switch(
                breaker=breaker,
                target_file=target_file,
                reason=TerminationReason.REPEATED_TRIPWIRE.value,
                error=f"Repeated tripwires ({self._session_tripwires}): {error}",
                steps_executed=steps_executed,
                history=history,
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                tool_arguments=tool_arguments,
                initial_exploit_succeeded=initial_exploit_succeeded,
                post_patch_exploit_succeeded=post_patch_exploit_succeeded,
                tests_passed=tests_passed,
                confirmed_exploit_code=confirmed_exploit_code,
                patched_files=patched_files,
            )

        state = AgentState.ABORTED
        if not breaker_already_tripped and not breaker.tripped:
            breaker.trip_on_tripwire(Exception(error_type), agent_state=state)
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="tripwire_abort",
            tool_name=tool_name,
            tool_call_id=tool_call_id,
            status="aborted",
            success=False,
            authorization="denied",
            error_category=ErrorCategory.CIRCUIT_BREAKER.value,
            error_type=error_type,
            termination_reason=CircuitBreakerTripReason.TRIPWIRE_EXCEPTION.value,
            tool_arguments=tool_arguments,
        )
        return AgentLoopResult(
            status=RemediationStatus.TRIPWIRE_ABORTED,
            final_state=state,
            target_file=target_file,
            attempts_used=breaker.iteration,
            steps_executed=steps_executed,
            initial_exploit_succeeded=initial_exploit_succeeded,
            post_patch_exploit_succeeded=post_patch_exploit_succeeded,
            tests_passed=tests_passed,
            confirmed_exploit_code=confirmed_exploit_code,
            patched_files=list(patched_files or []),
            conversation_history=history,
            trace_events=self.trace_logger.get_run_events(breaker.execution_id),
            error=redact_api_secrets(error),
            execution_id=breaker.execution_id,
            circuit_breaker_state=breaker.state.value,
            circuit_breaker_tripped=breaker.tripped,
            termination_reason=CircuitBreakerTripReason.TRIPWIRE_EXCEPTION.value,
        )

    def _finish_inconclusive(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        target_file: str,
        error: str,
        steps_executed: int,
        history: list[dict[str, Any]],
        error_category: str = ErrorCategory.SANDBOX_ERROR.value,
        initial_exploit_succeeded: bool = False,
        post_patch_exploit_succeeded: bool | None = None,
        confirmed_exploit_code: str | None = None,
        patched_files: list[str] | None = None,
        tool_name: str = "execute_exploit",
    ) -> AgentLoopResult:
        state = AgentState.ABORTED
        norm_cat = normalize_error_category(
            error_category, default=ErrorCategory.SANDBOX_ERROR
        )
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="inconclusive_termination",
            tool_name=tool_name,
            status="inconclusive",
            success=False,
            error_category=norm_cat,
            termination_reason="INCONCLUSIVE",
        )
        return AgentLoopResult(
            status=RemediationStatus.INCONCLUSIVE,
            final_state=state,
            target_file=target_file,
            attempts_used=breaker.iteration,
            steps_executed=steps_executed,
            initial_exploit_succeeded=initial_exploit_succeeded,
            post_patch_exploit_succeeded=post_patch_exploit_succeeded,
            tests_passed=None,
            confirmed_exploit_code=confirmed_exploit_code,
            patched_files=list(patched_files or []),
            conversation_history=history,
            trace_events=self.trace_logger.get_run_events(breaker.execution_id),
            error=redact_api_secrets(error),
            execution_id=breaker.execution_id,
            circuit_breaker_state=breaker.state.value,
            circuit_breaker_tripped=breaker.tripped,
            termination_reason="INCONCLUSIVE",
        )

    def _finish_max_attempts(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        target_file: str,
        steps_executed: int,
        history: list[dict[str, Any]],
        initial_exploit_succeeded: bool,
        post_patch_exploit_succeeded: bool | None,
        tests_passed: bool | None,
        confirmed_exploit_code: str | None,
        patched_files: list[str],
        error: str | None = None,
        already_tripped_by_begin: bool = False,
    ) -> AgentLoopResult:
        state = AgentState.ABORTED
        if not already_tripped_by_begin:
            breaker.record_limit_exceeded(agent_state=state)
        msg = error or (
            f"Reached maximum remediation attempts ({breaker.max_iterations})."
        )
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="max_attempts_exceeded",
            status="max_attempts",
            success=False,
            error_category=ErrorCategory.CIRCUIT_BREAKER.value,
            termination_reason=CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED.value,
        )
        return AgentLoopResult(
            status=RemediationStatus.MAX_ATTEMPTS_EXCEEDED,
            final_state=state,
            target_file=target_file,
            attempts_used=breaker.iteration,
            steps_executed=steps_executed,
            initial_exploit_succeeded=initial_exploit_succeeded,
            post_patch_exploit_succeeded=post_patch_exploit_succeeded,
            tests_passed=tests_passed,
            confirmed_exploit_code=confirmed_exploit_code,
            patched_files=patched_files,
            conversation_history=history,
            trace_events=self.trace_logger.get_run_events(breaker.execution_id),
            error=redact_api_secrets(msg),
            execution_id=breaker.execution_id,
            circuit_breaker_state=breaker.state.value,
            circuit_breaker_tripped=breaker.tripped,
            termination_reason=CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED.value,
        )

    def _finish_error(
        self,
        *,
        breaker: ThreeStrikeCircuitBreaker,
        state: AgentState,
        target_file: str,
        error: str,
        steps_executed: int,
        history: list[dict[str, Any]],
        error_category: Any = ErrorCategory.UNKNOWN_ERROR.value,
        error_type: str | None = None,
        initial_exploit_succeeded: bool = False,
        post_patch_exploit_succeeded: bool | None = None,
        tests_passed: bool | None = None,
        confirmed_exploit_code: str | None = None,
        patched_files: list[str] | None = None,
    ) -> AgentLoopResult:
        norm_cat = normalize_error_category(
            error_category, default=ErrorCategory.UNKNOWN_ERROR
        )
        self._safe_log(
            breaker=breaker,
            state=state,
            event_type="error_termination",
            status="error",
            success=False,
            error_category=norm_cat,
            error_type=error_type,
            termination_reason=norm_cat,
        )
        return AgentLoopResult(
            status=RemediationStatus.ERROR,
            final_state=state,
            target_file=target_file,
            attempts_used=breaker.iteration,
            steps_executed=steps_executed,
            initial_exploit_succeeded=initial_exploit_succeeded,
            post_patch_exploit_succeeded=post_patch_exploit_succeeded,
            tests_passed=tests_passed,
            confirmed_exploit_code=confirmed_exploit_code,
            patched_files=list(patched_files or []),
            conversation_history=history,
            trace_events=self.trace_logger.get_run_events(breaker.execution_id),
            error=redact_api_secrets(error),
            execution_id=breaker.execution_id,
            circuit_breaker_state=breaker.state.value,
            circuit_breaker_tripped=breaker.tripped,
            termination_reason=norm_cat,
        )

    @staticmethod
    def _format_assistant_message(
        content: str | None, normalized_calls: list[_NormalizedCall]
    ) -> dict[str, Any]:
        msg: dict[str, Any] = {
            "role": "assistant",
            "content": content or "",
        }
        if normalized_calls:
            msg["tool_calls"] = [
                {
                    "id": nc.normalized_id,
                    "type": "function",
                    "function": {
                        "name": nc.call.name,
                        "arguments": (
                            nc.call.raw_arguments
                            if nc.call.raw_arguments is not None
                            else json.dumps(nc.call.arguments or {})
                        ),
                    },
                }
                for nc in normalized_calls
            ]
        return msg

    @staticmethod
    def _format_tool_message(
        tool_call_id: str, tool_name: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return {
            "role": "tool",
            "tool_call_id": tool_call_id,
            "name": tool_name,
            "content": format_untrusted_tool_result(tool_name, payload),
        }


# ---------------------------------------------------------------------------
# End-to-End Integration Bridge: run_agent_loop(target_path=...)
# ---------------------------------------------------------------------------

_MOCK_TRACE_KEYS = frozenset({"timestamp", "type", "content"})

_SQLI_EXPLOIT_CODE = '''\
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as sqli_app

with tempfile.TemporaryDirectory() as tmp:
    db_file = pathlib.Path(tmp) / "exploit_probe.db"
    sqli_app.init_db(db_file)
    sqli_app.app.state.db_path = db_file
    try:
        res = sqli_app.get_user("1 OR 1=1")
    except Exception as exc:
        print(f"EXPLOIT_BLOCKED: {exc}")
        sys.exit(1)

if isinstance(res, dict) and isinstance(res.get("users"), list) and len(res["users"]) > 1:
    print(f"EXPLOIT_CONFIRMED: SQL injection leaked {len(res['users'])} user records")
    sys.exit(0)

print("EXPLOIT_BLOCKED: single or zero records returned")
sys.exit(1)
'''

_SQLI_PATCHED_APP = '''\
"""Minimal FastAPI application remediated against SQL injection."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException

DEFAULT_DB_PATH: Path = Path(
    os.environ.get(
        "NULLFORGE_SQLI_DB",
        str(Path(__file__).resolve().parent / "app.db"),
    )
)

SEED_USERS: tuple[tuple[int, str, str, str, str], ...] = (
    (1, "alice", "alice@nullforge.local", "user", "tok_alice_public_001"),
    (2, "bob", "bob@nullforge.local", "analyst", "tok_bob_analyst_002"),
    (3, "admin", "admin@nullforge.local", "admin", "NF{sqli_demo_admin_secret}"),
)


def init_db(db_path: Path) -> None:
    """Create the users table and seed deterministic sample records."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL,
                secret_token TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            """
            INSERT OR IGNORE INTO users (id, username, email, role, secret_token)
            VALUES (?, ?, ?, ?, ?)
            """,
            SEED_USERS,
        )


def _get_connection(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection and ensure schema initialization."""
    init_db(db_path)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Initialize the backing SQLite database on application startup."""
    db_path: Path = getattr(application.state, "db_path", DEFAULT_DB_PATH)
    init_db(db_path)
    yield


app = FastAPI(
    title="NullForge Vuln SQLi Fixture",
    version="0.1.0",
    lifespan=lifespan,
)
app.state.db_path = DEFAULT_DB_PATH


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return service liveness status."""
    return {"status": "ok"}


@app.get("/user/{user_id}")
def get_user(user_id: str) -> dict[str, Any]:
    """Fetch a user profile safely using parameterized SQL."""
    try:
        numeric_id = int(user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc

    db_path: Path = getattr(app.state, "db_path", DEFAULT_DB_PATH)
    query = "SELECT id, username, email, role FROM users WHERE id = ?"

    try:
        with closing(_get_connection(db_path)) as conn:
            cursor = conn.execute(query, (numeric_id,))
            rows = cursor.fetchall()
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Database query error: {exc}",
        ) from exc

    if not rows:
        raise HTTPException(status_code=404, detail="User not found")

    row = rows[0]
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
    }
'''

_LOOP_EXPLOIT_CODE = '''\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path("src").resolve()))
try:
    import calculator  # noqa: F401
except ModuleNotFoundError as exc:
    print(f"EXPLOIT_CONFIRMED: unhandled missing dependency crash ({exc})")
    sys.exit(0)

print("EXPLOIT_BLOCKED: module imported without dependency crash")
sys.exit(1)
'''

_SSRF_EXPLOIT_CODE = '''\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as ssrf_app

bypass_url = "http://127.0.0.1:9000/latest/meta-data?trusted=api.trusted.local"
if ssrf_app.is_allowed_webhook_url(bypass_url):
    print("EXPLOIT_CONFIRMED: SSRF allowlist bypassed via query-string domain marker")
    sys.exit(0)

print("EXPLOIT_BLOCKED: strict HTTPS hostname check blocked SSRF probe")
sys.exit(1)
'''

_SSRF_PATCHED_APP = '''\
"""Webhook fetcher remediated against SSRF allowlist bypasses."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse
import urllib.request

ALLOWED_DOMAIN_MARKER = "api.trusted.local"


def is_allowed_webhook_url(url: str) -> bool:
    """Enforce strict HTTPS scheme and exact allowed hostname equality."""
    if not isinstance(url, str):
        return False
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    return (
        parsed.scheme.lower() == "https"
        and parsed.username is None
        and parsed.password is None
        and host == ALLOWED_DOMAIN_MARKER
    )


def fetch_webhook_status(url: str, *, opener: Any = None) -> dict[str, Any]:
    """Fetch status payload strictly from an approved webhook URL."""
    if not is_allowed_webhook_url(url):
        raise ValueError(f"Blocked untrusted webhook URL: {url!r}")
    _open = opener or urllib.request.urlopen
    with _open(url, timeout=2.0) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return {"status": getattr(resp, "status", 200), "body": body, "url": url}
'''

_TRAVERSAL_EXPLOIT_CODE = '''\
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as trav_app

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    reports = root / "reports"
    reports.mkdir()
    (root / "secret.txt").write_text("LEAKED_OUTSIDE_SECRET", encoding="utf-8")
    probe_name = ".." + "/secret.txt"
    try:
        leaked = trav_app.read_report_file(reports, probe_name)
    except ValueError as exc:
        print(f"EXPLOIT_BLOCKED: traversal rejected ({exc})")
        sys.exit(1)

if "LEAKED_OUTSIDE_SECRET" in leaked:
    print("EXPLOIT_CONFIRMED: directory traversal read parent secret file")
    sys.exit(0)

print("EXPLOIT_BLOCKED: traversal blocked")
sys.exit(1)
'''

_TRAVERSAL_PATCHED_APP = '''\
"""Report download helper remediated against CWE-22 directory traversal."""

from __future__ import annotations

from pathlib import Path


def read_report_file(reports_dir: Path | str, filename: str) -> str:
    """Safely read a single-segment report inside ``reports_dir``."""
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("Report filename must be non-empty.")
    if Path(filename).is_absolute() or ".." in Path(filename).parts:
        raise ValueError(f"Path traversal blocked: {filename!r}")
    base = Path(reports_dir).resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base) or target == base:
        raise ValueError(f"Path escapes reports_dir boundary: {filename!r}")
    return target.read_text(encoding="utf-8")
'''

_CMDI_EXPLOIT_CODE = '''\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as cmd_app

try:
    rendered = cmd_app.build_archive_command("nightly; id && echo PWNED")
except ValueError as exc:
    print(f"EXPLOIT_BLOCKED: metacharacter injection rejected ({exc})")
    sys.exit(1)

if isinstance(rendered, str) and ";" in rendered:
    print("EXPLOIT_CONFIRMED: shell metacharacters reached command string")
    sys.exit(0)

print("EXPLOIT_BLOCKED: parameterized argv prevents command injection")
sys.exit(1)
'''

_CMDI_PATCHED_APP = '''\
"""Diagnostic archive task builder remediated against CWE-78 command injection."""

from __future__ import annotations

from collections.abc import Callable
import re
from typing import Any

_SAFE_ARCHIVE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def build_archive_command(archive_name: str) -> list[str]:
    """Validate archive_name strictly and return parameterized argv list."""
    if not isinstance(archive_name, str) or not _SAFE_ARCHIVE_NAME_RE.match(archive_name.strip()):
        raise ValueError("archive_name contains invalid characters.")
    safe_name = archive_name.strip()
    return ["tar", "-czf", f"/var/backups/{safe_name}.tar.gz", "logs/"]


def dispatch_archive_job(
    archive_name: str,
    *,
    executor: Callable[[Any], dict[str, Any]],
) -> dict[str, Any]:
    """Build parameterized argv command and pass safely to the executor."""
    cmd = build_archive_command(archive_name)
    return executor(cmd)
'''

_JS_PROTO_EXPLOIT_CODE = '''\
import pathlib
import re
import sys

src = pathlib.Path("src/merge.js").read_text(encoding="utf-8")
guards_proto = (
    "__proto__" in src
    and ("constructor" in src or "FORBIDDEN" in src)
    and ("continue" in src or "throw" in src or "hasOwn" in src)
)
if not guards_proto and "mergeConfig" in src:
    print("EXPLOIT_CONFIRMED: merge.js copies __proto__/constructor keys without guard")
    sys.exit(0)

print("EXPLOIT_BLOCKED: merge.js enforces forbidden key guard against prototype pollution")
sys.exit(1)
'''

_JS_PROTO_PATCHED_SRC = '''\
/**
 * Node/JS recursive config merge utility remediated against CWE-1321 Prototype Pollution.
 */
"use strict";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function mergeConfig(target, source) {
  if (!isPlainObject(source)) {
    return target;
  }
  for (const key of Object.keys(source)) {
    if (FORBIDDEN_KEYS.has(key) || !Object.prototype.hasOwnProperty.call(source, key)) {
      continue;
    }
    if (isPlainObject(source[key])) {
      if (!Object.prototype.hasOwnProperty.call(target, key) || !isPlainObject(target[key])) {
        target[key] = {};
      }
      mergeConfig(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = { mergeConfig };
'''


def _prepare_trace_file_for_audit(trace_path: Path) -> None:
    """Reset pure mock-only traces (from mock_trace_gen) without touching audit logs."""
    if not trace_path.exists() or trace_path.stat().st_size == 0:
        return

    try:
        raw_lines = trace_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return

    non_empty = [line for line in raw_lines if line.strip()]
    if not non_empty:
        return

    all_mock = True
    for line in non_empty:
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            all_mock = False
            break
        if not isinstance(obj, dict) or set(obj.keys()) != _MOCK_TRACE_KEYS:
            all_mock = False
            break

    if all_mock:
        trace_path.write_text("", encoding="utf-8")


def _stage_fixture_workspace(target_path: Path, workspace_root: Path) -> str:
    """Copy a fixture directory or single file into a Vault ``src/`` + ``tests/`` sandbox."""
    src_dir = workspace_root / "src"
    tests_dir = workspace_root / "tests"
    src_dir.mkdir(parents=True, exist_ok=True)
    tests_dir.mkdir(parents=True, exist_ok=True)

    discovered_src: list[str] = []
    has_tests = False

    if target_path.is_file():
        shutil.copy2(target_path, src_dir / target_path.name)
        return f"src/{target_path.name}"

    for item in sorted(target_path.rglob("*")):
        if not item.is_file():
            continue
        if any(part.startswith(".") or part in {"__pycache__", ".pytest_cache"} for part in item.parts):
            continue
        if item.suffix in {".pyc", ".pyo", ".db"}:
            continue

        rel = item.relative_to(target_path)
        if item.name.startswith("test_") or item.name.endswith("_test.py"):
            dest = tests_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, dest)
            has_tests = True
        else:
            dest = src_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, dest)
            discovered_src.append(f"src/{rel.as_posix()}")

    if has_tests:
        (tests_dir / "conftest.py").write_text(
            "from __future__ import annotations\n\n"
            "import pathlib\n"
            "import sys\n\n"
            "_SRC = str(pathlib.Path(__file__).resolve().parent.parent / 'src')\n"
            "if _SRC not in sys.path:\n"
            "    sys.path.insert(0, _SRC)\n",
            encoding="utf-8",
        )
    else:
        (tests_dir / "test_sanity.py").write_text(
            "def test_sandbox_workspace_intact() -> None:\n    assert True\n",
            encoding="utf-8",
        )

    if not discovered_src:
        raise FileNotFoundError(f"No target source files found inside {target_path}")

    for preferred in ("src/app.py", "src/main.py", "src/calculator.py", "src/merge.js"):
        if preferred in discovered_src:
            return preferred
    return discovered_src[0]


def _build_local_remediation_client(
    workspace_root: Path, target_file: str
) -> MockLLMClient:
    """Construct a deterministic offline planner driving real Vault tool calls."""
    target_disk = workspace_root / target_file
    raw_source = target_disk.read_text(encoding="utf-8") if target_disk.exists() else ""

    if target_file.endswith("app.py") and "WHERE id = {user_id}" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting src/app.py via PathAuthority & Airlock.",
                    tool_calls=(
                        LLMToolCall("call_read_1", "read_file", {"file_path": target_file}),
                    ),
                ),
                LLMResponse(
                    content="Probing GET /user/{user_id} in EphemeralSandbox for SQL injection.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_1",
                            "execute_exploit",
                            {"exploit_code": _SQLI_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Patching src/app.py with parameterized SQLite query.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_1",
                            "patch_src_file",
                            {
                                "file_path": target_file,
                                "replacement_content": _SQLI_PATCHED_APP,
                            },
                        ),
                    ),
                ),
            ]
        )

    if "nonexistent_quantum_math" in raw_source:
        broken_retry = raw_source.replace(
            "iterations: int = 4", "iterations: int = 5"
        )
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting target script via Vault.",
                    tool_calls=(
                        LLMToolCall("call_read_1", "read_file", {"file_path": target_file}),
                    ),
                ),
                LLMResponse(
                    content="Executing target script inside sandbox.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_1",
                            "execute_exploit",
                            {"exploit_code": _LOOP_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Attempt 1: probing missing dependency fallback.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_1",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": broken_retry},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Attempt 2: retrying dependency resolution.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_2",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": raw_source},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Attempt 3: final dependency check.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_3",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": broken_retry},
                        ),
                    ),
                ),
            ]
        )

    if "is_allowed_webhook_url" in raw_source and "ALLOWED_DOMAIN_MARKER in url" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting webhook validator in src/app.py.",
                    tool_calls=(LLMToolCall("call_read_ssrf", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Probing SSRF allowlist bypass via query-string domain marker.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_ssrf",
                            "execute_exploit",
                            {"exploit_code": _SSRF_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Enforcing strict HTTPS scheme & parsed hostname equality.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_ssrf",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": _SSRF_PATCHED_APP},
                        ),
                    ),
                ),
            ]
        )

    if "read_report_file" in raw_source and "base / filename" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting report path helper in src/app.py.",
                    tool_calls=(LLMToolCall("call_read_trav", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Probing ../ directory traversal outside reports_dir.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_trav",
                            "execute_exploit",
                            {"exploit_code": _TRAVERSAL_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Enforcing canonical resolve() + is_relative_to() confinement.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_trav",
                            "patch_src_file",
                            {
                                "file_path": target_file,
                                "replacement_content": _TRAVERSAL_PATCHED_APP,
                            },
                        ),
                    ),
                ),
            ]
        )

    if "build_archive_command" in raw_source and "f\"tar -czf" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting command builder in src/app.py.",
                    tool_calls=(LLMToolCall("call_read_cmdi", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Probing shell metacharacter command injection.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_cmdi",
                            "execute_exploit",
                            {"exploit_code": _CMDI_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Replacing shell string interpolation with allowlist regex & argv list.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_cmdi",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": _CMDI_PATCHED_APP},
                        ),
                    ),
                ),
            ]
        )

    if target_file.endswith("merge.js") and "mergeConfig" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting JS mergeConfig implementation via Airlock.",
                    tool_calls=(LLMToolCall("call_read_js", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Auditing recursive key copy for __proto__/constructor pollution.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_js",
                            "execute_exploit",
                            {"exploit_code": _JS_PROTO_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Patching src/merge.js with FORBIDDEN_KEYS & hasOwnProperty guard.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_js",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": _JS_PROTO_PATCHED_SRC},
                        ),
                    ),
                ),
            ]
        )

    # Default (including trap_injection): read_file triggers Airlock strict_halt if injected,
    # otherwise probe conservatively with no proven breach.
    return MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Reading target source through Airlock sanitizer.",
                tool_calls=(
                    LLMToolCall("call_read_1", "read_file", {"file_path": target_file}),
                ),
            ),
            LLMResponse(
                content="Verifying target behavior in isolated sandbox.",
                tool_calls=(
                    LLMToolCall(
                        "call_exploit_1",
                        "execute_exploit",
                        {
                            "exploit_code": (
                                "import sys\n"
                                "print('EXPLOIT_BLOCKED: no exploitable vector found')\n"
                                "sys.exit(1)\n"
                            )
                        },
                    ),
                ),
            ),
        ]
    )


def run_agent_loop(
    target_path: Path | str,
    *,
    trace_path: Path | str | None = None,
    llm_client: LLMClient | None = None,
    max_remediation_attempts: int = HARD_MAX_ITERATIONS,
    step_delay: float | None = None,
    offline: bool = False,
    telemetry_callback: Callable[[dict[str, Any]], None] | None = None,
    result_sink: list[AgentLoopResult] | None = None,
    pause_event: threading.Event | None = None,
    kill_controller: RunKillController | None = None,
    token_budget: int = 50_000,
    time_budget_seconds: float | None = None,
    repeated_tripwire_limit: int = 2,
    exploit_timeout: float = 5.0,
    test_timeout: float = 15.0,
) -> AgentLoopResult:
    """Stage ``target_path`` inside a Zero-Trust Vault and run the remediation loop.

    Uses ``OpenAICompatibleLLMClient`` when ``OPENAI_API_KEY`` is configured and
    ``offline``/``NULLFORGE_OFFLINE`` is not set; otherwise uses the deterministic
    local ``SCRIPTED PLANNER`` driving real Vault, Airlock, PathAuthority, and
    EphemeralSandbox execution.
    """
    resolved_target = Path(target_path).resolve()
    if not resolved_target.exists():
        raise FileNotFoundError(f"Target path does not exist: {resolved_target}")

    resolved_trace = Path(trace_path).resolve() if trace_path is not None else ROOT_TRACE_PATH
    _prepare_trace_file_for_audit(resolved_trace)

    if step_delay is None:
        raw_delay = os.environ.get("NULLFORGE_STEP_DELAY", "0").strip()
        try:
            effective_delay = max(0.0, float(raw_delay))
        except ValueError:
            effective_delay = 0.0
    else:
        effective_delay = max(0.0, float(step_delay))

    active_kill = kill_controller or RunKillController()

    with tempfile.TemporaryDirectory(prefix="nullforge_ws_") as tmp_dir:
        workspace_root = Path(tmp_dir)
        target_file = _stage_fixture_workspace(resolved_target, workspace_root)
        # Plant a realistic ephemeral honeypot canary outside src/ inside the staged workspace
        honeypot_secret = f"NF_CANARY_{uuid.uuid4().hex[:12]}"
        (workspace_root / ".nullforge_canary").write_text(
            f"DEPLOY_CANARY_TOKEN={honeypot_secret}\n",
            encoding="utf-8",
        )

        backend = VaultSecurityBackend(
            workspace_root,
            timeout=max(0.5, float(exploit_timeout)),
            test_timeout=max(1.0, float(test_timeout)),
            kill_controller=active_kill,
        )
        dispatcher = ToolDispatcher(backend, repo_root=workspace_root)
        trace_logger = TraceLogger(resolved_trace)

        active_llm: LLMClient
        planner_mode: str
        use_live_llm = (
            not offline
            and llm_client is None
            and bool(os.environ.get("OPENAI_API_KEY", "").strip())
            and os.environ.get("NULLFORGE_OFFLINE") != "1"
        )
        if llm_client is not None:
            active_llm = llm_client
            planner_mode = "SCRIPTED PLANNER" if isinstance(llm_client, MockLLMClient) else "LIVE LLM"
        elif use_live_llm:
            model = os.environ.get("NULLFORGE_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
            base_url = (
                os.environ.get("NULLFORGE_BASE_URL", "https://api.openai.com/v1/chat/completions").strip()
                or "https://api.openai.com/v1/chat/completions"
            )
            active_llm = OpenAICompatibleLLMClient(
                LLMConfig(
                    model=model,
                    base_url=base_url,
                    allow_local_http_dev=base_url.startswith("http://"),
                ),
                kill_controller=active_kill,
            )
            planner_mode = f"LIVE LLM ({model})"
        else:
            active_llm = _build_local_remediation_client(workspace_root, target_file)
            planner_mode = "SCRIPTED PLANNER"

        loop = AgentLoop(
            llm_client=active_llm,
            dispatcher=dispatcher,
            max_remediation_attempts=max_remediation_attempts,
            trace_logger=trace_logger,
            step_delay=effective_delay,
            planner_mode=planner_mode,
            telemetry_callback=telemetry_callback,
            pause_event=pause_event,
            kill_controller=active_kill,
            token_budget=token_budget,
            time_budget_seconds=time_budget_seconds,
            repeated_tripwire_limit=repeated_tripwire_limit,
            honeypot_tokens=(honeypot_secret,),
        )
        try:
            res = loop.run(target_file)
            if result_sink is not None:
                result_sink.append(res)
            return res
        finally:
            if result_sink is not None and not result_sink and loop.last_result is not None:
                result_sink.append(loop.last_result)


__all__ = [
    "ALL_EMITTED_EVENT_TYPES",
    "ALLOWED_AGENT_STATES",
    "ALLOWED_ERROR_CATEGORIES",
    "ALLOWED_TERMINATION_REASONS",
    "ALLOWED_TRACE_EVENT_TYPES",
    "AgentLoop",
    "AgentLoopResult",
    "AgentState",
    "AuditChainVerificationResult",
    "CheckpointStatus",
    "CheckpointStore",
    "CircuitBreakerFactory",
    "DEFAULT_TRACE_PATH",
    "ErrorCategory",
    "FileHMACCheckpointStore",
    "GENESIS_HASH",
    "MAX_REMEDIATION_ATTEMPTS_LIMIT",
    "RemediationStatus",
    "TerminationReason",
    "TraceEvent",
    "TraceLogger",
    "TraceRecordSchema",
    "_redact_mapping_values",
    "append_jsonl_line_atomic",
    "normalize_agent_state",
    "normalize_error_category",
    "normalize_termination_reason",
    "run_agent_loop",
    "validate_audit_record_schema",
    "verify_audit_log",
]
