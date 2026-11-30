"""Run-scoped, tamper-evident JSONL trace logger and audit verifier for NullForge."""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any, TypedDict

from nullforge.agent.adapters import (
    ALLOWED_AGENT_STATES,
    ALLOWED_ERROR_CATEGORIES,
    ALLOWED_TELEMETRY_AGENT_STATES,
    ALLOWED_TERMINATION_REASONS,
    SAFE_UNKNOWN_AGENT_STATE,
    AgentState,
    AuthorizationStatus,
    ErrorCategory,
    TerminationReason,
    normalize_agent_state,
    normalize_error_category,
    normalize_termination_reason,
)
from nullforge.agent.circuit_breaker import (
    ALLOWED_CIRCUIT_BREAKER_EVENT_TYPES,
    ALLOWED_TRACE_EVENT_TYPES,
    ALLOWED_TRACE_STATUSES,
    CB_RECORD_TOP_KEYS,
    EVENT_SPEC_BY_TYPE,
    GENESIS_HASH,
    RECORD_SCHEMA_VERSION,
    TRACE_RECORD_TOP_KEYS,
    AuditLoggingError,
    CheckpointError,
    CheckpointSignatureError,
    CheckpointStatus,
    CheckpointStore,
    CheckpointUnavailableError,
    CircuitBreakerEvent,
    FileHMACCheckpointStore,
    TrustedCheckpoint,
    append_audit_record_atomic,
    append_jsonl_line_atomic,
    canonical_record_json,
    compute_record_hash,
    derive_default_log_id,
    utc_timestamp_z,
    validate_audit_record_schema,
)
from nullforge.agent.llm_client import redact_api_secrets
from nullforge.agent.tool_dispatcher import normalize_execution_status
from nullforge.agent.tools import ALLOWED_TOOL_NAMES

DEFAULT_TRACE_PATH = Path("trace.jsonl")

_VALID_AUTH_STRINGS = frozenset(s.value for s in AuthorizationStatus)
_SAFE_TRACE_STATUSES = ALLOWED_TRACE_STATUSES

ALL_EMITTED_EVENT_TYPES: frozenset[str] = (
    ALLOWED_TRACE_EVENT_TYPES | ALLOWED_CIRCUIT_BREAKER_EVENT_TYPES
)

_SAFE_CALL_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_ERROR_TYPE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,63}$")
_SAFE_EXEC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_SENSITIVE_KEY_FRAGMENTS = (
    "api_key",
    "apikey",
    "secret",
    "token",
    "access_token",
    "password",
    "passwd",
    "credential",
    "auth",
    "private_key",
    "environ",
    "cookie",
    "session",
)


class TraceRecordSchema(TypedDict, total=False):
    """Documented JSONL record contract for Developer 3 observability ingestion."""

    schema_version: str
    sequence: int
    prev_hash: str
    record_hash: str
    timestamp: str
    type: str
    content: str
    execution_id: str
    event_type: str
    state: str
    agent_state: str | None
    circuit_breaker_state: str | None
    iteration: int | None
    max_iterations: int | None
    tool_name: str | None
    tool_call_id: str | None
    status: str | None
    success: bool | None
    authorization: str | None
    duration_ms: float | None
    error_category: str | None
    error_type: str | None
    termination_reason: str | None
    reason: str | None
    tripped: bool | None
    exception_type: str | None
    tool_arguments: dict[str, Any] | None
    result: dict[str, Any] | None


def _redact_mapping_values(obj: Any) -> Any:
    """Recursively scrub sensitive keys and secret patterns in trace metadata."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for key, value in obj.items():
            key_str = str(key)
            key_lower = key_str.lower()
            if (
                any(frag in key_lower for frag in _SENSITIVE_KEY_FRAGMENTS)
                and key_lower != "authorization"
            ) or key_lower == "env":
                cleaned[key_str] = "[REDACTED_SECRET]"
            else:
                cleaned[key_str] = _redact_mapping_values(value)
        return cleaned
    if isinstance(obj, list):
        return [_redact_mapping_values(item) for item in obj]
    if isinstance(obj, tuple):
        return [_redact_mapping_values(item) for item in obj]
    if isinstance(obj, str):
        return redact_api_secrets(obj)
    return obj


def _short_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def _sanitize_execution_id(execution_id: str | None) -> str:
    if isinstance(execution_id, str) and _SAFE_EXEC_ID_RE.match(execution_id):
        return execution_id
    return "unscoped"


def _sanitize_trace_tool_name(tool_name: str | None) -> str | None:
    if tool_name is None:
        return None
    if isinstance(tool_name, str) and tool_name in ALLOWED_TOOL_NAMES:
        return tool_name
    return "UNKNOWN_TOOL"


def _sanitize_trace_tool_call_id(tool_call_id: str | None) -> str | None:
    if tool_call_id is None:
        return None
    if isinstance(tool_call_id, str) and _SAFE_CALL_ID_RE.match(tool_call_id):
        return tool_call_id
    return f"sanitized_id_{_short_sha256(str(tool_call_id))}"


def _normalize_trace_status(status: str | None) -> str | None:
    if status is None:
        return None
    if isinstance(status, str):
        cand = status.strip().lower()
        if cand in _SAFE_TRACE_STATUSES:
            return cand
    return "unknown"


def _normalize_trace_authorization(auth: str | None) -> str | None:
    if auth is None:
        return None
    if isinstance(auth, str) and auth in _VALID_AUTH_STRINGS:
        return auth
    return AuthorizationStatus.UNKNOWN.value


def _normalize_trace_cb_state(cb_state: str | None) -> str | None:
    if cb_state is None:
        return None
    if cb_state in {"CLOSED", "TRIPPED"}:
        return cb_state
    return None


def _safe_tool_args_metadata(
    tool_name: str | None, args: dict[str, Any] | None
) -> dict[str, Any] | None:
    if args is None:
        return None
    if tool_name == "read_file":
        fp = args.get("file_path")
        return {"file_path": redact_api_secrets(fp[:260])} if isinstance(fp, str) else {}
    if tool_name == "patch_src_file":
        meta: dict[str, Any] = {}
        fp = args.get("file_path")
        if isinstance(fp, str):
            meta["file_path"] = redact_api_secrets(fp[:260])
        content = args.get("replacement_content")
        if isinstance(content, str):
            meta["replacement_bytes"] = len(content.encode("utf-8"))
            meta["replacement_sha256_prefix"] = _short_sha256(content)
        return meta
    if tool_name == "execute_exploit":
        code = args.get("exploit_code")
        if isinstance(code, str):
            return {
                "exploit_bytes": len(code.encode("utf-8")),
                "exploit_sha256_prefix": _short_sha256(code),
            }
        return {}
    if tool_name == "run_test_suite":
        return {}
    return {"argument_count": len(args)}


def _safe_tool_result_metadata(
    tool_name: str | None,
    result: dict[str, Any] | None,
    *,
    normalized_status: str | None = None,
    normalized_auth: str | None = None,
) -> dict[str, Any] | None:
    if result is None:
        return None
    if tool_name == "read_file":
        content = result.get("content")
        return {
            "success": result.get("success") is True,
            "authorization": normalized_auth
            or _normalize_trace_authorization(result.get("authorization")),
            "status": normalized_status
            or normalize_execution_status(result.get("status"), default="unknown"),
            "content_bytes": len(content.encode("utf-8")) if isinstance(content, str) else 0,
        }
    if tool_name == "patch_src_file":
        return {
            "success": result.get("success") is True,
            "authorization": normalized_auth
            or _normalize_trace_authorization(result.get("authorization")),
            "status": normalized_status
            or normalize_execution_status(result.get("status"), default="unknown"),
        }
    if tool_name == "execute_exploit":
        stdout = result.get("stdout")
        stderr = result.get("stderr")
        exit_code = result.get("exit_code")
        exploit_ok = result.get("exploit_succeeded")
        ver_valid = result.get("verification_valid")
        return {
            "authorization": normalized_auth
            or _normalize_trace_authorization(result.get("authorization")),
            "status": normalized_status
            or normalize_execution_status(result.get("status"), default="unknown"),
            "exit_code": exit_code if (isinstance(exit_code, int) and not isinstance(exit_code, bool)) else None,
            "exploit_succeeded": exploit_ok if isinstance(exploit_ok, bool) else None,
            "verification_valid": ver_valid if isinstance(ver_valid, bool) else None,
            "stdout_bytes": len(stdout.encode("utf-8")) if isinstance(stdout, str) else 0,
            "stderr_bytes": len(stderr.encode("utf-8")) if isinstance(stderr, str) else 0,
        }
    if tool_name == "run_test_suite":
        out = result.get("output")
        err = result.get("errors")
        passed = result.get("passed")
        exit_code = result.get("exit_code")
        return {
            "authorization": normalized_auth
            or _normalize_trace_authorization(result.get("authorization")),
            "status": normalized_status or "unknown",
            "passed": passed if isinstance(passed, bool) else None,
            "exit_code": exit_code if (isinstance(exit_code, int) and not isinstance(exit_code, bool)) else None,
            "output_bytes": len(out.encode("utf-8")) if isinstance(out, str) else 0,
            "errors_bytes": len(err.encode("utf-8")) if isinstance(err, str) else 0,
        }

    safe_lifecycle: dict[str, Any] = {}
    if "target_file" in result and isinstance(result["target_file"], str):
        safe_lifecycle["target_file"] = redact_api_secrets(result["target_file"][:260])
    if "max_attempts" in result and isinstance(result["max_attempts"], int):
        safe_lifecycle["max_attempts"] = result["max_attempts"]
    if "execution_id" in result and isinstance(result["execution_id"], str):
        safe_lifecycle["execution_id"] = _sanitize_execution_id(result["execution_id"])
    if "tool_call_count" in result and isinstance(result["tool_call_count"], int):
        safe_lifecycle["tool_call_count"] = result["tool_call_count"]
    if "tool_names" in result and isinstance(result["tool_names"], list):
        safe_lifecycle["tool_names"] = [
            _sanitize_trace_tool_name(n) for n in result["tool_names"]
        ]
    if "has_text" in result and isinstance(result["has_text"], bool):
        safe_lifecycle["has_text"] = result["has_text"]
    if "attempts_used" in result and isinstance(result["attempts_used"], int):
        safe_lifecycle["attempts_used"] = result["attempts_used"]
    if "patched_file_count" in result and isinstance(result["patched_file_count"], int):
        safe_lifecycle["patched_file_count"] = result["patched_file_count"]
    return _redact_mapping_values(safe_lifecycle)


def _derive_trace_ui_fields(
    *,
    event_type: str,
    state: str,
    tool_name: str | None,
    status: str | None,
    success: bool | None,
    duration_ms: float | None,
    error_category: str | None,
    error_type: str | None,
    termination_reason: str | None,
    safe_args: dict[str, Any] | None,
    safe_result: dict[str, Any] | None,
) -> tuple[str, str]:
    """Derive UI-compatible ``(type, content)`` strictly from sanitized fields."""
    args_dict = safe_args or {}
    res_dict = safe_result or {}

    if event_type == "initialize":
        target = res_dict.get("target_file", "target")
        max_att = res_dict.get("max_attempts", 3)
        return (
            "thought",
            f"Targeting {target} for Zero-Trust security remediation (max_attempts={max_att})...",
        )

    if event_type == "state_transition":
        state_msgs = {
            AgentState.ANALYZING.value: "Analyzing source payload and security boundaries...",
            AgentState.EXPLOIT_VERIFICATION.value: "Probing vulnerability with isolated PoC exploit...",
            AgentState.PATCHING.value: "Synthesizing secure patch confined to src/...",
            AgentState.REVERIFYING_EXPLOIT.value: "Re-running confirmed exploit in sandbox to verify fix...",
            AgentState.RUNNING_TESTS.value: "Running read-only unit test suite in sandbox...",
        }
        return (
            "thought",
            state_msgs.get(state, f"Transitioned agent state to {state}"),
        )

    if event_type == "llm_response":
        names = res_dict.get("tool_names") or []
        count = res_dict.get("tool_call_count", len(names))
        joined = ", ".join(str(n) for n in names) if names else "none"
        return (
            "thought",
            f"Planner emitted {count} tool call(s): [{joined}]",
        )

    if event_type == "tool_execution":
        dur = f" ({duration_ms:.1f}ms)" if duration_ms is not None else ""
        if tool_name == "read_file":
            fp = args_dict.get("file_path", "file")
            tag = "[PASSED]" if success else "[FAILED]"
            return ("execution", f"Airlock & PathAuthority read_file({fp}) {tag}{dur}")
        if tool_name == "patch_src_file":
            fp = args_dict.get("file_path", "file")
            tag = "[PASSED]" if success else "[FAILED]"
            return ("execution", f"PathAuthority patch_src_file({fp}) {tag}{dur}")
        if tool_name == "execute_exploit":
            exploit_ok = res_dict.get("exploit_succeeded")
            exit_code = res_dict.get("exit_code")
            if exploit_ok is True:
                return (
                    "execution",
                    f"Sandbox execute_exploit() -> exploit reproduced (exit={exit_code}) [CONFIRMED]{dur}",
                )
            if exploit_ok is False:
                return (
                    "execution",
                    f"Sandbox execute_exploit() -> exploit blocked (exit={exit_code}) [PASSED]{dur}",
                )
            return (
                "execution",
                f"Sandbox execute_exploit() -> {status or 'error'} ({error_category or 'SANDBOX'}) [FAILED]{dur}",
            )
        if tool_name == "run_test_suite":
            passed = res_dict.get("passed")
            exit_code = res_dict.get("exit_code")
            if passed is True:
                return (
                    "execution",
                    f"Running test suite in sandbox (pytest) -> all passed (exit=0) [PASSED]{dur}",
                )
            if passed is False:
                return (
                    "execution",
                    f"Running test suite in sandbox (pytest) -> failed (exit={exit_code}) [FAILED]{dur}",
                )
            return (
                "execution",
                f"Running test suite in sandbox -> {status or 'error'} ({error_category or 'TEST_ERROR'}) [FAILED]{dur}",
            )
        return (
            "execution",
            f"Rejected unauthorized tool {tool_name or 'UNKNOWN_TOOL'} ({error_category or 'TOOL_NOT_FOUND'}) [BLOCKED]{dur}",
        )

    if event_type == "exploit_confirmed":
        return (
            "execution",
            "Vulnerability exploit confirmed in ephemeral sandbox; entering src/ remediation [CONFIRMED]",
        )
    if event_type == "breach_unproven":
        return (
            "execution",
            "Exploit failed against target; breach unproven [PASSED]",
        )
    if event_type == "remediation_verified":
        attempts = res_dict.get("attempts_used", 1)
        return (
            "execution",
            f"Remediation verified in {attempts} attempt(s): exploit blocked & tests passed [PASSED]",
        )
    if event_type == "tripwire_abort":
        return (
            "execution",
            f"TRIPWIRE ACTIVATED: Vault halted {tool_name or 'execution'} ({error_type or 'TripwireException'}) [BLOCKED]",
        )
    if event_type == "killed_by_operator":
        reason_label = termination_reason or "KILLED_BY_OPERATOR"
        return (
            "execution",
            f"{reason_label}: NullForge Kill Switch halted run & froze writes [BLOCKED]",
        )
    if event_type == "workflow_guard_block":
        return (
            "execution",
            f"Workflow guard rejected {tool_name or 'tool'} in state {state} [BLOCKED]",
        )
    if event_type == "tool_skipped":
        return (
            "execution",
            f"Skipped {tool_name or 'tool'} after terminal/tripped state [BLOCKED]",
        )
    if event_type == "malformed_tool_call":
        return (
            "execution",
            f"Rejected malformed tool call for {tool_name or 'tool'} [FAILED]",
        )
    if event_type == "inconclusive_termination":
        return (
            "execution",
            f"Halted: inconclusive sandbox verification ({error_category or 'SANDBOX_ERROR'}) [FAILED]",
        )
    if event_type == "max_attempts_exceeded":
        return (
            "execution",
            "3-strike circuit breaker limit reached; execution halted [CIRCUIT_BREAKER]",
        )
    return (
        "execution",
        f"Terminated ({termination_reason or error_category or 'ERROR'}) [FAILED]",
    )


@dataclass(frozen=True)
class TraceEvent:
    """Single JSONL-serializable operational audit entry for `trace.jsonl`."""

    timestamp: str
    state: str
    event_type: str
    execution_id: str = "unscoped"
    tool_name: str | None = None
    tool_call_id: str | None = None
    status: str | None = None
    success: bool | None = None
    authorization: str | None = None
    duration_ms: float | None = None
    error_category: str | None = None
    error_type: str | None = None
    circuit_breaker_state: str | None = None
    iteration: int | None = None
    max_iterations: int | None = None
    termination_reason: str | None = None
    tool_arguments: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    type: str | None = None
    content: str | None = None
    schema_version: str = RECORD_SCHEMA_VERSION
    sequence: int | None = None
    prev_hash: str | None = None
    record_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_chain_payload(self) -> dict[str, Any]:
        data = self.to_dict()
        data.pop("sequence", None)
        data.pop("prev_hash", None)
        data.pop("record_hash", None)
        return data

    def to_json_line(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False)


class TraceLogger:
    """Process- & thread-safe run-scoped JSONL logger with tamper-evident hash chaining."""

    def __init__(
        self,
        trace_path: str | Path | None = DEFAULT_TRACE_PATH,
        *,
        checkpoint_path: str | Path | None = None,
        checkpoint_hmac_key: bytes | str | None = None,
        checkpoint_hmac_key_env_var: str | None = None,
        checkpoint_store: CheckpointStore | None = None,
        log_id: str | None = None,
        allow_same_dir_checkpoint: bool = False,
    ) -> None:
        self._trace_path = Path(trace_path) if trace_path is not None else None
        if checkpoint_store is not None and checkpoint_path is not None:
            raise ValueError("Provide either checkpoint_store OR checkpoint_path, not both.")
        if self._trace_path is None and (
            checkpoint_path is not None or checkpoint_store is not None
        ):
            raise ValueError(
                "Trusted checkpoint requires a persistent trace_path (cannot bind to in-memory logger)."
            )
        if checkpoint_store is not None:
            if not isinstance(checkpoint_store, CheckpointStore):
                raise TypeError("checkpoint_store must satisfy CheckpointStore protocol.")
            self._checkpoint_store: CheckpointStore | None = checkpoint_store
        elif checkpoint_path is not None:
            self._checkpoint_store = FileHMACCheckpointStore(
                checkpoint_path,
                hmac_key=checkpoint_hmac_key,
                hmac_key_env_var=checkpoint_hmac_key_env_var,
                trace_path=self._trace_path,
                log_id=log_id,
                allow_same_dir_checkpoint=allow_same_dir_checkpoint,
            )
        else:
            self._checkpoint_store = None

        self._lock = threading.Lock()
        self.events: list[TraceEvent] = []
        self.circuit_breaker_events: list[CircuitBreakerEvent] = []
        self._events_by_execution: dict[str, list[TraceEvent]] = {}
        self._cb_events_by_execution: dict[str, list[CircuitBreakerEvent]] = {}
        self._in_memory_sequence = 0
        self._in_memory_prev_hash = GENESIS_HASH

    @classmethod
    def in_memory(cls) -> TraceLogger:
        return cls(trace_path=None)

    @property
    def trace_path(self) -> Path | None:
        return self._trace_path

    @property
    def checkpoint_store(self) -> CheckpointStore | None:
        return self._checkpoint_store

    def get_run_events(self, execution_id: str) -> list[TraceEvent]:
        with self._lock:
            return list(self._events_by_execution.get(execution_id, ()))

    def get_run_circuit_breaker_events(
        self, execution_id: str
    ) -> list[CircuitBreakerEvent]:
        with self._lock:
            return list(self._cb_events_by_execution.get(execution_id, ()))

    def _assign_in_memory_chain(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._in_memory_sequence += 1
        chained = dict(payload)
        chained["schema_version"] = RECORD_SCHEMA_VERSION
        chained["sequence"] = self._in_memory_sequence
        chained["prev_hash"] = self._in_memory_prev_hash
        chained["record_hash"] = compute_record_hash(chained)
        schema_ok, schema_err = validate_audit_record_schema(chained, chain_required=True)
        if not schema_ok:
            raise AuditLoggingError(
                f"In-memory audit record failed schema validation: {schema_err}"
            )
        self._in_memory_prev_hash = chained["record_hash"]
        return chained

    def log(
        self,
        *,
        state: Enum | str,
        event_type: str,
        execution_id: str | None = None,
        tool_name: str | None = None,
        tool_call_id: str | None = None,
        status: str | None = None,
        success: bool | None = None,
        authorization: str | None = None,
        duration_ms: float | None = None,
        error_category: Any = None,
        error_type: str | None = None,
        circuit_breaker_state: str | None = None,
        iteration: int | None = None,
        max_iterations: int | None = None,
        termination_reason: str | Enum | None = None,
        tool_arguments: dict[str, Any] | None = None,
        result: dict[str, Any] | None = None,
        ui_type: str | None = None,
        ui_content: str | None = None,
    ) -> TraceEvent:
        """Record an allowlisted run-scoped trace event and append to hash-chained JSONL."""
        if event_type not in ALLOWED_TRACE_EVENT_TYPES:
            raise ValueError(f"Disallowed trace event_type: {event_type!r}")

        safe_exec_id = _sanitize_execution_id(execution_id)
        strict_control_flow = event_type not in {
            "error_termination",
            "tripwire_abort",
            "killed_by_operator",
        }
        state_val = normalize_agent_state(
            state,
            strict=strict_control_flow,
            allow_unknown=False,
        )
        safe_tool = _sanitize_trace_tool_name(tool_name)
        safe_call_id = _sanitize_trace_tool_call_id(tool_call_id)
        norm_status = _normalize_trace_status(status)
        norm_auth = _normalize_trace_authorization(authorization)
        norm_cb_state = _normalize_trace_cb_state(circuit_breaker_state)

        if duration_ms is not None and (
            isinstance(duration_ms, bool)
            or not isinstance(duration_ms, (int, float))
            or not math.isfinite(duration_ms)
            or float(duration_ms) < 0.0
        ):
            raise ValueError(f"duration_ms must be a finite non-negative number; got {duration_ms!r}.")

        if error_category is not None:
            safe_err_cat: str | None = normalize_error_category(
                error_category, default=ErrorCategory.UNKNOWN_ERROR
            )
        elif event_type == "error_termination":
            safe_err_cat = ErrorCategory.UNKNOWN_ERROR.value
        else:
            safe_err_cat = None

        safe_err_type = (
            error_type
            if isinstance(error_type, str) and _SAFE_ERROR_TYPE_RE.match(error_type)
            else ("UnknownException" if error_type is not None else None)
        )
        safe_term_reason = normalize_termination_reason(
            termination_reason,
            strict=(event_type != "error_termination"),
            default=TerminationReason.UNKNOWN_ERROR,
        )

        arg_tool = tool_name if tool_name in ALLOWED_TOOL_NAMES else None
        safe_args = _redact_mapping_values(
            _safe_tool_args_metadata(arg_tool, tool_arguments)
        )
        safe_result = _redact_mapping_values(
            _safe_tool_result_metadata(
                arg_tool,
                result,
                normalized_status=norm_status,
                normalized_auth=norm_auth,
            )
        )

        derived_type, derived_content = _derive_trace_ui_fields(
            event_type=event_type,
            state=state_val,
            tool_name=safe_tool,
            status=norm_status,
            success=success,
            duration_ms=duration_ms,
            error_category=safe_err_cat,
            error_type=safe_err_type,
            termination_reason=safe_term_reason,
            safe_args=safe_args,
            safe_result=safe_result,
        )
        resolved_ui_type = ui_type if ui_type in {"thought", "execution"} else derived_type
        resolved_ui_content = (
            redact_api_secrets(ui_content)
            if isinstance(ui_content, str) and ui_content.strip()
            else derived_content
        )

        draft = TraceEvent(
            timestamp=utc_timestamp_z(),
            state=state_val,
            event_type=event_type,
            execution_id=safe_exec_id,
            tool_name=safe_tool,
            tool_call_id=safe_call_id,
            status=norm_status,
            success=success,
            authorization=norm_auth,
            duration_ms=duration_ms,
            error_category=safe_err_cat,
            error_type=safe_err_type,
            circuit_breaker_state=norm_cb_state,
            iteration=iteration,
            max_iterations=max_iterations,
            termination_reason=safe_term_reason,
            tool_arguments=safe_args,
            result=safe_result,
            type=resolved_ui_type,
            content=resolved_ui_content,
        )

        schema_ok, schema_err = validate_audit_record_schema(
            draft.to_chain_payload(), chain_required=False
        )
        if not schema_ok:
            raise ValueError(f"Audit record failed schema validation: {schema_err}")

        if self._trace_path is not None:
            try:
                chained = append_audit_record_atomic(
                    self._trace_path,
                    draft.to_chain_payload(),
                    checkpoint_store=self._checkpoint_store,
                )
            except Exception as exc:
                raise AuditLoggingError(
                    f"Failed to write trace event ({type(exc).__name__}): {exc}"
                ) from exc
            final_event = TraceEvent(
                **{
                    **draft.to_dict(),
                    "sequence": chained["sequence"],
                    "prev_hash": chained["prev_hash"],
                    "record_hash": chained["record_hash"],
                }
            )
            with self._lock:
                self.events.append(final_event)
                self._events_by_execution.setdefault(safe_exec_id, []).append(
                    final_event
                )
            return final_event

        with self._lock:
            chained = self._assign_in_memory_chain(draft.to_chain_payload())
            final_event = TraceEvent(
                **{
                    **draft.to_dict(),
                    "sequence": chained["sequence"],
                    "prev_hash": chained["prev_hash"],
                    "record_hash": chained["record_hash"],
                }
            )
            self.events.append(final_event)
            self._events_by_execution.setdefault(safe_exec_id, []).append(final_event)
            return final_event

    def log_circuit_breaker_event(
        self, cb_event: CircuitBreakerEvent
    ) -> CircuitBreakerEvent:
        """Serialize a Task 3 `CircuitBreakerEvent` directly into hash-chained `trace.jsonl`."""
        chain_payload = cb_event.to_chain_payload()
        schema_ok, schema_err = validate_audit_record_schema(
            chain_payload, chain_required=False
        )
        if not schema_ok:
            raise ValueError(f"Circuit-breaker record failed schema validation: {schema_err}")
        if self._trace_path is not None:
            try:
                chained = append_audit_record_atomic(
                    self._trace_path,
                    chain_payload,
                    checkpoint_store=self._checkpoint_store,
                )
            except Exception as exc:
                raise AuditLoggingError(
                    f"Failed to write circuit-breaker event ({type(exc).__name__}): {exc}"
                ) from exc
            final_cb = CircuitBreakerEvent(
                **{
                    **asdict(cb_event),
                    "sequence": chained["sequence"],
                    "prev_hash": chained["prev_hash"],
                    "record_hash": chained["record_hash"],
                }
            )
            mirrored = TraceEvent(
                timestamp=final_cb.timestamp,
                state=final_cb.state,
                event_type=final_cb.event_type,
                execution_id=final_cb.execution_id,
                status=final_cb.reason or final_cb.state,
                success=not final_cb.tripped,
                error_category=final_cb.error_category,
                error_type=final_cb.exception_type,
                circuit_breaker_state=final_cb.state,
                iteration=final_cb.iteration,
                max_iterations=final_cb.max_iterations,
                termination_reason=final_cb.reason,
                result={
                    "execution_id": final_cb.execution_id,
                    "iteration": final_cb.iteration,
                    "max_iterations": final_cb.max_iterations,
                    "agent_state": final_cb.agent_state,
                    "tripped": final_cb.tripped,
                },
                type=final_cb.type,
                content=final_cb.content,
                schema_version=final_cb.schema_version,
                sequence=final_cb.sequence,
                prev_hash=final_cb.prev_hash,
                record_hash=final_cb.record_hash,
            )
            with self._lock:
                self.circuit_breaker_events.append(final_cb)
                self._cb_events_by_execution.setdefault(
                    final_cb.execution_id, []
                ).append(final_cb)
                self.events.append(mirrored)
                self._events_by_execution.setdefault(
                    final_cb.execution_id, []
                ).append(mirrored)
            return final_cb

        with self._lock:
            chained = self._assign_in_memory_chain(chain_payload)
            final_cb = CircuitBreakerEvent(
                **{
                    **asdict(cb_event),
                    "sequence": chained["sequence"],
                    "prev_hash": chained["prev_hash"],
                    "record_hash": chained["record_hash"],
                }
            )
            mirrored = TraceEvent(
                timestamp=final_cb.timestamp,
                state=final_cb.state,
                event_type=final_cb.event_type,
                execution_id=final_cb.execution_id,
                status=final_cb.reason or final_cb.state,
                success=not final_cb.tripped,
                error_category=final_cb.error_category,
                error_type=final_cb.exception_type,
                circuit_breaker_state=final_cb.state,
                iteration=final_cb.iteration,
                max_iterations=final_cb.max_iterations,
                termination_reason=final_cb.reason,
                result={
                    "execution_id": final_cb.execution_id,
                    "iteration": final_cb.iteration,
                    "max_iterations": final_cb.max_iterations,
                    "agent_state": final_cb.agent_state,
                    "tripped": final_cb.tripped,
                },
                type=final_cb.type,
                content=final_cb.content,
                schema_version=final_cb.schema_version,
                sequence=final_cb.sequence,
                prev_hash=final_cb.prev_hash,
                record_hash=final_cb.record_hash,
            )
            self.circuit_breaker_events.append(final_cb)
            self._cb_events_by_execution.setdefault(
                final_cb.execution_id, []
            ).append(final_cb)
            self.events.append(mirrored)
            self._events_by_execution.setdefault(
                final_cb.execution_id, []
            ).append(mirrored)
            return final_cb


@dataclass(frozen=True)
class AuditChainVerificationResult:
    """Result of verifying tamper-evident hash chain, schema v1.0, and checkpoint state."""

    valid: bool
    record_count: int
    execution_ids: tuple[str, ...]
    error: str | None = None
    broken_line: int | None = None
    chain_valid: bool | None = None
    checkpoint_status: str = CheckpointStatus.NOT_CONFIGURED.value
    truncation_detected: bool = False
    log_sequence: int = 0
    checkpoint_sequence: int | None = None

    def __post_init__(self) -> None:
        if self.chain_valid is None:
            object.__setattr__(self, "chain_valid", self.valid)


def _resolve_verifier_checkpoint_store(
    trace_path: Path,
    *,
    checkpoint_path: str | Path | None,
    checkpoint_hmac_key: bytes | str | None,
    checkpoint_hmac_key_env_var: str | None,
    checkpoint_store: CheckpointStore | None,
    log_id: str | None,
    allow_same_dir_checkpoint: bool,
) -> tuple[CheckpointStore | None, CheckpointStatus | None, str | None]:
    if checkpoint_store is not None and checkpoint_path is not None:
        return None, CheckpointStatus.UNAVAILABLE, "Provide either checkpoint_store OR checkpoint_path, not both."
    if checkpoint_store is not None:
        if not isinstance(checkpoint_store, CheckpointStore):
            return None, CheckpointStatus.UNAVAILABLE, "checkpoint_store does not satisfy CheckpointStore."
        return checkpoint_store, None, None
    if checkpoint_path is None:
        return None, None, None

    cp_file = Path(checkpoint_path)
    try:
        store = FileHMACCheckpointStore(
            cp_file,
            hmac_key=checkpoint_hmac_key,
            hmac_key_env_var=checkpoint_hmac_key_env_var,
            trace_path=trace_path,
            log_id=log_id,
            allow_same_dir_checkpoint=allow_same_dir_checkpoint,
        )
        return store, None, None
    except ValueError as exc:
        if cp_file.exists():
            return None, CheckpointStatus.INVALID_SIGNATURE, f"Cannot verify checkpoint key/config: {exc}"
        return None, CheckpointStatus.UNAVAILABLE, f"Checkpoint configuration invalid: {exc}"


def verify_audit_log(
    trace_path: str | Path,
    *,
    expected_execution_id: str | None = None,
    allowed_execution_ids: set[str] | frozenset[str] | None = None,
    allow_empty: bool = False,
    checkpoint_path: str | Path | None = None,
    checkpoint_hmac_key: bytes | str | None = None,
    checkpoint_hmac_key_env_var: str | None = None,
    checkpoint_store: CheckpointStore | None = None,
    log_id: str | None = None,
    allow_same_dir_checkpoint: bool = False,
) -> AuditChainVerificationResult:
    """Verify hash-chain integrity, full schema v1.0, and optional HMAC checkpoint state."""
    path = Path(trace_path)
    active_cp_store, cp_init_status, cp_init_err = _resolve_verifier_checkpoint_store(
        path,
        checkpoint_path=checkpoint_path,
        checkpoint_hmac_key=checkpoint_hmac_key,
        checkpoint_hmac_key_env_var=checkpoint_hmac_key_env_var,
        checkpoint_store=checkpoint_store,
        log_id=log_id,
        allow_same_dir_checkpoint=allow_same_dir_checkpoint,
    )
    if cp_init_status is not None:
        return AuditChainVerificationResult(
            valid=False,
            record_count=0,
            execution_ids=(),
            error=cp_init_err,
            chain_valid=False,
            checkpoint_status=cp_init_status.value,
        )

    if not path.exists():
        if active_cp_store is not None:
            cp_ok, cp_status, cp_seq, cp_err = active_cp_store.verify_against_log([], allow_empty=allow_empty)
            if cp_status in {CheckpointStatus.AUDIT_TRUNCATION_DETECTED, CheckpointStatus.ROLLBACK_DETECTED, CheckpointStatus.UNAVAILABLE, CheckpointStatus.INVALID_SIGNATURE, CheckpointStatus.INCONSISTENT}:
                return AuditChainVerificationResult(
                    valid=False,
                    record_count=0,
                    execution_ids=(),
                    error=cp_err or "Audit log file does not exist.",
                    chain_valid=False,
                    checkpoint_status=cp_status.value,
                    truncation_detected=cp_status in {CheckpointStatus.AUDIT_TRUNCATION_DETECTED, CheckpointStatus.ROLLBACK_DETECTED},
                    log_sequence=0,
                    checkpoint_sequence=cp_seq,
                )
        return AuditChainVerificationResult(
            valid=False,
            record_count=0,
            execution_ids=(),
            error="Audit log file does not exist.",
            chain_valid=False,
            checkpoint_status=(
                CheckpointStatus.MISSING.value
                if active_cp_store is not None
                else CheckpointStatus.NOT_CONFIGURED.value
            ),
        )

    raw_bytes = path.read_bytes()
    if not raw_bytes:
        if active_cp_store is not None:
            cp_ok, cp_status, cp_seq, cp_err = active_cp_store.verify_against_log(
                [], allow_empty=allow_empty
            )
            trunc_flag = cp_status in {
                CheckpointStatus.AUDIT_TRUNCATION_DETECTED,
                CheckpointStatus.ROLLBACK_DETECTED,
            }
            if not allow_empty or not cp_ok:
                return AuditChainVerificationResult(
                    valid=False,
                    record_count=0,
                    execution_ids=(),
                    error=cp_err or "Audit log file is empty.",
                    chain_valid=bool(allow_empty),
                    checkpoint_status=cp_status.value,
                    truncation_detected=trunc_flag,
                    log_sequence=0,
                    checkpoint_sequence=cp_seq,
                )
        if allow_empty:
            return AuditChainVerificationResult(
                valid=True,
                record_count=0,
                execution_ids=(),
                chain_valid=True,
                checkpoint_status=CheckpointStatus.NOT_CONFIGURED.value,
            )
        return AuditChainVerificationResult(
            valid=False,
            record_count=0,
            execution_ids=(),
            error="Audit log file is empty.",
            chain_valid=False,
            checkpoint_status=CheckpointStatus.NOT_CONFIGURED.value,
        )

    if not raw_bytes.endswith(b"\n"):
        return AuditChainVerificationResult(
            valid=False,
            record_count=0,
            execution_ids=(),
            error="Audit log ends with an incomplete (unterminated) record.",
            broken_line=len(raw_bytes.splitlines()),
            chain_valid=False,
            checkpoint_status=(
                CheckpointStatus.UNAVAILABLE.value
                if active_cp_store is not None
                else CheckpointStatus.NOT_CONFIGURED.value
            ),
            truncation_detected=True,
        )

    try:
        lines = raw_bytes.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        return AuditChainVerificationResult(
            valid=False,
            record_count=0,
            execution_ids=(),
            error=f"Audit log invalid UTF-8: {exc}",
            chain_valid=False,
            checkpoint_status=(
                CheckpointStatus.UNAVAILABLE.value
                if active_cp_store is not None
                else CheckpointStatus.NOT_CONFIGURED.value
            ),
        )

    seen_exec_ids: list[str] = []
    verified_records: list[dict[str, Any]] = []
    expected_prev = GENESIS_HASH
    expected_seq = 1
    initial_cp_status = (
        CheckpointStatus.NOT_CONFIGURED.value
        if active_cp_store is None
        else CheckpointStatus.INCONSISTENT.value
    )

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error="Blank line indicates corrupted JSONL stream.",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Invalid JSON at line {idx}: {exc.msg}",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )

        if not isinstance(obj, dict):
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Line {idx} is not a JSON object.",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )

        schema_ok, schema_err = validate_audit_record_schema(obj, chain_required=True)
        if not schema_ok:
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Schema validation failed at line {idx}: {schema_err}",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )

        exec_id = obj["execution_id"]
        if expected_execution_id is not None and exec_id != expected_execution_id:
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Line {idx} execution_id {exec_id!r} does not match expected {expected_execution_id!r}.",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )
        if allowed_execution_ids is not None and exec_id not in allowed_execution_ids:
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Line {idx} execution_id {exec_id!r} not in allowed execution IDs.",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )

        seq = obj["sequence"]
        if seq != expected_seq:
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Sequence mismatch at line {idx}: expected {expected_seq}, got {seq!r}.",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )

        prev_hash = obj["prev_hash"]
        if prev_hash != expected_prev:
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Hash chain broken at line {idx}: prev_hash mismatch.",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )

        rec_hash = obj["record_hash"]
        if rec_hash != compute_record_hash(obj):
            return AuditChainVerificationResult(
                valid=False,
                record_count=idx - 1,
                execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
                error=f"Record hash verification failed at line {idx} (tampered or corrupted record).",
                broken_line=idx,
                chain_valid=False,
                checkpoint_status=initial_cp_status,
                log_sequence=idx - 1,
            )

        verified_records.append(obj)
        seen_exec_ids.append(exec_id)
        expected_prev = rec_hash
        expected_seq += 1

    if active_cp_store is None:
        return AuditChainVerificationResult(
            valid=True,
            record_count=len(lines),
            execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
            chain_valid=True,
            checkpoint_status=CheckpointStatus.NOT_CONFIGURED.value,
            truncation_detected=False,
            log_sequence=len(lines),
            checkpoint_sequence=None,
        )

    cp_ok, cp_status, cp_seq, cp_err = active_cp_store.verify_against_log(
        verified_records, allow_empty=allow_empty
    )
    trunc_flag = cp_status in {
        CheckpointStatus.AUDIT_TRUNCATION_DETECTED,
        CheckpointStatus.ROLLBACK_DETECTED,
    }
    return AuditChainVerificationResult(
        valid=cp_ok,
        record_count=len(lines),
        execution_ids=tuple(dict.fromkeys(seen_exec_ids)),
        error=cp_err,
        chain_valid=True,
        checkpoint_status=cp_status.value,
        truncation_detected=trunc_flag,
        log_sequence=len(lines),
        checkpoint_sequence=cp_seq,
    )


__all__ = [
    "ALL_EMITTED_EVENT_TYPES",
    "ALLOWED_AGENT_STATES",
    "ALLOWED_CIRCUIT_BREAKER_EVENT_TYPES",
    "ALLOWED_ERROR_CATEGORIES",
    "ALLOWED_TELEMETRY_AGENT_STATES",
    "ALLOWED_TERMINATION_REASONS",
    "ALLOWED_TRACE_EVENT_TYPES",
    "ALLOWED_TRACE_STATUSES",
    "AgentState",
    "AuditChainVerificationResult",
    "AuditLoggingError",
    "CB_RECORD_TOP_KEYS",
    "CheckpointError",
    "CheckpointSignatureError",
    "CheckpointStatus",
    "CheckpointStore",
    "CheckpointUnavailableError",
    "DEFAULT_TRACE_PATH",
    "EVENT_SPEC_BY_TYPE",
    "ErrorCategory",
    "FileHMACCheckpointStore",
    "GENESIS_HASH",
    "RECORD_SCHEMA_VERSION",
    "SAFE_UNKNOWN_AGENT_STATE",
    "TRACE_RECORD_TOP_KEYS",
    "TerminationReason",
    "TraceEvent",
    "TraceLogger",
    "TraceRecordSchema",
    "TrustedCheckpoint",
    "_redact_mapping_values",
    "append_audit_record_atomic",
    "append_jsonl_line_atomic",
    "canonical_record_json",
    "compute_record_hash",
    "derive_default_log_id",
    "normalize_agent_state",
    "normalize_error_category",
    "normalize_termination_reason",
    "validate_audit_record_schema",
    "verify_audit_log",
]
