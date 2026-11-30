"""Three-Strike Circuit Breaker and atomic hash-chained JSONL writer (Task 3)."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from nullforge.agent.adapters import (
    ALLOWED_AGENT_STATES,
    ALLOWED_ERROR_CATEGORIES,
    ALLOWED_TELEMETRY_AGENT_STATES,
    ALLOWED_TERMINATION_REASONS,
    AuthorizationStatus,
    ErrorCategory,
    is_tripwire_exception,
    normalize_agent_state,
    normalize_termination_reason,
)
from nullforge.agent.tools import ALLOWED_TOOL_NAMES

HARD_MAX_ITERATIONS = 3
GENESIS_HASH = "0" * 64
RECORD_SCHEMA_VERSION = "1.0"
CHECKPOINT_SCHEMA_VERSION = "1.0"
MIN_HMAC_KEY_BYTES = 16

_SAFE_AGENT_STATES = ALLOWED_TELEMETRY_AGENT_STATES
_VALID_AUTH_STRINGS: frozenset[str] = frozenset(s.value for s in AuthorizationStatus)
ALLOWED_UI_TELEMETRY_TYPES: frozenset[str] = frozenset({"thought", "execution"})

ALLOWED_TRACE_STATUSES: frozenset[str] = frozenset(
    {
        "ok",
        "completed",
        "not_found",
        "rejected",
        "error",
        "patched",
        "timeout",
        "cancelled",
        "invalid_result",
        "passed",
        "failed",
        "unknown",
        "not_executed",
        "aborted",
        "inconclusive",
        "max_attempts",
        "remediated",
        "blocked_by_circuit_breaker",
    }
)
ALLOWED_TRACE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "initialize",
        "state_transition",
        "llm_response",
        "tool_execution",
        "tool_skipped",
        "malformed_tool_call",
        "workflow_guard_block",
        "exploit_confirmed",
        "breach_unproven",
        "remediation_verified",
        "tripwire_abort",
        "killed_by_operator",
        "inconclusive_termination",
        "max_attempts_exceeded",
        "error_termination",
    }
)

_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,63}$")
_SAFE_EXEC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_CALL_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SANITIZED_CALL_ID_RE = re.compile(r"^sanitized_id_[0-9a-f]{12}$")
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_SHORT_RE = re.compile(r"^[0-9a-f]{12}$")

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[Path, threading.Lock] = {}


def utc_timestamp_z() -> str:
    """Return a timezone-aware UTC ISO-8601 timestamp formatted with 'Z'."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_path_write_lock(path: Path) -> threading.Lock:
    """Return a shared per-file thread lock so concurrent threads serialize cleanly."""
    resolved = path.resolve()
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[resolved] = lock
        return lock


def _acquire_os_file_lock(fd: int, timeout_seconds: float = 5.0) -> None:
    """Acquire an inter-process exclusive lock on file descriptor `fd` (byte 0)."""
    deadline = time.monotonic() + timeout_seconds
    if os.name == "nt":
        import msvcrt

        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out acquiring Windows file lock.") from exc
                time.sleep(0.005)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)


def _release_os_file_lock(fd: int) -> None:
    """Release the inter-process file lock on `fd`."""
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


def canonical_record_json(record: Mapping[str, Any]) -> str:
    """Return canonical deterministic JSON representation (excluding `record_hash`)."""
    payload = {k: v for k, v in record.items() if k != "record_hash"}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def compute_record_hash(record: Mapping[str, Any]) -> str:
    """Compute SHA-256 hex digest of a canonical JSON audit record."""
    return hashlib.sha256(canonical_record_json(record).encode("utf-8")).hexdigest()


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_non_negative_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and float(value) >= 0.0
    )


def _is_valid_iso_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) > 64:
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.tzinfo is not None


class CheckpointStatus(str, Enum):
    """Explicit checkpoint verification state distinguishing truncation & rollback."""

    NOT_CONFIGURED = "not_configured"
    VALID = "valid"
    MISSING = "missing"
    INCONSISTENT = "inconsistent"
    INVALID_SIGNATURE = "invalid_signature"
    ROLLBACK_DETECTED = "rollback_detected"
    AUDIT_TRUNCATION_DETECTED = "audit_truncation_detected"
    UNAVAILABLE = "unavailable"


class CheckpointError(RuntimeError):
    """Base error raised on trusted-checkpoint failures."""


class CheckpointUnavailableError(CheckpointError):
    """Raised when trusted-checkpoint storage cannot be accessed."""


class CheckpointSignatureError(CheckpointError):
    """Raised when a trusted checkpoint fails schema or HMAC verification."""


def derive_default_log_id(trace_path: str | Path) -> str:
    """Derive a deterministic safe `log_id` bound to a trace file's canonical path."""
    digest = hashlib.sha256(str(Path(trace_path).resolve()).encode("utf-8")).hexdigest()
    return f"log-{digest[:16]}"


@dataclass(frozen=True)
class TrustedCheckpoint:
    """HMAC-SHA256 signed checkpoint binding an audit log to `(log_id, sequence, record_hash)`."""

    schema_version: str
    log_id: str
    sequence: int
    record_hash: str
    timestamp: str
    hmac_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != CHECKPOINT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported checkpoint schema_version: {self.schema_version!r}")
        if not isinstance(self.log_id, str) or not _SAFE_EXEC_ID_RE.match(self.log_id):
            raise ValueError("checkpoint log_id must match ^[A-Za-z0-9_-]{1,64}$.")
        if not _is_strict_int(self.sequence) or self.sequence < 1:
            raise ValueError("checkpoint sequence must be an int >= 1.")
        if not isinstance(self.record_hash, str) or not _HEX_SHA256_RE.match(self.record_hash):
            raise ValueError("checkpoint record_hash must be a 64-char lowercase SHA-256 hex digest.")
        if not _is_valid_iso_timestamp(self.timestamp):
            raise ValueError("checkpoint timestamp must be timezone-aware ISO-8601.")
        if not isinstance(self.hmac_sha256, str) or not _HEX_SHA256_RE.match(self.hmac_sha256):
            raise ValueError("checkpoint hmac_sha256 must be a 64-char lowercase hex digest.")

    def canonical_payload(self) -> str:
        payload = {
            "schema_version": self.schema_version,
            "log_id": self.log_id,
            "sequence": self.sequence,
            "record_hash": self.record_hash,
            "timestamp": self.timestamp,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)

    def verify_signature(self, key: bytes) -> bool:
        expected = hmac.new(key, self.canonical_payload().encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.hmac_sha256, expected)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def create(
        cls,
        *,
        log_id: str,
        sequence: int,
        record_hash: str,
        hmac_key: bytes,
        timestamp: str | None = None,
    ) -> TrustedCheckpoint:
        ts = timestamp or utc_timestamp_z()
        payload = json.dumps(
            {
                "schema_version": CHECKPOINT_SCHEMA_VERSION,
                "log_id": log_id,
                "sequence": sequence,
                "record_hash": record_hash,
                "timestamp": ts,
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        mac = hmac.new(hmac_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return cls(
            schema_version=CHECKPOINT_SCHEMA_VERSION,
            log_id=log_id,
            sequence=sequence,
            record_hash=record_hash,
            timestamp=ts,
            hmac_sha256=mac,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TrustedCheckpoint:
        allowed_keys = {"schema_version", "log_id", "sequence", "record_hash", "timestamp", "hmac_sha256"}
        extra = set(data.keys()) - allowed_keys
        missing = allowed_keys - set(data.keys())
        if extra or missing:
            raise CheckpointSignatureError(
                f"Trusted checkpoint keys invalid (missing={sorted(missing)}, extra={sorted(extra)})."
            )
        try:
            return cls(
                schema_version=data["schema_version"],
                log_id=data["log_id"],
                sequence=data["sequence"],
                record_hash=data["record_hash"],
                timestamp=data["timestamp"],
                hmac_sha256=data["hmac_sha256"],
            )
        except ValueError as exc:
            raise CheckpointSignatureError(f"Invalid checkpoint field value: {exc}") from exc


@runtime_checkable
class CheckpointStore(Protocol):
    """Abstraction for independent trusted-checkpoint storage."""

    @property
    def log_id(self) -> str: ...

    def load_checkpoint(self) -> TrustedCheckpoint | None: ...

    def verify_against_log(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        allow_empty: bool = False,
    ) -> tuple[bool, CheckpointStatus, int | None, str | None]: ...

    def commit_checkpoint(self, sequence: int, record_hash: str) -> TrustedCheckpoint: ...


def _coerce_hmac_key(
    *,
    hmac_key: bytes | str | None,
    hmac_key_env_var: str | None,
) -> bytes:
    raw_bytes: bytes | None = None
    if hmac_key is not None and hmac_key_env_var is not None:
        raise ValueError("Provide either hmac_key OR hmac_key_env_var, not both.")
    if hmac_key is not None:
        raw_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
    elif hmac_key_env_var is not None:
        if not _SAFE_IDENTIFIER_RE.match(hmac_key_env_var):
            raise ValueError("hmac_key_env_var must be a safe environment variable name.")
        env_val = os.environ.get(hmac_key_env_var, "")
        if not env_val:
            raise ValueError(
                f"Checkpoint HMAC key environment variable {hmac_key_env_var!r} is missing or empty."
            )
        raw_bytes = env_val.encode("utf-8")
    else:
        raise ValueError(
            "Trusted checkpoint requires an explicit hmac_key or hmac_key_env_var "
            "(key files alongside trace.jsonl are never created or trusted)."
        )

    if not isinstance(raw_bytes, bytes) or len(raw_bytes) < MIN_HMAC_KEY_BYTES:
        raise ValueError(
            f"Checkpoint HMAC key must be bytes of at least {MIN_HMAC_KEY_BYTES} bytes."
        )
    return raw_bytes


class FileHMACCheckpointStore:
    """File-backed HMAC-SHA256 checkpoint store stored outside the audit log directory."""

    def __init__(
        self,
        checkpoint_path: str | Path,
        *,
        hmac_key: bytes | str | None = None,
        hmac_key_env_var: str | None = None,
        trace_path: str | Path | None = None,
        log_id: str | None = None,
        allow_same_dir_checkpoint: bool = False,
    ) -> None:
        self._checkpoint_path = Path(checkpoint_path)
        if not self._checkpoint_path.name:
            raise ValueError("checkpoint_path must reference a file path.")
        if trace_path is not None:
            resolved_trace = Path(trace_path).resolve()
            resolved_cp = self._checkpoint_path.resolve()
            if resolved_cp == resolved_trace:
                raise ValueError("checkpoint_path must not equal trace_path.")
            if not allow_same_dir_checkpoint and resolved_cp.parent == resolved_trace.parent:
                raise ValueError(
                    "Trusted checkpoint must be stored outside trace.jsonl's directory "
                    "unless allow_same_dir_checkpoint=True is explicitly acknowledged."
                )

        if log_id is not None:
            if not isinstance(log_id, str) or not _SAFE_EXEC_ID_RE.match(log_id):
                raise ValueError("log_id must match ^[A-Za-z0-9_-]{1,64}$.")
            self._log_id = log_id
        elif trace_path is not None:
            self._log_id = derive_default_log_id(trace_path)
        else:
            self._log_id = derive_default_log_id(self._checkpoint_path)

        self._hmac_key = _coerce_hmac_key(
            hmac_key=hmac_key, hmac_key_env_var=hmac_key_env_var
        )
        self._lock = threading.Lock()

    @property
    def checkpoint_path(self) -> Path:
        return self._checkpoint_path

    @property
    def log_id(self) -> str:
        return self._log_id

    def __repr__(self) -> str:
        return (
            f"FileHMACCheckpointStore(checkpoint_path={str(self._checkpoint_path)!r}, "
            f"log_id={self._log_id!r}, hmac_key=[REDACTED])"
        )

    def load_checkpoint(self) -> TrustedCheckpoint | None:
        with self._lock:
            if not self._checkpoint_path.exists():
                return None
            try:
                if self._checkpoint_path.is_dir():
                    raise CheckpointUnavailableError(
                        "Checkpoint path points to a directory rather than a checkpoint file."
                    )
                raw = self._checkpoint_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise CheckpointUnavailableError(
                    f"Checkpoint storage unavailable ({type(exc).__name__})."
                ) from exc
            except UnicodeDecodeError as exc:
                raise CheckpointSignatureError(
                    f"Checkpoint file contains invalid UTF-8: {exc}"
                ) from exc

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CheckpointSignatureError(
                f"Checkpoint JSON is corrupted: {exc.msg}"
            ) from exc
        if not isinstance(data, dict):
            raise CheckpointSignatureError("Checkpoint root JSON value must be an object.")
        return TrustedCheckpoint.from_dict(data)

    def verify_against_log(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        allow_empty: bool = False,
    ) -> tuple[bool, CheckpointStatus, int | None, str | None]:
        try:
            cp = self.load_checkpoint()
        except CheckpointUnavailableError as exc:
            return False, CheckpointStatus.UNAVAILABLE, None, str(exc)
        except CheckpointSignatureError as exc:
            return False, CheckpointStatus.INVALID_SIGNATURE, None, str(exc)

        log_seq = int(records[-1]["sequence"]) if records else 0
        if cp is None:
            if allow_empty and log_seq == 0:
                return False, CheckpointStatus.MISSING, None, "Trusted checkpoint does not exist yet."
            return (
                False,
                CheckpointStatus.MISSING,
                None,
                "Trusted checkpoint is missing for configured audit log.",
            )

        if not cp.verify_signature(self._hmac_key):
            return (
                False,
                CheckpointStatus.INVALID_SIGNATURE,
                cp.sequence,
                "Trusted checkpoint HMAC signature verification failed.",
            )

        if cp.log_id != self._log_id:
            return (
                False,
                CheckpointStatus.INCONSISTENT,
                cp.sequence,
                f"Trusted checkpoint log_id {cp.log_id!r} does not match expected {self._log_id!r}.",
            )

        if log_seq == 0:
            return (
                False,
                CheckpointStatus.AUDIT_TRUNCATION_DETECTED,
                cp.sequence,
                f"Audit truncation detected: log is empty, but checkpoint records sequence {cp.sequence}.",
            )

        if cp.sequence > log_seq:
            return (
                False,
                CheckpointStatus.AUDIT_TRUNCATION_DETECTED,
                cp.sequence,
                f"Audit truncation detected: log ends at sequence {log_seq}, "
                f"but trusted checkpoint is at sequence {cp.sequence}.",
            )

        if cp.sequence < log_seq:
            historical_hash = records[cp.sequence - 1].get("record_hash")
            if historical_hash == cp.record_hash:
                return (
                    False,
                    CheckpointStatus.ROLLBACK_DETECTED,
                    cp.sequence,
                    f"Checkpoint rollback detected: checkpoint is at sequence {cp.sequence}, "
                    f"while audit log extends to sequence {log_seq}.",
                )
            return (
                False,
                CheckpointStatus.INCONSISTENT,
                cp.sequence,
                f"Trusted checkpoint hash disagrees with record at sequence {cp.sequence}.",
            )

        tail_hash = records[-1].get("record_hash")
        if tail_hash != cp.record_hash:
            return (
                False,
                CheckpointStatus.INCONSISTENT,
                cp.sequence,
                f"Trusted checkpoint record_hash mismatch at sequence {cp.sequence}.",
            )

        return True, CheckpointStatus.VALID, cp.sequence, None

    def commit_checkpoint(self, sequence: int, record_hash: str) -> TrustedCheckpoint:
        cp = TrustedCheckpoint.create(
            log_id=self._log_id,
            sequence=sequence,
            record_hash=record_hash,
            hmac_key=self._hmac_key,
        )
        payload = json.dumps(cp.to_dict(), sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
        with self._lock:
            try:
                self._checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    prefix=f".{self._checkpoint_path.name}.tmp.",
                    dir=str(self._checkpoint_path.parent),
                )
                tmp_path = Path(tmp_name)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(payload)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.replace(tmp_path, self._checkpoint_path)
                except Exception:
                    tmp_path.unlink(missing_ok=True)
                    raise
            except OSError as exc:
                raise CheckpointUnavailableError(
                    f"Failed to persist trusted checkpoint ({type(exc).__name__})."
                ) from exc
        return cp


TRACE_RECORD_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "sequence",
        "prev_hash",
        "record_hash",
        "timestamp",
        "type",
        "content",
        "execution_id",
        "event_type",
        "state",
        "tool_name",
        "tool_call_id",
        "status",
        "success",
        "authorization",
        "duration_ms",
        "error_category",
        "error_type",
        "circuit_breaker_state",
        "iteration",
        "max_iterations",
        "termination_reason",
        "tool_arguments",
        "result",
    }
)
TRACE_REQUIRED_BASE_KEYS: frozenset[str] = frozenset(
    {"schema_version", "timestamp", "execution_id", "event_type", "state"}
)
CB_RECORD_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "sequence",
        "prev_hash",
        "record_hash",
        "timestamp",
        "type",
        "content",
        "event_type",
        "execution_id",
        "state",
        "iteration",
        "max_iterations",
        "agent_state",
        "reason",
        "tripped",
        "exception_type",
        "error_category",
        "circuit_breaker_state",
        "termination_reason",
    }
)
CB_REQUIRED_BASE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "timestamp",
        "event_type",
        "execution_id",
        "state",
        "iteration",
        "max_iterations",
        "agent_state",
        "tripped",
        "circuit_breaker_state",
    }
)

EVENT_SPEC_BY_TYPE: dict[str, tuple[str, ...]] = {
    "initialize": ("status", "success", "circuit_breaker_state", "iteration", "max_iterations", "result"),
    "state_transition": ("status", "success"),
    "llm_response": ("status", "success", "duration_ms", "result"),
    "tool_execution": ("tool_name", "status", "success", "authorization", "duration_ms"),
    "tool_skipped": ("tool_name", "tool_call_id", "status", "success", "error_category"),
    "malformed_tool_call": ("tool_name", "tool_call_id", "status", "success", "error_category"),
    "workflow_guard_block": ("tool_name", "tool_call_id", "status", "success", "error_category"),
    "exploit_confirmed": ("tool_name", "tool_call_id", "status", "success"),
    "breach_unproven": ("tool_name", "tool_call_id", "status", "success", "termination_reason"),
    "remediation_verified": ("status", "success", "termination_reason", "result"),
    "tripwire_abort": ("status", "success", "authorization", "error_category", "termination_reason"),
    "killed_by_operator": ("status", "success", "authorization", "error_category", "termination_reason"),
    "inconclusive_termination": ("status", "success", "error_category", "termination_reason"),
    "max_attempts_exceeded": ("status", "success", "error_category", "termination_reason"),
    "error_termination": ("status", "success", "error_category", "termination_reason"),
}

_TERMINAL_TRACE_EVENTS: frozenset[str] = frozenset(
    {
        "breach_unproven",
        "remediation_verified",
        "tripwire_abort",
        "killed_by_operator",
        "inconclusive_termination",
        "max_attempts_exceeded",
        "error_termination",
    }
)
_LIFECYCLE_RESULT_KEYS: frozenset[str] = frozenset(
    {
        "target_file",
        "max_attempts",
        "execution_id",
        "tool_call_count",
        "tool_names",
        "has_text",
        "attempts_used",
        "patched_file_count",
    }
)


def _validate_nested_tool_arguments(
    tool_name: str | None, args: Any
) -> tuple[bool, str | None]:
    if args is None:
        return True, None
    if not isinstance(args, Mapping):
        return False, "tool_arguments must be an object or null."
    if tool_name == "read_file":
        allowed = {"file_path", "argument_count"}
    elif tool_name == "patch_src_file":
        allowed = {"file_path", "replacement_bytes", "replacement_sha256_prefix", "argument_count"}
    elif tool_name == "execute_exploit":
        allowed = {"exploit_bytes", "exploit_sha256_prefix", "argument_count"}
    elif tool_name == "run_test_suite":
        allowed = {"argument_count"}
    else:
        allowed = {"argument_count"}

    extra = set(args.keys()) - allowed
    if extra:
        return False, f"Unexpected keys in tool_arguments: {sorted(extra)}."

    for key, val in args.items():
        if key == "file_path":
            if not isinstance(val, str) or len(val) > 260:
                return False, "tool_arguments.file_path must be a string <= 260 chars."
        elif key in {"replacement_bytes", "exploit_bytes", "argument_count"}:
            if not _is_strict_int(val) or val < 0:
                return False, f"tool_arguments.{key} must be a non-negative int."
        elif key in {"replacement_sha256_prefix", "exploit_sha256_prefix"}:
            if not isinstance(val, str) or not _HEX_SHORT_RE.match(val):
                return False, f"tool_arguments.{key} must be a 12-char lowercase hex digest."
    return True, None


def _validate_nested_result(
    event_type: str, tool_name: str | None, result: Any
) -> tuple[bool, str | None]:
    if result is None:
        return True, None
    if not isinstance(result, Mapping):
        return False, "result must be an object or null."

    if event_type == "initialize":
        req = {"target_file", "max_attempts", "execution_id"}
        if set(result.keys()) != req:
            return False, f"initialize result keys must match {sorted(req)}."
        if not isinstance(result["target_file"], str):
            return False, "initialize result.target_file must be a str."
        if not _is_strict_int(result["max_attempts"]) or not (
            1 <= result["max_attempts"] <= HARD_MAX_ITERATIONS
        ):
            return False, "initialize result.max_attempts invalid."
        if not isinstance(result["execution_id"], str) or not _SAFE_EXEC_ID_RE.match(
            result["execution_id"]
        ):
            return False, "initialize result.execution_id invalid."
        return True, None

    if event_type == "llm_response":
        req = {"tool_call_count", "tool_names", "has_text"}
        if set(result.keys()) != req:
            return False, f"llm_response result keys must match {sorted(req)}."
        if not _is_strict_int(result["tool_call_count"]) or result["tool_call_count"] < 0:
            return False, "llm_response result.tool_call_count must be int >= 0."
        tool_names = result["tool_names"]
        if not isinstance(tool_names, list) or not all(
            isinstance(n, str) and n in (ALLOWED_TOOL_NAMES | {"UNKNOWN_TOOL"})
            for n in tool_names
        ):
            return False, "llm_response result.tool_names contains invalid tool name."
        if not isinstance(result["has_text"], bool):
            return False, "llm_response result.has_text must be bool."
        return True, None

    if event_type == "remediation_verified":
        req = {"attempts_used", "patched_file_count"}
        if set(result.keys()) != req:
            return False, f"remediation_verified result keys must match {sorted(req)}."
        if not _is_strict_int(result["attempts_used"]) or not (
            0 <= result["attempts_used"] <= HARD_MAX_ITERATIONS
        ):
            return False, "remediation_verified result.attempts_used invalid."
        if not _is_strict_int(result["patched_file_count"]) or result["patched_file_count"] < 1:
            return False, "remediation_verified result.patched_file_count must be >= 1."
        return True, None

    if event_type == "tool_execution":
        if tool_name == "read_file":
            allowed = {"success", "authorization", "status", "content_bytes"}
        elif tool_name == "patch_src_file":
            allowed = {"success", "authorization", "status"}
        elif tool_name == "execute_exploit":
            allowed = {
                "authorization",
                "status",
                "exit_code",
                "exploit_succeeded",
                "verification_valid",
                "stdout_bytes",
                "stderr_bytes",
            }
        elif tool_name == "run_test_suite":
            allowed = {
                "authorization",
                "status",
                "passed",
                "exit_code",
                "output_bytes",
                "errors_bytes",
            }
        else:
            allowed = _LIFECYCLE_RESULT_KEYS

        extra = set(result.keys()) - allowed
        if extra:
            return False, f"Unexpected keys in tool_execution result: {sorted(extra)}."
        for k, v in result.items():
            if k in {"success", "exploit_succeeded", "verification_valid", "passed"}:
                if k == "success":
                    if not isinstance(v, bool):
                        return False, "result.success must be bool."
                elif v is not None and not isinstance(v, bool):
                    return False, f"result.{k} must be bool or null."
            elif k == "authorization":
                if not isinstance(v, str) or v not in _VALID_AUTH_STRINGS:
                    return False, "result.authorization invalid."
            elif k == "status":
                if not isinstance(v, str) or v not in ALLOWED_TRACE_STATUSES:
                    return False, "result.status invalid."
            elif k in {"content_bytes", "stdout_bytes", "stderr_bytes", "output_bytes", "errors_bytes"}:
                if not _is_strict_int(v) or v < 0:
                    return False, f"result.{k} must be int >= 0."
            elif k == "exit_code":
                if v is not None and not _is_strict_int(v):
                    return False, "result.exit_code must be int or null."
        return True, None

    extra = set(result.keys()) - _LIFECYCLE_RESULT_KEYS
    if extra:
        return False, f"Unexpected keys in lifecycle result: {sorted(extra)}."
    for k, v in result.items():
        if k in {"target_file", "execution_id"}:
            if not isinstance(v, str):
                return False, f"result.{k} must be str."
        elif k in {"max_attempts", "tool_call_count", "attempts_used", "patched_file_count"}:
            if not _is_strict_int(v) or v < 0:
                return False, f"result.{k} must be int >= 0."
        elif k == "has_text":
            if not isinstance(v, bool):
                return False, "result.has_text must be bool."
        elif k == "tool_names":
            if not isinstance(v, list) or not all(
                isinstance(n, str) and n in (ALLOWED_TOOL_NAMES | {"UNKNOWN_TOOL"})
                for n in v
            ):
                return False, "result.tool_names invalid."
    return True, None


def validate_audit_record_schema(
    record: Mapping[str, Any],
    *,
    chain_required: bool = True,
) -> tuple[bool, str | None]:
    """Validate an audit JSONL record against one unified versioned schema (v1.0)."""
    if not isinstance(record, Mapping):
        return False, "Audit record must be a JSON object."

    schema_ver = record.get("schema_version")
    if schema_ver != RECORD_SCHEMA_VERSION:
        return False, f"Unsupported or missing schema_version {schema_ver!r}."

    ev_type = record.get("event_type")
    if not isinstance(ev_type, str) or ev_type not in (
        ALLOWED_TRACE_EVENT_TYPES | ALLOWED_CIRCUIT_BREAKER_EVENT_TYPES
    ):
        return False, f"Disallowed event_type {ev_type!r}."

    ts = record.get("timestamp")
    if not _is_valid_iso_timestamp(ts):
        return False, "Invalid or missing timezone-aware ISO-8601 timestamp."

    ui_type = record.get("type")
    if ui_type is not None and (
        not isinstance(ui_type, str) or ui_type not in ALLOWED_UI_TELEMETRY_TYPES
    ):
        return False, f"Disallowed UI telemetry type {ui_type!r}."

    ui_content = record.get("content")
    if ui_content is not None and not isinstance(ui_content, str):
        return False, "Telemetry content must be a string or null."

    exec_id = record.get("execution_id")
    if not isinstance(exec_id, str) or not _SAFE_EXEC_ID_RE.match(exec_id):
        return False, f"Invalid execution_id {exec_id!r}."

    if chain_required:
        seq = record.get("sequence")
        if not _is_strict_int(seq) or seq < 1:
            return False, f"Invalid sequence {seq!r}."
        prev_hash = record.get("prev_hash")
        rec_hash = record.get("record_hash")
        if not isinstance(prev_hash, str) or not _HEX_SHA256_RE.match(prev_hash):
            return False, "Invalid prev_hash."
        if not isinstance(rec_hash, str) or not _HEX_SHA256_RE.match(rec_hash):
            return False, "Invalid record_hash."

    err_cat = record.get("error_category")
    if err_cat is not None and (
        not isinstance(err_cat, str) or err_cat not in ALLOWED_ERROR_CATEGORIES
    ):
        return False, f"Disallowed error_category {err_cat!r}."

    term_reason = record.get("termination_reason")
    if term_reason is not None and (
        not isinstance(term_reason, str)
        or term_reason not in ALLOWED_TERMINATION_REASONS
    ):
        return False, f"Disallowed termination_reason {term_reason!r}."

    cb_state = record.get("circuit_breaker_state")
    if cb_state is not None and cb_state not in {"CLOSED", "TRIPPED"}:
        return False, f"Disallowed circuit_breaker_state {cb_state!r}."

    iteration = record.get("iteration")
    max_iterations = record.get("max_iterations")
    if iteration is not None and (
        not _is_strict_int(iteration) or not (0 <= iteration <= HARD_MAX_ITERATIONS)
    ):
        return False, f"Invalid iteration {iteration!r}."
    if max_iterations is not None and (
        not _is_strict_int(max_iterations) or not (1 <= max_iterations <= HARD_MAX_ITERATIONS)
    ):
        return False, f"Invalid max_iterations {max_iterations!r}."
    if iteration is not None and max_iterations is not None and iteration > max_iterations:
        return False, f"iteration ({iteration}) cannot exceed max_iterations ({max_iterations})."

    if ev_type in ALLOWED_CIRCUIT_BREAKER_EVENT_TYPES:
        extra_keys = set(record.keys()) - CB_RECORD_TOP_KEYS
        if extra_keys:
            return False, f"Unexpected top-level keys in circuit-breaker record: {sorted(extra_keys)}."
        missing = sorted(CB_REQUIRED_BASE_KEYS - set(record.keys()))
        if missing:
            return False, f"Incomplete circuit-breaker record; missing {missing}."
        state = record.get("state")
        if state not in {"CLOSED", "TRIPPED"}:
            return False, f"Disallowed circuit-breaker state {state!r}."
        if cb_state != state:
            return False, "circuit_breaker_state must match state."
        tripped = record.get("tripped")
        if not isinstance(tripped, bool) or tripped != (state == "TRIPPED"):
            return False, "tripped boolean disagrees with circuit-breaker state."
        agent_state = record.get("agent_state")
        if not isinstance(agent_state, str) or agent_state not in ALLOWED_TELEMETRY_AGENT_STATES:
            return False, f"Disallowed agent_state {agent_state!r}."
        reason = record.get("reason")
        if tripped:
            if not isinstance(reason, str) or reason not in {r.value for r in CircuitBreakerTripReason}:
                return False, f"TRIPPED record has invalid reason {reason!r}."
            if term_reason != reason:
                return False, "TRIPPED termination_reason must match reason."
        else:
            if reason is not None:
                return False, "CLOSED circuit-breaker record must have reason=None."
            if term_reason is not None:
                return False, "CLOSED circuit-breaker record must have termination_reason=None."
        exc_type = record.get("exception_type")
        if exc_type is not None and (
            not isinstance(exc_type, str) or not _SAFE_IDENTIFIER_RE.match(exc_type)
        ):
            return False, "Invalid exception_type."
        return True, None

    extra_keys = set(record.keys()) - TRACE_RECORD_TOP_KEYS
    if extra_keys:
        return False, f"Unexpected top-level keys in trace record: {sorted(extra_keys)}."
    missing = sorted(TRACE_REQUIRED_BASE_KEYS - set(record.keys()))
    if missing:
        return False, f"Incomplete trace record; missing {missing}."

    state = record.get("state")
    allowed_states_for_ev = (
        ALLOWED_TELEMETRY_AGENT_STATES
        if ev_type in {"error_termination", "tripwire_abort"}
        else ALLOWED_AGENT_STATES
    )
    if not isinstance(state, str) or state not in allowed_states_for_ev:
        return False, f"Disallowed state {state!r} for event_type {ev_type!r}."

    for req_field in EVENT_SPEC_BY_TYPE[ev_type]:
        if record.get(req_field) is None:
            return False, f"Event {ev_type!r} requires non-null field {req_field!r}."

    tool_name = record.get("tool_name")
    if tool_name is not None and (
        not isinstance(tool_name, str)
        or tool_name not in (ALLOWED_TOOL_NAMES | {"UNKNOWN_TOOL"})
    ):
        return False, f"Disallowed tool_name {tool_name!r}."
    if ev_type in {"exploit_confirmed", "breach_unproven"} and (
        not isinstance(tool_name, str) or tool_name not in ALLOWED_TOOL_NAMES
    ):
        return False, f"Event {ev_type!r} requires authorized tool_name."
    if ev_type == "tool_execution" and tool_name == "UNKNOWN_TOOL" and record.get("success") is not False:
        return False, "tool_execution with UNKNOWN_TOOL must record success=False."

    call_id = record.get("tool_call_id")
    if call_id is not None and (
        not isinstance(call_id, str)
        or not (_SAFE_CALL_ID_RE.match(call_id) or _SANITIZED_CALL_ID_RE.match(call_id))
    ):
        return False, "Invalid tool_call_id."

    status = record.get("status")
    if status is not None and (
        not isinstance(status, str) or status not in ALLOWED_TRACE_STATUSES
    ):
        return False, f"Disallowed status {status!r}."

    success = record.get("success")
    if success is not None and not isinstance(success, bool):
        return False, "success must be a bool or null."

    auth = record.get("authorization")
    if auth is not None and (
        not isinstance(auth, str) or auth not in _VALID_AUTH_STRINGS
    ):
        return False, f"Disallowed authorization {auth!r}."

    duration_ms = record.get("duration_ms")
    if duration_ms is not None and not _is_finite_non_negative_number(duration_ms):
        return False, f"Invalid duration_ms {duration_ms!r}."

    err_type = record.get("error_type")
    if err_type is not None and (
        not isinstance(err_type, str) or not _SAFE_IDENTIFIER_RE.match(err_type)
    ):
        return False, "Invalid error_type."

    if ev_type not in _TERMINAL_TRACE_EVENTS and term_reason is not None:
        return False, f"Non-terminal event {ev_type!r} must not carry termination_reason."

    ok_args, err_args = _validate_nested_tool_arguments(tool_name, record.get("tool_arguments"))
    if not ok_args:
        return False, err_args
    ok_res, err_res = _validate_nested_result(ev_type, tool_name, record.get("result"))
    if not ok_res:
        return False, err_res

    return True, None


def _read_verified_chain_state(
    fh: Any,
    *,
    checkpoint_store: CheckpointStore | None = None,
) -> tuple[int, str]:
    """Read and fully verify ALL existing records and any configured checkpoint under lock."""
    fh.seek(0, os.SEEK_END)
    file_size = fh.tell()
    if file_size == 0:
        if checkpoint_store is not None:
            try:
                existing_cp = checkpoint_store.load_checkpoint()
            except CheckpointError as exc:
                raise AuditLoggingError(f"Trusted checkpoint check failed before append: {exc}") from exc
            if existing_cp is not None:
                raise AuditLoggingError(
                    "Audit truncation detected: trace file is empty while a trusted checkpoint "
                    f"exists at sequence {existing_cp.sequence}; refusing append."
                )
        return 1, GENESIS_HASH

    fh.seek(0, os.SEEK_SET)
    raw_bytes = fh.read()
    if not raw_bytes.endswith(b"\n"):
        raise AuditLoggingError(
            "Existing audit log ends with an incomplete unterminated record; refusing append."
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditLoggingError(
            f"Existing audit log contains invalid UTF-8 ({exc}); refusing append."
        ) from exc

    lines = text.splitlines()
    if not lines:
        return 1, GENESIS_HASH

    expected_prev = GENESIS_HASH
    expected_seq = 1
    verified_records: list[dict[str, Any]] = []

    for idx, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            raise AuditLoggingError(
                f"Existing audit log contains blank line at {idx}; refusing append."
            )
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise AuditLoggingError(
                f"Existing audit log has invalid JSON at line {idx} ({exc.msg}); refusing append."
            ) from exc
        if not isinstance(obj, dict):
            raise AuditLoggingError(
                f"Existing audit log line {idx} is not a JSON object; refusing append."
            )

        schema_ok, schema_err = validate_audit_record_schema(obj, chain_required=True)
        if not schema_ok:
            raise AuditLoggingError(
                f"Existing audit log failed schema validation at line {idx} ({schema_err}); refusing append."
            )

        seq = obj.get("sequence")
        if seq != expected_seq:
            raise AuditLoggingError(
                f"Existing audit log sequence mismatch at line {idx}: expected {expected_seq}, got {seq!r}; refusing append."
            )
        prev_hash = obj.get("prev_hash")
        if prev_hash != expected_prev:
            raise AuditLoggingError(
                f"Existing audit log hash chain broken at line {idx}: prev_hash mismatch; refusing append."
            )
        rec_hash = obj.get("record_hash")
        if rec_hash != compute_record_hash(obj):
            raise AuditLoggingError(
                f"Existing audit log record_hash mismatch at line {idx}; refusing append."
            )

        verified_records.append(obj)
        expected_prev = rec_hash
        expected_seq += 1

    if checkpoint_store is not None:
        cp_ok, cp_status, _, cp_err = checkpoint_store.verify_against_log(
            verified_records, allow_empty=False
        )
        if not cp_ok:
            raise AuditLoggingError(
                f"Trusted checkpoint verification failed ({cp_status.value}: {cp_err}); refusing append."
            )

    return expected_seq, expected_prev


def append_audit_record_atomic(
    path: Path,
    base_record: Mapping[str, Any],
    *,
    checkpoint_store: CheckpointStore | None = None,
) -> dict[str, Any]:
    """Append a schema-validated, hash-chained audit record atomically under lock."""
    thread_lock = get_path_write_lock(path)
    with thread_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as fh:
            fd = fh.fileno()
            _acquire_os_file_lock(fd)
            try:
                next_seq, prev_hash = _read_verified_chain_state(
                    fh, checkpoint_store=checkpoint_store
                )
                complete_record = dict(base_record)
                complete_record["schema_version"] = RECORD_SCHEMA_VERSION
                complete_record["sequence"] = next_seq
                complete_record["prev_hash"] = prev_hash
                complete_record["record_hash"] = compute_record_hash(complete_record)

                schema_ok, schema_err = validate_audit_record_schema(
                    complete_record, chain_required=True
                )
                if not schema_ok:
                    raise AuditLoggingError(
                        f"New audit record failed schema validation: {schema_err}"
                    )

                line = (
                    json.dumps(complete_record, ensure_ascii=False, allow_nan=False)
                    + "\n"
                )
                fh.seek(0, os.SEEK_END)
                fh.write(line.encode("utf-8"))
                fh.flush()
                try:
                    os.fsync(fd)
                except OSError:
                    pass

                if checkpoint_store is not None:
                    try:
                        checkpoint_store.commit_checkpoint(
                            next_seq, complete_record["record_hash"]
                        )
                    except CheckpointError as exc:
                        raise AuditLoggingError(
                            f"Failed to update trusted checkpoint after append ({exc})."
                        ) from exc

                return complete_record
            finally:
                _release_os_file_lock(fd)


def append_jsonl_line_atomic(path: Path, json_line: str) -> None:
    """Append one pre-serialized JSONL line atomically across threads and processes."""
    thread_lock = get_path_write_lock(path)
    payload = (json_line + "\n").encode("utf-8")
    with thread_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as fh:
            fd = fh.fileno()
            _acquire_os_file_lock(fd)
            try:
                fh.seek(0, os.SEEK_END)
                fh.write(payload)
                fh.flush()
            finally:
                _release_os_file_lock(fd)


append_jsonl_line_threadsafe = append_jsonl_line_atomic


class CircuitBreakerState(str, Enum):
    """One-way states for a single-run Three-Strike Circuit Breaker."""

    CLOSED = "CLOSED"
    TRIPPED = "TRIPPED"


class CircuitBreakerEventType(str, Enum):
    """Strict allowlisted event types emitted by the circuit breaker."""

    INITIALIZED = "CIRCUIT_BREAKER_INITIALIZED"
    ITERATION_STARTED = "CIRCUIT_BREAKER_ITERATION"
    TRIPPED = "CIRCUIT_BREAKER_TRIPPED"


ALLOWED_CIRCUIT_BREAKER_EVENT_TYPES: frozenset[str] = frozenset(
    e.value for e in CircuitBreakerEventType
)


class CircuitBreakerTripReason(str, Enum):
    """Strict allowlisted termination reasons when the breaker trips."""

    MAX_ITERATIONS_EXCEEDED = "MAX_ITERATIONS_EXCEEDED"
    TRIPWIRE_EXCEPTION = "TRIPWIRE_EXCEPTION"
    ALREADY_TRIPPED = "ALREADY_TRIPPED"
    INVALID_STATE = "INVALID_STATE"
    LOGGING_FAILURE = "LOGGING_FAILURE"


class CircuitBreakerError(RuntimeError):
    """Base error raised when the circuit breaker halts execution."""


class AuditLoggingError(CircuitBreakerError):
    """Raised when writing an audit trace event fails (halt-on-failure)."""


class CircuitBreakerTrippedError(CircuitBreakerError):
    """Raised when an operation is attempted while or after the breaker trips."""

    def __init__(
        self,
        message: str,
        *,
        reason: CircuitBreakerTripReason,
        iteration: int,
        max_iterations: int,
        exception_type: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.iteration = iteration
        self.max_iterations = max_iterations
        self.exception_type = exception_type


def _normalize_agent_state(agent_state: str | Enum | None) -> str:
    return normalize_agent_state(agent_state, strict=False, allow_unknown=False)


def _safe_exception_type_name(exc: BaseException | str | None) -> str | None:
    if exc is None:
        return None
    name = exc if isinstance(exc, str) else type(exc).__name__
    return name if _SAFE_IDENTIFIER_RE.match(name) else "UnknownException"


def _derive_cb_ui_fields(
    *,
    event_type: str,
    execution_id: str,
    iteration: int,
    max_iterations: int,
    reason: str | None,
    exception_type: str | None,
) -> tuple[str, str]:
    """Derive UI-compatible ``(type, content)`` strictly from allowlisted CB fields."""
    if event_type == CircuitBreakerEventType.INITIALIZED.value:
        return (
            "thought",
            f"Initialized Zero-Trust session ({execution_id}) with {max_iterations}-strike circuit breaker [CLOSED]",
        )
    if event_type == CircuitBreakerEventType.ITERATION_STARTED.value:
        return (
            "execution",
            f"Starting remediation attempt {iteration}/{max_iterations}...",
        )
    if reason == CircuitBreakerTripReason.TRIPWIRE_EXCEPTION.value:
        exc_label = exception_type or "TripwireException"
        return (
            "execution",
            f"TRIPWIRE ACTIVATED: Vault security boundary blocked execution ({exc_label}) [TRIPPED]",
        )
    if reason == CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED.value:
        return (
            "execution",
            f"3-strike circuit breaker tripped: maximum {max_iterations} attempts exceeded [CIRCUIT_BREAKER]",
        )
    return (
        "execution",
        f"Circuit breaker tripped ({reason or 'UNKNOWN'}) [TRIPPED]",
    )


@dataclass(frozen=True)
class CircuitBreakerEvent:
    """Allowlisted JSONL-serializable event representing circuit-breaker state."""

    timestamp: str
    event_type: str
    execution_id: str
    state: str
    iteration: int
    max_iterations: int
    agent_state: str
    reason: str | None
    tripped: bool
    exception_type: str | None = None
    error_category: str | None = None
    circuit_breaker_state: str | None = None
    termination_reason: str | None = None
    type: str | None = None
    content: str | None = None
    schema_version: str = RECORD_SCHEMA_VERSION
    sequence: int | None = None
    prev_hash: str | None = None
    record_hash: str | None = None

    def __post_init__(self) -> None:
        if self.event_type not in ALLOWED_CIRCUIT_BREAKER_EVENT_TYPES:
            raise ValueError(f"Disallowed circuit-breaker event_type: {self.event_type!r}")
        if self.state not in {s.value for s in CircuitBreakerState}:
            raise ValueError(f"Disallowed circuit-breaker state: {self.state!r}")
        if self.reason is not None and self.reason not in {
            r.value for r in CircuitBreakerTripReason
        }:
            raise ValueError(f"Disallowed circuit-breaker reason: {self.reason!r}")
        if self.agent_state not in ALLOWED_TELEMETRY_AGENT_STATES:
            raise ValueError(f"Disallowed agent_state: {self.agent_state!r}")
        if not isinstance(self.tripped, bool):
            raise ValueError("tripped must be a bool.")
        if isinstance(self.iteration, bool) or not isinstance(self.iteration, int):
            raise ValueError("iteration must be an int.")
        if isinstance(self.max_iterations, bool) or not isinstance(self.max_iterations, int):
            raise ValueError("max_iterations must be an int.")
        if not _SAFE_EXEC_ID_RE.match(self.execution_id):
            raise ValueError("execution_id contains invalid characters.")
        if self.exception_type is not None and not _SAFE_IDENTIFIER_RE.match(
            self.exception_type
        ):
            raise ValueError("exception_type must be a safe identifier.")
        resolved_cb_state = self.circuit_breaker_state or self.state
        resolved_term_reason = (
            self.termination_reason if self.termination_reason is not None else self.reason
        )
        if resolved_term_reason is not None:
            resolved_term_reason = normalize_termination_reason(
                resolved_term_reason, strict=True
            )
        object.__setattr__(self, "circuit_breaker_state", resolved_cb_state)
        object.__setattr__(self, "termination_reason", resolved_term_reason)
        if self.error_category is not None:
            if self.error_category not in ALLOWED_ERROR_CATEGORIES:
                raise ValueError(f"Disallowed error_category: {self.error_category!r}")
        if self.type is None or self.content is None:
            ui_type, ui_content = _derive_cb_ui_fields(
                event_type=self.event_type,
                execution_id=self.execution_id,
                iteration=self.iteration,
                max_iterations=self.max_iterations,
                reason=self.reason,
                exception_type=self.exception_type,
            )
            if self.type is None:
                object.__setattr__(self, "type", ui_type)
            if self.content is None:
                object.__setattr__(self, "content", ui_content)

        schema_ok, schema_err = validate_audit_record_schema(
            self.to_chain_payload(), chain_required=False
        )
        if not schema_ok:
            raise ValueError(f"Invalid CircuitBreakerEvent schema: {schema_err}")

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


class CircuitBreakerTraceSink(Protocol):
    def log_circuit_breaker_event(self, event: CircuitBreakerEvent) -> Any: ...


class ThreeStrikeCircuitBreaker:
    """Authoritative Three-Strike Circuit Breaker for a single NullForge run."""

    def __init__(
        self,
        *,
        max_iterations: int = HARD_MAX_ITERATIONS,
        execution_id: str | None = None,
        trace_sink: CircuitBreakerTraceSink | None = None,
        trace_path: str | Path | None = None,
        checkpoint_store: CheckpointStore | None = None,
        extra_tripwire_types: tuple[type[Exception], ...] = (),
        agent_state: str | Enum = "INITIALIZING",
    ) -> None:
        if isinstance(max_iterations, bool) or not isinstance(max_iterations, int):
            raise ValueError(
                f"max_iterations must be an integer between 1 and {HARD_MAX_ITERATIONS}."
            )
        if not (1 <= max_iterations <= HARD_MAX_ITERATIONS):
            raise ValueError(
                f"max_iterations must be between 1 and {HARD_MAX_ITERATIONS} inclusive; "
                f"got {max_iterations}."
            )

        if execution_id is None:
            resolved_exec_id = f"run-{uuid.uuid4().hex[:12]}"
        else:
            if not isinstance(execution_id, str) or not _SAFE_EXEC_ID_RE.match(
                execution_id
            ):
                raise ValueError(
                    "execution_id must match ^[A-Za-z0-9_-]{1,64}$."
                )
            resolved_exec_id = execution_id

        self._lock = threading.Lock()
        self._max_iterations = max_iterations
        self._execution_id = resolved_exec_id
        self._trace_sink = trace_sink
        self._trace_path = Path(trace_path) if trace_path is not None else None
        self._checkpoint_store = checkpoint_store
        self._extra_tripwire_types = extra_tripwire_types

        self._state = CircuitBreakerState.CLOSED
        self._iteration = 0
        self._reason: CircuitBreakerTripReason | None = None
        self._exception_type: str | None = None
        self._init_logged = False
        self._trip_logged = False
        self._run_claimed = False
        self._events: list[CircuitBreakerEvent] = []

        self._emit_initialization_once(agent_state)

    def _emit_initialization_once(self, agent_state: str | Enum) -> None:
        norm_state = _normalize_agent_state(agent_state)
        with self._lock:
            if self._init_logged:
                return
            self._init_logged = True
            init_event = CircuitBreakerEvent(
                timestamp=utc_timestamp_z(),
                event_type=CircuitBreakerEventType.INITIALIZED.value,
                execution_id=self._execution_id,
                state=CircuitBreakerState.CLOSED.value,
                circuit_breaker_state=CircuitBreakerState.CLOSED.value,
                iteration=0,
                max_iterations=self._max_iterations,
                agent_state=norm_state,
                reason=None,
                termination_reason=None,
                error_category=None,
                tripped=False,
                exception_type=None,
            )
            self._events.append(init_event)

        self._emit_event_or_fail_closed(init_event)

    def claim_for_run(self, expected_sink: CircuitBreakerTraceSink) -> None:
        with self._lock:
            if self._trace_sink is None:
                raise ValueError(
                    "Injected ThreeStrikeCircuitBreaker must have a configured trace_sink."
                )
            if self._trace_sink is not expected_sink:
                raise ValueError(
                    "Injected ThreeStrikeCircuitBreaker trace_sink does not match AgentLoop's trace_logger."
                )
            if self._state == CircuitBreakerState.TRIPPED:
                raise ValueError(
                    "Injected ThreeStrikeCircuitBreaker is already TRIPPED and cannot be used."
                )
            if self._iteration != 0 or len(self._events) > 1 or self._trip_logged:
                raise ValueError(
                    "Injected ThreeStrikeCircuitBreaker has already been used (iteration != 0)."
                )
            if self._run_claimed:
                raise RuntimeError(
                    "ThreeStrikeCircuitBreaker is already bound to a prior run and cannot be reused."
                )
            self._run_claimed = True

    @property
    def execution_id(self) -> str:
        return self._execution_id

    @property
    def trace_sink(self) -> CircuitBreakerTraceSink | None:
        return self._trace_sink

    @property
    def state(self) -> CircuitBreakerState:
        with self._lock:
            return self._state

    @property
    def iteration(self) -> int:
        with self._lock:
            return self._iteration

    @property
    def max_iterations(self) -> int:
        return self._max_iterations

    @property
    def tripped(self) -> bool:
        with self._lock:
            return self._state == CircuitBreakerState.TRIPPED

    @property
    def reason(self) -> CircuitBreakerTripReason | None:
        with self._lock:
            return self._reason

    @property
    def exception_type(self) -> str | None:
        with self._lock:
            return self._exception_type

    @property
    def events(self) -> tuple[CircuitBreakerEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def can_start_iteration(self) -> bool:
        with self._lock:
            return (
                self._state == CircuitBreakerState.CLOSED
                and self._iteration < self._max_iterations
            )

    def ensure_can_dispatch(self, agent_state: str | Enum = "UNKNOWN") -> None:
        with self._lock:
            if self._state == CircuitBreakerState.TRIPPED:
                raise CircuitBreakerTrippedError(
                    "Circuit breaker is TRIPPED; further tool or LLM calls are blocked.",
                    reason=self._reason or CircuitBreakerTripReason.ALREADY_TRIPPED,
                    iteration=self._iteration,
                    max_iterations=self._max_iterations,
                    exception_type=self._exception_type,
                )

    def begin_iteration(self, agent_state: str | Enum = "PATCHING") -> int:
        norm_state = _normalize_agent_state(agent_state)
        event_to_emit: CircuitBreakerEvent | None = None
        tripped_error: CircuitBreakerTrippedError | None = None
        started_iteration = 0

        with self._lock:
            if self._state == CircuitBreakerState.TRIPPED:
                raise CircuitBreakerTrippedError(
                    "Circuit breaker is already TRIPPED; additional remediation iterations are blocked.",
                    reason=self._reason or CircuitBreakerTripReason.ALREADY_TRIPPED,
                    iteration=self._iteration,
                    max_iterations=self._max_iterations,
                    exception_type=self._exception_type,
                )

            if self._iteration >= self._max_iterations:
                event_to_emit = self._transition_to_tripped_locked(
                    reason=CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED,
                    agent_state=norm_state,
                    exception_type=None,
                )
                tripped_error = CircuitBreakerTrippedError(
                    f"Maximum remediation iterations ({self._max_iterations}) exceeded.",
                    reason=CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED,
                    iteration=self._iteration,
                    max_iterations=self._max_iterations,
                )
            else:
                self._iteration += 1
                started_iteration = self._iteration
                event_to_emit = CircuitBreakerEvent(
                    timestamp=utc_timestamp_z(),
                    event_type=CircuitBreakerEventType.ITERATION_STARTED.value,
                    execution_id=self._execution_id,
                    state=CircuitBreakerState.CLOSED.value,
                    circuit_breaker_state=CircuitBreakerState.CLOSED.value,
                    iteration=self._iteration,
                    max_iterations=self._max_iterations,
                    agent_state=norm_state,
                    reason=None,
                    termination_reason=None,
                    error_category=None,
                    tripped=False,
                    exception_type=None,
                )
                self._events.append(event_to_emit)

        if event_to_emit is not None:
            self._emit_event_or_fail_closed(event_to_emit)

        if tripped_error is not None:
            raise tripped_error

        return started_iteration

    def record_limit_exceeded(
        self, *, agent_state: str | Enum = "ABORTED"
    ) -> CircuitBreakerEvent | None:
        return self._trip(
            reason=CircuitBreakerTripReason.MAX_ITERATIONS_EXCEEDED,
            agent_state=agent_state,
            exception_type=None,
        )

    def trip_on_tripwire(
        self,
        exc: BaseException,
        *,
        agent_state: str | Enum = "ABORTED",
    ) -> CircuitBreakerEvent | None:
        return self._trip(
            reason=CircuitBreakerTripReason.TRIPWIRE_EXCEPTION,
            agent_state=agent_state,
            exception_type=_safe_exception_type_name(exc),
        )

    def trip_on_invalid_state(
        self, *, agent_state: str | Enum = "ABORTED"
    ) -> CircuitBreakerEvent | None:
        return self._trip(
            reason=CircuitBreakerTripReason.INVALID_STATE,
            agent_state=agent_state,
            exception_type=None,
        )

    def handle_exception(
        self,
        exc: BaseException,
        *,
        agent_state: str | Enum = "ABORTED",
    ) -> bool:
        if is_tripwire_exception(exc, self._extra_tripwire_types):
            self.trip_on_tripwire(exc, agent_state=agent_state)
            return True
        return False

    def _trip(
        self,
        *,
        reason: CircuitBreakerTripReason,
        agent_state: str | Enum,
        exception_type: str | None,
    ) -> CircuitBreakerEvent | None:
        norm_state = _normalize_agent_state(agent_state)
        with self._lock:
            event = self._transition_to_tripped_locked(
                reason=reason,
                agent_state=norm_state,
                exception_type=exception_type,
            )

        if event is not None:
            self._emit_event_or_fail_closed(event)
        return event

    def _transition_to_tripped_locked(
        self,
        *,
        reason: CircuitBreakerTripReason,
        agent_state: str,
        exception_type: str | None,
    ) -> CircuitBreakerEvent | None:
        if self._state == CircuitBreakerState.TRIPPED:
            return None

        self._state = CircuitBreakerState.TRIPPED
        self._reason = reason
        self._exception_type = exception_type
        if self._trip_logged:
            return None
        self._trip_logged = True

        err_cat = (
            ErrorCategory.AUDIT_LOG_FAILURE.value
            if reason == CircuitBreakerTripReason.LOGGING_FAILURE
            else ErrorCategory.CIRCUIT_BREAKER.value
        )
        event = CircuitBreakerEvent(
            timestamp=utc_timestamp_z(),
            event_type=CircuitBreakerEventType.TRIPPED.value,
            execution_id=self._execution_id,
            state=CircuitBreakerState.TRIPPED.value,
            circuit_breaker_state=CircuitBreakerState.TRIPPED.value,
            iteration=self._iteration,
            max_iterations=self._max_iterations,
            agent_state=agent_state,
            reason=reason.value,
            termination_reason=reason.value,
            error_category=err_cat,
            tripped=True,
            exception_type=exception_type,
        )
        self._events.append(event)
        return event

    def _emit_event_or_fail_closed(self, event: CircuitBreakerEvent) -> None:
        try:
            if self._trace_sink is not None:
                self._trace_sink.log_circuit_breaker_event(event)
            elif self._trace_path is not None:
                chained = append_audit_record_atomic(
                    self._trace_path,
                    event.to_chain_payload(),
                    checkpoint_store=self._checkpoint_store,
                )
                with self._lock:
                    if self._events and self._events[-1] is event:
                        self._events[-1] = CircuitBreakerEvent(
                            **{
                                **asdict(event),
                                "sequence": chained["sequence"],
                                "prev_hash": chained["prev_hash"],
                                "record_hash": chained["record_hash"],
                            }
                        )
        except Exception as exc:
            with self._lock:
                if self._state != CircuitBreakerState.TRIPPED:
                    self._state = CircuitBreakerState.TRIPPED
                    self._reason = CircuitBreakerTripReason.LOGGING_FAILURE
                    self._exception_type = _safe_exception_type_name(exc)
            raise AuditLoggingError(
                f"Audit logging failed ({type(exc).__name__}); halting execution securely."
            ) from exc
