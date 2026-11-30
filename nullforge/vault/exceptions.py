"""Structured security exceptions for NullForge Vault.

Developer 2 ("The Brain") catches :class:`TripwireException` (and its more
specific subclasses) to drive the 3-Strike Circuit Breaker and emit structured
JSONL telemetry records into ``trace.jsonl``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any


def _json_safe(value: Any) -> Any:
    """Recursively coerce arbitrary metadata into JSON-serializable primitives."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return str(value)


class TripwireException(Exception):
    """Base Zero-Trust security halt exception raised by NullForge Vault.

    Attributes:
        code: Machine-readable violation identifier (e.g.
            ``ATTEMPTED_TEST_TAMPERING``, ``UNAUTHORIZED_PATH_ACCESS``,
            ``SECRET_EXFILTRATION_ATTEMPT``, ``SANDBOX_TIMEOUT``,
            ``MALICIOUS_PAYLOAD_DETECTED``).
        message: Human-readable explanation of the blocked operation.
        target_path: Optional workspace-relative or raw path involved in the
            violation.
        severity: Alert severity level (defaults to ``"CRITICAL"``).
        timestamp: UTC ISO-8601 timestamp recorded when the exception was raised.
        details: Additional JSON-serializable diagnostic telemetry.
    """

    DEFAULT_CODE: str = "TRIPWIRE_VIOLATION"
    DEFAULT_MESSAGE: str = "Zero-Trust security tripwire triggered."

    def __init__(
        self,
        code: str | None = None,
        message: str | None = None,
        target_path: str | None = None,
        severity: str = "CRITICAL",
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        # Support ergonomic single-argument message calls like TestTamperingException("blocked")
        # while prioritizing explicit (code, message) or keyword-arg usage.
        if code is not None and message is None and (" " in code or not code.replace("_", "").isupper()):
            resolved_code = self.DEFAULT_CODE
            resolved_message = code
        else:
            resolved_code = code or self.DEFAULT_CODE
            resolved_message = message or self.DEFAULT_MESSAGE

        self.code: str = str(resolved_code)
        self.message: str = str(resolved_message)
        self.target_path: str | None = str(target_path) if target_path is not None else None
        self.severity: str = str(severity)
        self.timestamp: str = datetime.now(timezone.utc).isoformat()
        self.details: dict[str, Any] = _json_safe(details) if details else {}

        summary = f"[{self.code}] {self.message}"
        if self.target_path is not None:
            summary = f"{summary} (target={self.target_path})"
        super().__init__(summary)

    def to_dict(self) -> dict[str, Any]:
        """Serialize exception telemetry into a JSON-safe audit dictionary."""
        payload: dict[str, Any] = {
            "exception_type": type(self).__name__,
            "code": self.code,
            "message": self.message,
            "target_path": self.target_path,
            "severity": self.severity,
            "timestamp": self.timestamp,
            "details": _json_safe(self.details),
        }
        # Guarantee round-trip JSON serializability for trace.jsonl writers.
        json.dumps(payload)
        return payload


class TestTamperingException(TripwireException):
    """Raised when untrusted code attempts to modify files inside ``tests/``."""

    __test__ = False
    DEFAULT_CODE = "ATTEMPTED_TEST_TAMPERING"
    DEFAULT_MESSAGE = "Write access to immutable tests/ ledger is strictly prohibited."


class UnauthorizedPathException(TripwireException):
    """Raised on access attempts outside authorized ``src/`` or ``tests/`` ACLs."""

    DEFAULT_CODE = "UNAUTHORIZED_PATH_ACCESS"
    DEFAULT_MESSAGE = "Access to protected or out-of-bounds path is denied."


class SandboxTimeoutException(TripwireException):
    """Raised when an ephemeral sandbox execution exceeds its hard time limit."""

    DEFAULT_CODE = "SANDBOX_TIMEOUT"
    DEFAULT_MESSAGE = "Sandboxed execution exceeded maximum allowed runtime."


class AirlockViolationException(TripwireException):
    """Raised when the Airlock detects high-confidence prompt injection payloads."""

    DEFAULT_CODE = "MALICIOUS_PAYLOAD_DETECTED"
    DEFAULT_MESSAGE = "Malicious prompt-injection or obfuscated payload detected in input."


class KillSwitchException(TripwireException):
    """Raised immediately when an operator or auto-kill trigger halts the run."""

    DEFAULT_CODE = "KILLED_BY_OPERATOR"
    DEFAULT_MESSAGE = "Execution halted and writes frozen by NullForge Kill Switch."


__all__ = [
    "TripwireException",
    "TestTamperingException",
    "UnauthorizedPathException",
    "SandboxTimeoutException",
    "AirlockViolationException",
    "KillSwitchException",
]
