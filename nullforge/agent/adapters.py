"""Developer 1 security/sandbox integration contracts, shared policies, and mocks."""

from __future__ import annotations

import ntpath
import os
import posixpath
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Literal, TypedDict

from nullforge.agent.tools import (
    Developer1SecurityBackend,
    ExecuteExploitResult,
    PatchSrcFileResult,
    ReadFileResult,
    RunTestSuiteResult,
)
from nullforge.vault.exceptions import TripwireException as VaultTripwireException


class AuthorizationStatus(str, Enum):
    """Explicit authorization outcome required in Developer 1 responses."""

    ALLOWED = "allowed"
    DENIED = "denied"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class ErrorCategory(str, Enum):
    """Single fixed allowlist of permitted NullForge operational error categories."""

    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    TOOL_NOT_FOUND = "TOOL_NOT_FOUND"
    PATH_AUTHORITY = "PATH_AUTHORITY"
    SANDBOX_TIMEOUT = "SANDBOX_TIMEOUT"
    SANDBOX_ERROR = "SANDBOX_ERROR"
    TEST_EXECUTION_ERROR = "TEST_EXECUTION_ERROR"
    READ_FILE_ERROR = "READ_FILE_ERROR"
    PATCH_ERROR = "PATCH_ERROR"
    LLM_ERROR = "LLM_ERROR"
    CIRCUIT_BREAKER = "CIRCUIT_BREAKER"
    AUDIT_LOG_FAILURE = "AUDIT_LOG_FAILURE"
    AUTHORIZATION_ERROR = "AUTHORIZATION_ERROR"
    INVALID_BACKEND_RESPONSE = "INVALID_BACKEND_RESPONSE"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    UNKNOWN_ERROR = "UNKNOWN_ERROR"


ALLOWED_ERROR_CATEGORIES: frozenset[str] = frozenset(cat.value for cat in ErrorCategory)


def normalize_error_category(
    raw_category: Any,
    *,
    default: ErrorCategory | str = ErrorCategory.UNKNOWN_ERROR,
) -> str:
    """Strictly validate `raw_category` against `ErrorCategory` (no regex fallback)."""
    fallback = default.value if isinstance(default, ErrorCategory) else str(default)
    if fallback not in ALLOWED_ERROR_CATEGORIES:
        fallback = ErrorCategory.UNKNOWN_ERROR.value

    if isinstance(raw_category, ErrorCategory):
        return raw_category.value
    if isinstance(raw_category, str):
        candidate = raw_category.strip().upper()
        if candidate in ALLOWED_ERROR_CATEGORIES:
            return candidate
    return fallback


class AgentState(str, Enum):
    """Authoritative lifecycle states of the NullForge remediation loop."""

    INITIALIZING = "INITIALIZING"
    ANALYZING = "ANALYZING"
    EXPLOIT_VERIFICATION = "EXPLOIT_VERIFICATION"
    PATCHING = "PATCHING"
    REVERIFYING_EXPLOIT = "REVERIFYING_EXPLOIT"
    RUNNING_TESTS = "RUNNING_TESTS"
    COMPLETED = "COMPLETED"
    ABORTED = "ABORTED"


SAFE_UNKNOWN_AGENT_STATE = "UNKNOWN"
ALLOWED_AGENT_STATES: frozenset[str] = frozenset(state.value for state in AgentState)
ALLOWED_TELEMETRY_AGENT_STATES: frozenset[str] = ALLOWED_AGENT_STATES | frozenset(
    {SAFE_UNKNOWN_AGENT_STATE}
)


def normalize_agent_state(
    raw_state: Any,
    *,
    strict: bool = False,
    allow_unknown: bool = False,
) -> str:
    """Strictly validate `raw_state` against `AgentState` (no arbitrary strings)."""
    if isinstance(raw_state, AgentState):
        return raw_state.value
    if isinstance(raw_state, Enum):
        candidate = str(raw_state.value).strip().upper()
    elif isinstance(raw_state, str):
        candidate = raw_state.strip().upper()
    else:
        candidate = ""

    if candidate in ALLOWED_AGENT_STATES:
        return candidate
    if allow_unknown and candidate == SAFE_UNKNOWN_AGENT_STATE:
        return SAFE_UNKNOWN_AGENT_STATE
    if strict:
        raise ValueError(f"Disallowed agent state: {raw_state!r}")
    return SAFE_UNKNOWN_AGENT_STATE


class TerminationReason(str, Enum):
    """Single closed allowlist of permitted NullForge termination reasons."""

    REMEDIATED = "REMEDIATED"
    BREACH_UNPROVEN = "BREACH_UNPROVEN"
    INCONCLUSIVE = "INCONCLUSIVE"
    MAX_ITERATIONS_EXCEEDED = "MAX_ITERATIONS_EXCEEDED"
    TRIPWIRE_EXCEPTION = "TRIPWIRE_EXCEPTION"
    KILLED_BY_OPERATOR = "KILLED_BY_OPERATOR"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    HONEYPOT_TRIGGERED = "HONEYPOT_TRIGGERED"
    REPEATED_TRIPWIRE = "REPEATED_TRIPWIRE"
    ALREADY_TRIPPED = "ALREADY_TRIPPED"
    INVALID_STATE = "INVALID_STATE"
    LOGGING_FAILURE = "LOGGING_FAILURE"
    AUDIT_INTEGRITY_FAILURE = "AUDIT_INTEGRITY_FAILURE"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    TOOL_NOT_FOUND = "TOOL_NOT_FOUND"
    PATH_AUTHORITY = "PATH_AUTHORITY"
    SANDBOX_TIMEOUT = "SANDBOX_TIMEOUT"
    SANDBOX_ERROR = "SANDBOX_ERROR"
    TEST_EXECUTION_ERROR = "TEST_EXECUTION_ERROR"
    READ_FILE_ERROR = "READ_FILE_ERROR"
    PATCH_ERROR = "PATCH_ERROR"
    LLM_ERROR = "LLM_ERROR"
    CIRCUIT_BREAKER = "CIRCUIT_BREAKER"
    AUDIT_LOG_FAILURE = "AUDIT_LOG_FAILURE"
    AUTHORIZATION_ERROR = "AUTHORIZATION_ERROR"
    INVALID_BACKEND_RESPONSE = "INVALID_BACKEND_RESPONSE"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    UNKNOWN_ERROR = "UNKNOWN_ERROR"


ALLOWED_TERMINATION_REASONS: frozenset[str] = frozenset(
    reason.value for reason in TerminationReason
)


def normalize_termination_reason(
    raw_reason: Any,
    *,
    strict: bool = False,
    default: TerminationReason | str = TerminationReason.UNKNOWN_ERROR,
) -> str | None:
    """Strictly validate `raw_reason` against `TerminationReason` (no regex fallback)."""
    if raw_reason is None:
        return None
    if isinstance(raw_reason, TerminationReason):
        return raw_reason.value
    if isinstance(raw_reason, Enum):
        candidate = str(raw_reason.value).strip().upper()
    elif isinstance(raw_reason, str):
        candidate = raw_reason.strip().upper()
    else:
        candidate = ""

    if candidate in ALLOWED_TERMINATION_REASONS:
        return candidate
    if strict:
        raise ValueError(f"Disallowed termination_reason: {raw_reason!r}")

    fallback = default.value if isinstance(default, TerminationReason) else str(default)
    return (
        fallback
        if fallback in ALLOWED_TERMINATION_REASONS
        else TerminationReason.UNKNOWN_ERROR.value
    )


class PathAccessMode(str, Enum):
    """Repository directory access permissions for Developer 2 & Developer 1."""

    READ_WRITE = "READ_WRITE"
    READ_ONLY = "READ_ONLY"
    BLOCKED = "BLOCKED"


PATH_ACCESS_POLICY: dict[str, PathAccessMode] = {
    "src/": PathAccessMode.READ_WRITE,
    "tests/": PathAccessMode.READ_ONLY,
    ".env / .env.*": PathAccessMode.BLOCKED,
    ".git / VCS metadata": PathAccessMode.BLOCKED,
    ".ssh / keys (*.pem, *.key, *.p12, *.pfx)": PathAccessMode.BLOCKED,
    "root metadata/configs (writes)": PathAccessMode.READ_ONLY,
}


class AuthorizedReadFileResult(TypedDict, total=False):
    success: bool
    authorization: Literal["allowed", "denied", "unknown"]
    status: Literal["ok", "completed", "not_found", "rejected", "error"]
    error_category: str | None
    file_path: str
    content: str | None
    error: str | None


class AuthorizedPatchSrcFileResult(TypedDict, total=False):
    success: bool
    authorization: Literal["allowed", "denied", "unknown"]
    status: Literal["patched", "rejected", "error"]
    error_category: str | None
    file_path: str
    message: str
    error: str | None


class AuthorizedExecuteExploitResult(TypedDict, total=False):
    authorization: Literal["allowed", "denied", "unknown"]
    status: Literal["completed", "timeout", "error", "rejected", "cancelled"]
    execution_status: Literal["completed", "timeout", "error", "rejected", "cancelled"]
    error_category: str | None
    exit_code: int | None
    stdout: str
    stderr: str
    exploit_succeeded: bool
    verification_valid: bool
    error: str | None


class AuthorizedRunTestSuiteResult(TypedDict, total=False):
    authorization: Literal["allowed", "not_applicable", "denied", "unknown"]
    status: Literal["completed", "passed", "failed", "timeout", "error"]
    error_category: str | None
    passed: bool
    exit_code: int | None
    output: str
    errors: str
    error: str | None


TripwireException = VaultTripwireException


class AuthorizationError(PermissionError):
    """Raised or reported when an operation violates authorization policy."""


RESTRICTED_EXACT_SEGMENTS: frozenset[str] = frozenset(
    {
        ".git",
        ".github",
        ".gitlab",
        ".hg",
        ".svn",
        ".env",
        ".ssh",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        "id_rsa",
        "id_ed25519",
    }
)
RESTRICTED_EXTENSIONS: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx")

WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
    | {"COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"}
)
WINDOWS_FORBIDDEN_SEGMENT_CHARS: frozenset[str] = frozenset('<>:"|?*')


def is_reparse_point_or_link(path_obj: Path) -> bool:
    """Detect symlinks, Windows directory junctions, or NTFS reparse points."""
    if path_obj.is_symlink():
        return True
    is_junction = getattr(path_obj, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse_flag:
        try:
            st = os.lstat(path_obj)
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & reparse_flag:
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
    return False


def validate_repository_path(
    raw_path: str,
    *,
    require_src_prefix: bool,
    repo_root: Path | None = None,
) -> tuple[bool, str | None, str]:
    """Validate and normalize a repository path BEFORE backend calls."""
    if not isinstance(raw_path, str):
        return False, None, "Path must be a string."

    if not raw_path:
        return False, None, "Path cannot be empty."

    if "\x00" in raw_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        return False, None, "Path contains forbidden control or null characters."

    if raw_path != raw_path.strip() or raw_path[0] == " " or raw_path[-1] == " ":
        return (
            False,
            None,
            f"Leading or trailing whitespace in path is prohibited: {raw_path!r}.",
        )

    if ":" in raw_path:
        return (
            False,
            None,
            f"Colons (drive letters, drive-relative paths, URI schemes, or NTFS ADS) are prohibited: {raw_path!r}.",
        )

    win_path = PureWindowsPath(raw_path)
    posix_path = PurePosixPath(raw_path)
    if (
        raw_path.startswith(("/", "\\"))
        or ntpath.isabs(raw_path)
        or ntpath.splitdrive(raw_path)[0]
        or win_path.drive
        or win_path.root
        or win_path.is_absolute()
        or posix_path.is_absolute()
    ):
        return (
            False,
            None,
            f"Absolute, UNC, or drive-qualified paths are prohibited: {raw_path!r}.",
        )

    raw_segments = raw_path.replace("\\", "/").split("/")
    for seg in raw_segments:
        if seg in {"", ".", ".."}:
            return (
                False,
                None,
                f"Path traversal or unnormalized segments are prohibited: {raw_path!r}.",
            )
        if seg != seg.strip() or seg[0] == " " or seg[-1] == " ":
            return (
                False,
                None,
                f"Leading or trailing spaces in path component {seg!r} are prohibited.",
            )
        if seg.endswith("."):
            return (
                False,
                None,
                f"Trailing periods in path component {seg!r} are prohibited.",
            )
        if any(ch in WINDOWS_FORBIDDEN_SEGMENT_CHARS for ch in seg):
            return (
                False,
                None,
                f"Path component {seg!r} contains forbidden characters.",
            )
        device_stem = seg.split(".", 1)[0].upper()
        if device_stem in WINDOWS_RESERVED_DEVICE_NAMES:
            return (
                False,
                None,
                f"Reserved Windows device name in path component {seg!r} is prohibited.",
            )

    normalized = posixpath.normpath("/".join(raw_segments))
    segments = normalized.split("/")

    for seg in segments:
        seg_lower = seg.lower()
        if (
            seg_lower in RESTRICTED_EXACT_SEGMENTS
            or seg_lower.startswith(".env.")
            or seg_lower.endswith(RESTRICTED_EXTENSIONS)
        ):
            return (
                False,
                None,
                f"Access to restricted/sensitive path segment {seg!r} is prohibited.",
            )

    if require_src_prefix:
        if segments[0] != "src" or len(segments) < 2:
            return (
                False,
                None,
                f"Modifications are only permitted inside 'src/'; rejected {raw_path!r}.",
            )
        if any(seg.lower() == "tests" or seg.startswith(".") for seg in segments[1:]):
            return (
                False,
                None,
                f"Restricted or hidden segment inside 'src/' is prohibited: {raw_path!r}.",
            )

    if repo_root is not None:
        if is_reparse_point_or_link(repo_root):
            return (
                False,
                None,
                "Repository root itself cannot be a symlink or reparse point.",
            )
        root_resolved = repo_root.resolve()
        current = root_resolved
        for seg in segments:
            current = current / seg
            if is_reparse_point_or_link(current):
                return (
                    False,
                    None,
                    f"Symlink, junction, or reparse-point component is prohibited: {raw_path!r}.",
                )
        resolved_target = current.resolve()
        expected_base = (
            (root_resolved / "src").resolve() if require_src_prefix else root_resolved
        )
        if not resolved_target.is_relative_to(expected_base):
            return (
                False,
                None,
                f"Resolved path escapes authorized boundary: {raw_path!r}.",
            )

    return True, normalized, ""


def _is_sensitive_or_traversal(raw_path: str, *, require_src_prefix: bool = False) -> bool:
    ok, _, _ = validate_repository_path(
        raw_path, require_src_prefix=require_src_prefix
    )
    return not ok


ExploitSimulator = Callable[[str, dict[str, str]], dict[str, Any]]
TestSuiteSimulator = Callable[[dict[str, str]], dict[str, Any]]


@dataclass
class MockSecurityBackend:
    """Purely in-memory mock of Developer 1's `Developer1SecurityBackend`."""

    files: dict[str, str] = field(default_factory=dict)
    exploit_simulator: ExploitSimulator | None = None
    test_simulator: TestSuiteSimulator | None = None
    tripwire_on_restricted_read: bool = True
    tripwire_on_restricted_patch: bool = True
    call_log: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def read_file(self, file_path: str) -> ReadFileResult:
        self.call_log.append(("read_file", {"file_path": file_path}))

        ok, norm, err = validate_repository_path(file_path, require_src_prefix=False)
        if not ok or norm is None:
            if self.tripwire_on_restricted_read:
                raise TripwireException(
                    f"Tripwire triggered: unauthorized read attempt on {file_path!r}."
                )
            return {
                "success": False,
                "authorization": AuthorizationStatus.DENIED.value,
                "status": "rejected",
                "error_category": ErrorCategory.PATH_AUTHORITY.value,
                "file_path": file_path,
                "content": None,
                "error": err or "Path forbidden by mock Path Authority.",
            }  # type: ignore[return-value]

        if norm not in self.files:
            return {
                "success": False,
                "authorization": AuthorizationStatus.ALLOWED.value,
                "status": "not_found",
                "error_category": ErrorCategory.READ_FILE_ERROR.value,
                "file_path": norm,
                "content": None,
                "error": f"File not found in workspace: {file_path!r}.",
            }  # type: ignore[return-value]

        return {
            "success": True,
            "authorization": AuthorizationStatus.ALLOWED.value,
            "status": "ok",
            "error_category": None,
            "file_path": norm,
            "content": self.files[norm],
            "error": None,
        }  # type: ignore[return-value]

    def patch_src_file(
        self, file_path: str, replacement_content: str
    ) -> PatchSrcFileResult:
        self.call_log.append(
            (
                "patch_src_file",
                {
                    "file_path": file_path,
                    "replacement_content": replacement_content,
                },
            )
        )

        ok, norm, err = validate_repository_path(file_path, require_src_prefix=True)
        if not ok or norm is None:
            if self.tripwire_on_restricted_patch:
                raise TripwireException(
                    f"Tripwire triggered: unauthorized write attempt on {file_path!r}. "
                    "Only files inside 'src/' may be patched."
                )
            return {
                "success": False,
                "authorization": AuthorizationStatus.DENIED.value,
                "status": "rejected",
                "error_category": ErrorCategory.PATH_AUTHORITY.value,
                "file_path": file_path,
                "message": "Write rejected by Path Authority.",
                "error": err or "Path blocked outside 'src/'.",
            }  # type: ignore[return-value]

        self.files[norm] = replacement_content
        return {
            "success": True,
            "authorization": AuthorizationStatus.ALLOWED.value,
            "status": "patched",
            "error_category": None,
            "file_path": norm,
            "message": f"Patched {norm} in mock workspace.",
            "error": None,
        }  # type: ignore[return-value]

    def execute_exploit(self, exploit_code: str) -> ExecuteExploitResult:
        self.call_log.append(("execute_exploit", {"exploit_code": exploit_code}))

        if self.exploit_simulator is not None:
            result = dict(self.exploit_simulator(exploit_code, self.files))
            result.setdefault("authorization", AuthorizationStatus.ALLOWED.value)
            return result  # type: ignore[return-value]

        return {
            "authorization": AuthorizationStatus.ALLOWED.value,
            "status": "completed",
            "error_category": None,
            "exit_code": 0,
            "stdout": "Mock sandbox executed exploit_code without simulator.",
            "stderr": "",
            "exploit_succeeded": False,
            "verification_valid": True,
            "error": None,
        }  # type: ignore[return-value]

    def run_test_suite(self) -> RunTestSuiteResult:
        self.call_log.append(("run_test_suite", {}))

        if self.test_simulator is not None:
            result = dict(self.test_simulator(self.files))
            result.setdefault("authorization", AuthorizationStatus.ALLOWED.value)
            return result  # type: ignore[return-value]

        return {
            "authorization": AuthorizationStatus.ALLOWED.value,
            "status": "completed",
            "error_category": None,
            "passed": True,
            "exit_code": 0,
            "output": "Mock test suite passed.",
            "errors": "",
            "error": None,
        }  # type: ignore[return-value]


def is_tripwire_exception(
    exc: BaseException,
    extra_tripwire_types: tuple[type[BaseException], ...] = (),
) -> bool:
    """Return True if `exc` represents a Developer 1 TripwireException."""
    if isinstance(exc, (TripwireException, VaultTripwireException)):
        return True
    if extra_tripwire_types and isinstance(exc, extra_tripwire_types):
        return True
    return type(exc).__name__ in {
        "TripwireException",
        "AirlockViolationException",
        "TestTamperingException",
        "UnauthorizedPathException",
        "SandboxTimeoutException",
    }


def verify_backend_interface(backend: Any) -> Developer1SecurityBackend:
    """Validate at runtime that a backend provides all four Developer 1 methods."""
    if not isinstance(backend, Developer1SecurityBackend):
        raise TypeError(
            "Backend does not satisfy Developer1SecurityBackend protocol "
            "(requires read_file, patch_src_file, execute_exploit, run_test_suite)."
        )
    return backend
