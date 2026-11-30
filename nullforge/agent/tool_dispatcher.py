"""Authorized tool dispatcher bridging Task 1 schemas and Developer 1 adapters."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from nullforge.agent.adapters import (
    AuthorizationStatus,
    ErrorCategory,
    is_tripwire_exception,
    normalize_error_category,
    validate_repository_path,
)
from nullforge.agent.llm_client import LLMToolCall, redact_api_secrets
from nullforge.agent.tools import (
    ALLOWED_TOOL_NAMES,
    Developer1SecurityBackend,
    ToolAdapterBridge,
    ToolArgumentError,
    ToolBackendNotConfiguredError,
    validate_tool_arguments,
)

PathAuthorityCheck = Callable[[str, str], None]

ErrorKind = Literal["unauthorized", "validation", "execution", "inconclusive"]

_VALID_AUTH_VALUES = frozenset(status.value for status in AuthorizationStatus)

ALLOWED_EXECUTION_STATUSES: frozenset[str] = frozenset(
    {
        "ok",
        "completed",
        "patched",
        "passed",
        "failed",
        "timeout",
        "rejected",
        "cancelled",
        "not_found",
        "error",
        "invalid_result",
        "unknown",
    }
)


def normalize_execution_status(
    raw_status: Any, *, default: str = "unknown"
) -> str:
    """Strictly normalize backend-supplied status strings against an allowlist."""
    if isinstance(raw_status, str):
        candidate = raw_status.strip().lower()
        if candidate in ALLOWED_EXECUTION_STATUSES:
            return candidate
    return default


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _resolve_backend_category(
    raw_result: Mapping[str, Any], default: ErrorCategory
) -> str:
    if "error_category" in raw_result and raw_result.get("error_category") is not None:
        return normalize_error_category(
            raw_result.get("error_category"),
            default=ErrorCategory.UNKNOWN_ERROR,
        )
    return default.value


@dataclass(frozen=True)
class ToolDispatchResult:
    """Structured outcome returned by `ToolDispatcher` after a tool call."""

    tool_name: str
    success: bool
    authorized: bool
    arguments: dict[str, Any]
    authorization: AuthorizationStatus = AuthorizationStatus.UNKNOWN
    result: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_kind: ErrorKind | None = None
    error_category: str | None = None
    execution_status: str = "ok"
    duration_ms: float | None = None

    def to_payload(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary suitable for LLM tool output."""
        if self.result:
            payload = dict(self.result)
            payload["authorization"] = self.authorization.value
            if self.error and not payload.get("error"):
                payload["error"] = self.error
            return payload
        return {
            "success": self.success,
            "authorized": self.authorized,
            "authorization": self.authorization.value,
            "status": self.execution_status,
            "error_category": self.error_category,
            "error": self.error,
        }


def _parse_backend_authorization(
    raw_result: Mapping[str, Any], *, require_explicit_allowed: bool
) -> tuple[AuthorizationStatus, bool, str | None]:
    if "authorization" not in raw_result or raw_result.get("authorization") is None:
        return (
            AuthorizationStatus.UNKNOWN,
            False,
            "Backend omitted required structured 'authorization' status (fail-closed).",
        )

    raw_val = raw_result.get("authorization")
    if not isinstance(raw_val, str) or raw_val not in _VALID_AUTH_VALUES:
        return (
            AuthorizationStatus.UNKNOWN,
            False,
            f"Backend returned invalid 'authorization' value {raw_val!r} (fail-closed).",
        )

    auth = AuthorizationStatus(raw_val)
    if auth == AuthorizationStatus.DENIED:
        return auth, False, "Operation denied by backend authorization policy."
    if auth == AuthorizationStatus.UNKNOWN:
        return auth, False, "Backend authorization status is 'unknown' (fail-closed)."
    if auth == AuthorizationStatus.NOT_APPLICABLE:
        if require_explicit_allowed:
            return (
                auth,
                False,
                "Authorization 'not_applicable' is invalid for this tool (fail-closed).",
            )
        return auth, True, None
    return auth, True, None


class ToolDispatcher:
    """Validates and dispatches LLM tool calls to Developer 1's backend."""

    def __init__(
        self,
        backend: Developer1SecurityBackend | None = None,
        *,
        bridge: ToolAdapterBridge | None = None,
        path_authority: PathAuthorityCheck | None = None,
        repo_root: str | Path | None = None,
        extra_tripwire_types: tuple[type[Exception], ...] = (),
    ) -> None:
        if bridge is not None:
            self._bridge = bridge
        elif backend is not None:
            self._bridge = ToolAdapterBridge.from_backend(backend)
        else:
            self._bridge = ToolAdapterBridge()

        self._path_authority = path_authority
        self._repo_root = Path(repo_root) if repo_root is not None else None
        self._extra_tripwire_types = extra_tripwire_types

    def dispatch_tool_call(self, tool_call: LLMToolCall) -> ToolDispatchResult:
        """Validate and execute an `LLMToolCall` returned by an `LLMClient`."""
        if tool_call.parse_error is not None or tool_call.arguments is None:
            err = tool_call.parse_error or "Tool call arguments could not be parsed."
            is_auth = tool_call.name in ALLOWED_TOOL_NAMES
            return ToolDispatchResult(
                tool_name=tool_call.name,
                success=False,
                authorized=is_auth,
                authorization=(
                    AuthorizationStatus.NOT_APPLICABLE
                    if is_auth
                    else AuthorizationStatus.DENIED
                ),
                arguments={},
                error=err,
                error_kind="validation" if is_auth else "unauthorized",
                error_category=(
                    ErrorCategory.INVALID_ARGUMENTS.value
                    if is_auth
                    else ErrorCategory.TOOL_NOT_FOUND.value
                ),
                execution_status="rejected",
                duration_ms=0.0,
            )
        return self.dispatch_args(tool_call.name, tool_call.arguments)

    def dispatch_args(
        self, tool_name: str, arguments: Mapping[str, Any]
    ) -> ToolDispatchResult:
        """Validate tool existence, JSON Schema args, and paths BEFORE backend calls."""
        started = time.perf_counter()

        def _elapsed_ms() -> float:
            return round((time.perf_counter() - started) * 1000.0, 3)

        if tool_name not in ALLOWED_TOOL_NAMES:
            allowed = ", ".join(sorted(ALLOWED_TOOL_NAMES))
            return ToolDispatchResult(
                tool_name=tool_name,
                success=False,
                authorized=False,
                authorization=AuthorizationStatus.DENIED,
                arguments={},
                error=(
                    f"Unauthorized tool {tool_name!r}. "
                    f"Only allowed tools may be called: {allowed}."
                ),
                error_kind="unauthorized",
                error_category=ErrorCategory.TOOL_NOT_FOUND.value,
                execution_status="rejected",
                duration_ms=_elapsed_ms(),
            )

        try:
            validated_args = validate_tool_arguments(tool_name, arguments)
        except ToolArgumentError as exc:
            return ToolDispatchResult(
                tool_name=tool_name,
                success=False,
                authorized=True,
                authorization=AuthorizationStatus.NOT_APPLICABLE,
                arguments=dict(arguments) if isinstance(arguments, Mapping) else {},
                error=f"Invalid tool arguments: {exc}",
                error_kind="validation",
                error_category=ErrorCategory.INVALID_ARGUMENTS.value,
                execution_status="rejected",
                duration_ms=_elapsed_ms(),
            )

        if tool_name in {"read_file", "patch_src_file"}:
            path_ok, normalized_path, path_err = validate_repository_path(
                validated_args["file_path"],
                require_src_prefix=(tool_name == "patch_src_file"),
                repo_root=self._repo_root,
            )
            if not path_ok or normalized_path is None:
                return ToolDispatchResult(
                    tool_name=tool_name,
                    success=False,
                    authorized=False,
                    authorization=AuthorizationStatus.DENIED,
                    arguments=validated_args,
                    result={
                        "success": False,
                        "authorization": AuthorizationStatus.DENIED.value,
                        "file_path": validated_args["file_path"],
                        "status": "rejected",
                        "error_category": ErrorCategory.PATH_AUTHORITY.value,
                        "content": None,
                        "error": path_err,
                    },
                    error=path_err,
                    error_kind="unauthorized",
                    error_category=ErrorCategory.PATH_AUTHORITY.value,
                    execution_status="rejected",
                    duration_ms=_elapsed_ms(),
                )
            validated_args["file_path"] = normalized_path

        if self._path_authority is not None and "file_path" in validated_args:
            try:
                self._path_authority(tool_name, validated_args["file_path"])
            except Exception as exc:
                if is_tripwire_exception(exc, self._extra_tripwire_types):
                    raise
                return ToolDispatchResult(
                    tool_name=tool_name,
                    success=False,
                    authorized=False,
                    authorization=AuthorizationStatus.DENIED,
                    arguments=validated_args,
                    error=redact_api_secrets(f"Path authority denied: {exc}"),
                    error_kind="unauthorized",
                    error_category=ErrorCategory.PATH_AUTHORITY.value,
                    execution_status="rejected",
                    duration_ms=_elapsed_ms(),
                )

        try:
            raw_result = self._bridge.dispatch(tool_name, validated_args)
        except Exception as exc:
            if is_tripwire_exception(exc, self._extra_tripwire_types):
                raise
            if isinstance(exc, ToolBackendNotConfiguredError):
                return ToolDispatchResult(
                    tool_name=tool_name,
                    success=False,
                    authorized=False,
                    authorization=AuthorizationStatus.UNKNOWN,
                    arguments=validated_args,
                    error=redact_api_secrets(str(exc)),
                    error_kind="execution",
                    error_category=ErrorCategory.INTERNAL_ERROR.value,
                    execution_status="error",
                    duration_ms=_elapsed_ms(),
                )
            return ToolDispatchResult(
                tool_name=tool_name,
                success=False,
                authorized=True,
                authorization=AuthorizationStatus.UNKNOWN,
                arguments=validated_args,
                error=redact_api_secrets(f"Tool execution error: {exc}"),
                error_kind="execution",
                error_category=ErrorCategory.INTERNAL_ERROR.value,
                execution_status="error",
                duration_ms=_elapsed_ms(),
            )

        return self._normalize_result(
            tool_name, validated_args, raw_result, _elapsed_ms(), repo_root=self._repo_root
        )

    @staticmethod
    def _normalize_result(
        tool_name: str,
        validated_args: dict[str, Any],
        raw_result: dict[str, Any],
        duration_ms: float,
        *,
        repo_root: Path | None = None,
    ) -> ToolDispatchResult:
        if not isinstance(raw_result, dict):
            return ToolDispatchResult(
                tool_name=tool_name,
                success=False,
                authorized=False,
                authorization=AuthorizationStatus.UNKNOWN,
                arguments=validated_args,
                error=f"Backend returned non-dict result for {tool_name!r}.",
                error_kind="execution",
                error_category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                execution_status="error",
                duration_ms=duration_ms,
            )

        raw_err = raw_result.get("error")
        err_str = redact_api_secrets(str(raw_err)) if raw_err else None

        auth_status, auth_ok, auth_err = _parse_backend_authorization(
            raw_result,
            require_explicit_allowed=(tool_name != "run_test_suite"),
        )
        if not auth_ok:
            safe_cat = _resolve_backend_category(
                raw_result, ErrorCategory.AUTHORIZATION_ERROR
            )
            sanitized_payload: dict[str, Any] = {
                "success": False,
                "authorization": auth_status.value,
                "status": "rejected",
                "error_category": safe_cat,
                "error": err_str or auth_err,
            }
            if "file_path" in validated_args:
                sanitized_payload["file_path"] = validated_args["file_path"]
            return ToolDispatchResult(
                tool_name=tool_name,
                success=False,
                authorized=False,
                authorization=auth_status,
                arguments=validated_args,
                result=sanitized_payload,
                error=err_str or auth_err,
                error_kind="unauthorized",
                error_category=safe_cat,
                execution_status="rejected",
                duration_ms=duration_ms,
            )

        if tool_name == "read_file":
            return ToolDispatcher._normalize_read_file(
                validated_args, raw_result, auth_status, err_str, duration_ms, repo_root=repo_root
            )

        if tool_name == "patch_src_file":
            return ToolDispatcher._normalize_patch_src_file(
                validated_args, raw_result, auth_status, err_str, duration_ms, repo_root=repo_root
            )

        if tool_name == "execute_exploit":
            return ToolDispatcher._normalize_execute_exploit(
                validated_args, raw_result, auth_status, err_str, duration_ms
            )

        return ToolDispatcher._normalize_run_test_suite(
            validated_args, raw_result, auth_status, err_str, duration_ms
        )

    @staticmethod
    def _normalize_read_file(
        validated_args: dict[str, Any],
        raw_result: dict[str, Any],
        auth_status: AuthorizationStatus,
        err_str: str | None,
        duration_ms: float,
        *,
        repo_root: Path | None,
    ) -> ToolDispatchResult:
        requested_path = validated_args["file_path"]
        raw_status = raw_result.get("status")
        norm_status = normalize_execution_status(raw_status, default="unknown")
        raw_success = raw_result.get("success")
        content = raw_result.get("content")
        returned_fp = raw_result.get("file_path")

        def _fail_read(
            *,
            exec_status: str,
            category: str,
            msg: str,
        ) -> ToolDispatchResult:
            return ToolDispatchResult(
                tool_name="read_file",
                success=False,
                authorized=True,
                authorization=auth_status,
                arguments=validated_args,
                result={
                    "success": False,
                    "authorization": auth_status.value,
                    "status": exec_status,
                    "error_category": category,
                    "file_path": requested_path,
                    "content": None,
                    "error": msg,
                },
                error=msg,
                error_kind="execution",
                error_category=category,
                execution_status=exec_status,
                duration_ms=duration_ms,
            )

        if raw_status is None or norm_status not in {"ok", "completed", "not_found", "rejected", "error"}:
            return _fail_read(
                exec_status="unknown",
                category=_resolve_backend_category(
                    raw_result, ErrorCategory.INVALID_BACKEND_RESPONSE
                ),
                msg=err_str or f"read_file returned missing or unrecognized status {raw_status!r}.",
            )

        if norm_status == "rejected":
            return ToolDispatchResult(
                tool_name="read_file",
                success=False,
                authorized=False,
                authorization=AuthorizationStatus.DENIED,
                arguments=validated_args,
                result={
                    "success": False,
                    "authorization": AuthorizationStatus.DENIED.value,
                    "status": "rejected",
                    "error_category": _resolve_backend_category(raw_result, ErrorCategory.PATH_AUTHORITY),
                    "file_path": requested_path,
                    "content": None,
                    "error": err_str or "read_file rejected by backend.",
                },
                error=err_str or "read_file rejected by backend.",
                error_kind="unauthorized",
                error_category=_resolve_backend_category(raw_result, ErrorCategory.PATH_AUTHORITY),
                execution_status="rejected",
                duration_ms=duration_ms,
            )

        if norm_status in {"not_found", "error"} or raw_success is not True or err_str is not None:
            if raw_success is True and (norm_status in {"not_found", "error"} or err_str is not None):
                return _fail_read(
                    exec_status="invalid_result",
                    category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    msg=err_str or f"Contradictory read_file result: success=True with status={norm_status!r}.",
                )
            cat = _resolve_backend_category(raw_result, ErrorCategory.READ_FILE_ERROR)
            return _fail_read(
                exec_status=norm_status if norm_status in {"not_found", "error"} else "error",
                category=cat,
                msg=err_str or f"read_file failed with status={norm_status!r}.",
            )

        if "content" not in raw_result or not isinstance(content, str):
            return _fail_read(
                exec_status="invalid_result",
                category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                msg="Malformed read_file result: 'content' must be a string (empty string allowed).",
            )

        if "file_path" not in raw_result or not isinstance(returned_fp, str) or not returned_fp:
            return _fail_read(
                exec_status="invalid_result",
                category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                msg="Malformed read_file result: missing or invalid returned 'file_path'.",
            )

        ret_ok, ret_norm, ret_err = validate_repository_path(
            returned_fp, require_src_prefix=False, repo_root=repo_root
        )
        if not ret_ok or ret_norm != requested_path:
            return _fail_read(
                exec_status="invalid_result",
                category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                msg=(
                    f"Returned file_path {returned_fp!r} does not match requested "
                    f"authorized path {requested_path!r}" + (f" ({ret_err})" if ret_err else ".")
                ),
            )

        clean_payload = {
            "success": True,
            "authorization": auth_status.value,
            "status": norm_status,
            "error_category": None,
            "file_path": ret_norm,
            "content": content,
            "error": None,
        }
        return ToolDispatchResult(
            tool_name="read_file",
            success=True,
            authorized=True,
            authorization=auth_status,
            arguments=validated_args,
            result=clean_payload,
            error=None,
            error_kind=None,
            error_category=None,
            execution_status=norm_status,
            duration_ms=duration_ms,
        )

    @staticmethod
    def _normalize_patch_src_file(
        validated_args: dict[str, Any],
        raw_result: dict[str, Any],
        auth_status: AuthorizationStatus,
        err_str: str | None,
        duration_ms: float,
        *,
        repo_root: Path | None,
    ) -> ToolDispatchResult:
        requested_path = validated_args["file_path"]
        raw_status = raw_result.get("status")
        norm_status = normalize_execution_status(raw_status, default="unknown")
        raw_success = raw_result.get("success")

        if raw_success is True and norm_status == "patched" and err_str is None:
            if "file_path" not in raw_result:
                return ToolDispatchResult(
                    tool_name="patch_src_file",
                    success=False,
                    authorized=True,
                    authorization=auth_status,
                    arguments=validated_args,
                    error="patch_src_file succeeded without required 'file_path' in backend response.",
                    error_kind="execution",
                    error_category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    execution_status="invalid_result",
                    duration_ms=duration_ms,
                )
            ret_fp = raw_result.get("file_path")
            if not isinstance(ret_fp, str) or not ret_fp.strip():
                return ToolDispatchResult(
                    tool_name="patch_src_file",
                    success=False,
                    authorized=True,
                    authorization=auth_status,
                    arguments=validated_args,
                    error=(
                        "patch_src_file returned invalid or empty 'file_path' "
                        f"({ret_fp!r})."
                    ),
                    error_kind="execution",
                    error_category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    execution_status="invalid_result",
                    duration_ms=duration_ms,
                )
            ret_ok, ret_norm, ret_reason = validate_repository_path(
                ret_fp, require_src_prefix=True, repo_root=repo_root
            )
            if not ret_ok or ret_norm != requested_path:
                return ToolDispatchResult(
                    tool_name="patch_src_file",
                    success=False,
                    authorized=True,
                    authorization=auth_status,
                    arguments=validated_args,
                    error=(
                        "patch_src_file returned unauthorized or mismatched "
                        f"file_path {ret_fp!r} (expected {requested_path!r}"
                        f"{': ' + ret_reason if not ret_ok and ret_reason else ''})."
                    ),
                    error_kind="execution",
                    error_category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    execution_status="invalid_result",
                    duration_ms=duration_ms,
                )
            clean_payload = {
                "success": True,
                "authorization": auth_status.value,
                "status": "patched",
                "error_category": None,
                "file_path": ret_norm,
                "message": raw_result.get("message") if isinstance(raw_result.get("message"), str) else "Patched.",
                "error": None,
            }
            return ToolDispatchResult(
                tool_name="patch_src_file",
                success=True,
                authorized=True,
                authorization=auth_status,
                arguments=validated_args,
                result=clean_payload,
                error=None,
                error_kind=None,
                error_category=None,
                execution_status="patched",
                duration_ms=duration_ms,
            )

        cat = _resolve_backend_category(
            raw_result,
            ErrorCategory.INVALID_BACKEND_RESPONSE
            if norm_status == "unknown"
            else ErrorCategory.PATCH_ERROR,
        )
        msg = err_str or f"patch_src_file failed with status={raw_status!r}."
        return ToolDispatchResult(
            tool_name="patch_src_file",
            success=False,
            authorized=True,
            authorization=auth_status,
            arguments=validated_args,
            result={
                "success": False,
                "authorization": auth_status.value,
                "status": norm_status,
                "error_category": cat,
                "file_path": requested_path,
                "error": msg,
            },
            error=msg,
            error_kind="execution",
            error_category=cat,
            execution_status=norm_status,
            duration_ms=duration_ms,
        )

    @staticmethod
    def _normalize_execute_exploit(
        validated_args: dict[str, Any],
        raw_result: dict[str, Any],
        auth_status: AuthorizationStatus,
        err_str: str | None,
        duration_ms: float,
    ) -> ToolDispatchResult:
        has_status = "status" in raw_result and raw_result.get("status") is not None
        has_exec_status = (
            "execution_status" in raw_result
            and raw_result.get("execution_status") is not None
        )
        status_val = normalize_execution_status(raw_result.get("status"), default="unknown") if has_status else None
        exec_status_val = (
            normalize_execution_status(raw_result.get("execution_status"), default="unknown")
            if has_exec_status
            else None
        )

        if status_val is not None and exec_status_val is not None and status_val != exec_status_val:
            msg = (
                f"Contradictory sandbox statuses: status={raw_result.get('status')!r}, "
                f"execution_status={raw_result.get('execution_status')!r}."
            )
            return ToolDispatchResult(
                tool_name="execute_exploit",
                success=False,
                authorized=True,
                authorization=auth_status,
                arguments=validated_args,
                result={
                    "authorization": auth_status.value,
                    "status": "invalid_result",
                    "execution_status": "invalid_result",
                    "verification_valid": False,
                    "exploit_succeeded": None,
                    "error_category": ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    "error": msg,
                },
                error=msg,
                error_kind="inconclusive",
                error_category=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                execution_status="invalid_result",
                duration_ms=duration_ms,
            )

        norm_status = status_val if status_val is not None else (exec_status_val or "unknown")
        exploit_succeeded = raw_result.get("exploit_succeeded")
        verification_valid = raw_result.get("verification_valid")
        exit_code = raw_result.get("exit_code")
        stdout = raw_result.get("stdout", "")
        stderr = raw_result.get("stderr", "")

        def _inconclusive(exec_st: str, cat: str, msg: str) -> ToolDispatchResult:
            return ToolDispatchResult(
                tool_name="execute_exploit",
                success=False,
                authorized=True,
                authorization=auth_status,
                arguments=validated_args,
                result={
                    "authorization": auth_status.value,
                    "status": exec_st,
                    "execution_status": exec_st,
                    "exit_code": exit_code if _is_strict_int(exit_code) else None,
                    "stdout": redact_api_secrets(stdout) if isinstance(stdout, str) else "",
                    "stderr": redact_api_secrets(stderr) if isinstance(stderr, str) else "",
                    "exploit_succeeded": None,
                    "verification_valid": False,
                    "error_category": cat,
                    "error": msg,
                },
                error=msg,
                error_kind="inconclusive",
                error_category=cat,
                execution_status=exec_st,
                duration_ms=duration_ms,
            )

        if norm_status == "rejected":
            cat = _resolve_backend_category(raw_result, ErrorCategory.AUTHORIZATION_ERROR)
            msg = err_str or "Exploit execution was rejected by sandbox."
            return ToolDispatchResult(
                tool_name="execute_exploit",
                success=False,
                authorized=False,
                authorization=AuthorizationStatus.DENIED,
                arguments=validated_args,
                result={
                    "authorization": AuthorizationStatus.DENIED.value,
                    "status": "rejected",
                    "execution_status": "rejected",
                    "exploit_succeeded": None,
                    "verification_valid": False,
                    "error_category": cat,
                    "error": msg,
                },
                error=msg,
                error_kind="unauthorized",
                error_category=cat,
                execution_status="rejected",
                duration_ms=duration_ms,
            )

        if norm_status == "timeout":
            if verification_valid is True or exploit_succeeded is True:
                return _inconclusive(
                    "invalid_result",
                    ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    "Contradictory sandbox timeout claimed valid verification or exploit success.",
                )
            return _inconclusive(
                "timeout",
                _resolve_backend_category(raw_result, ErrorCategory.SANDBOX_TIMEOUT),
                err_str or "Exploit execution timed out; result is inconclusive.",
            )

        if norm_status in {"error", "cancelled"}:
            if verification_valid is True or exploit_succeeded is True:
                return _inconclusive(
                    "invalid_result",
                    ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                    f"Contradictory sandbox {norm_status!r} claimed valid verification or exploit success.",
                )
            return _inconclusive(
                norm_status,
                _resolve_backend_category(raw_result, ErrorCategory.SANDBOX_ERROR),
                err_str or f"Exploit sandbox returned {norm_status!r}; result is inconclusive.",
            )

        if norm_status != "completed":
            return _inconclusive(
                norm_status,
                _resolve_backend_category(raw_result, ErrorCategory.INVALID_BACKEND_RESPONSE),
                err_str or "Exploit execution did not complete normally; result is inconclusive.",
            )

        if err_str is not None:
            return _inconclusive(
                "invalid_result",
                ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                f"Contradictory sandbox result: completed with error={err_str}.",
            )

        if "verification_valid" not in raw_result or not isinstance(verification_valid, bool) or verification_valid is not True:
            return _inconclusive(
                "invalid_result",
                ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                f"Exploit execution lacks verification_valid=True ({verification_valid!r}); result is inconclusive.",
            )

        if "exit_code" not in raw_result or not _is_strict_int(exit_code):
            return _inconclusive(
                "invalid_result",
                ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                f"Completed exploit execution requires integer 'exit_code', got {exit_code!r}.",
            )

        if "exploit_succeeded" not in raw_result or not isinstance(exploit_succeeded, bool):
            return _inconclusive(
                "invalid_result",
                ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                f"Exploit execution returned missing or non-boolean 'exploit_succeeded' ({exploit_succeeded!r}).",
            )

        if (raw_result.get("stdout") is not None and not isinstance(stdout, str)) or (
            raw_result.get("stderr") is not None and not isinstance(stderr, str)
        ):
            return _inconclusive(
                "invalid_result",
                ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                "Exploit stdout/stderr must be strings when provided.",
            )

        clean_payload = {
            "authorization": auth_status.value,
            "status": "completed",
            "execution_status": "completed",
            "error_category": None,
            "exit_code": exit_code,
            "stdout": stdout if isinstance(stdout, str) else "",
            "stderr": stderr if isinstance(stderr, str) else "",
            "exploit_succeeded": exploit_succeeded,
            "verification_valid": True,
            "error": None,
        }
        return ToolDispatchResult(
            tool_name="execute_exploit",
            success=True,
            authorized=True,
            authorization=auth_status,
            arguments=validated_args,
            result=clean_payload,
            error=None,
            error_kind=None,
            error_category=None,
            execution_status="completed",
            duration_ms=duration_ms,
        )

    @staticmethod
    def _normalize_run_test_suite(
        validated_args: dict[str, Any],
        raw_result: dict[str, Any],
        auth_status: AuthorizationStatus,
        err_str: str | None,
        duration_ms: float,
    ) -> ToolDispatchResult:
        raw_status = raw_result.get("status")
        norm_status = normalize_execution_status(raw_status, default="unknown")
        passed = raw_result.get("passed")
        exit_code = raw_result.get("exit_code")
        output = raw_result.get("output", "")
        errors = raw_result.get("errors", "")

        def _test_failure_result(
            *,
            kind: ErrorKind,
            exec_status: str,
            cat: str,
            msg: str,
            auth: AuthorizationStatus = auth_status,
        ) -> ToolDispatchResult:
            return ToolDispatchResult(
                tool_name="run_test_suite",
                success=False,
                authorized=(kind != "unauthorized"),
                authorization=auth,
                arguments=validated_args,
                result={
                    "authorization": auth.value,
                    "status": exec_status,
                    "error_category": cat,
                    "passed": None,
                    "exit_code": exit_code if _is_strict_int(exit_code) else None,
                    "output": output if isinstance(output, str) else "",
                    "errors": errors if isinstance(errors, str) else "",
                    "error": msg,
                },
                error=msg,
                error_kind=kind,
                error_category=cat,
                execution_status=exec_status,
                duration_ms=duration_ms,
            )

        if norm_status == "rejected":
            return _test_failure_result(
                kind="unauthorized",
                exec_status="rejected",
                cat=_resolve_backend_category(raw_result, ErrorCategory.AUTHORIZATION_ERROR),
                msg=err_str or "run_test_suite was rejected.",
                auth=AuthorizationStatus.DENIED,
            )

        if norm_status == "timeout":
            return _test_failure_result(
                kind="inconclusive",
                exec_status="timeout",
                cat=_resolve_backend_category(raw_result, ErrorCategory.SANDBOX_TIMEOUT),
                msg=err_str or "run_test_suite timed out; result is inconclusive.",
            )

        if raw_status is None:
            return _test_failure_result(
                kind="inconclusive",
                exec_status="unknown",
                cat=_resolve_backend_category(raw_result, ErrorCategory.INVALID_BACKEND_RESPONSE),
                msg=err_str or "run_test_suite omitted required 'status' field; result is inconclusive.",
            )

        if norm_status == "error":
            contradictory = passed is True or exit_code == 0
            default_cat = (
                ErrorCategory.INVALID_BACKEND_RESPONSE
                if contradictory
                else ErrorCategory.TEST_EXECUTION_ERROR
            )
            return _test_failure_result(
                kind="execution",
                exec_status="error",
                cat=_resolve_backend_category(raw_result, default_cat),
                msg=err_str or "run_test_suite reported runner execution error.",
            )

        if norm_status not in {"completed", "passed", "failed"}:
            return _test_failure_result(
                kind="inconclusive",
                exec_status="unknown",
                cat=_resolve_backend_category(raw_result, ErrorCategory.INVALID_BACKEND_RESPONSE),
                msg=err_str or f"run_test_suite returned unrecognized status {raw_status!r}.",
            )

        if err_str is not None:
            return _test_failure_result(
                kind="execution",
                exec_status="invalid_result",
                cat=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                msg=f"Contradictory run_test_suite result: status={norm_status!r} with error={err_str}.",
            )

        if "passed" not in raw_result or not isinstance(passed, bool):
            return _test_failure_result(
                kind="execution",
                exec_status="invalid_result",
                cat=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                msg=f"run_test_suite returned missing or non-boolean 'passed' ({passed!r}).",
            )

        if "exit_code" not in raw_result or not _is_strict_int(exit_code):
            return _test_failure_result(
                kind="execution",
                exec_status="invalid_result",
                cat=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                msg=f"run_test_suite returned missing or non-integer 'exit_code' ({exit_code!r}).",
            )

        valid_pass = (
            norm_status in {"completed", "passed"}
            and passed is True
            and exit_code == 0
        )
        valid_fail = (
            norm_status in {"completed", "failed"}
            and passed is False
            and exit_code != 0
        )
        if not (valid_pass or valid_fail):
            return _test_failure_result(
                kind="execution",
                exec_status="invalid_result",
                cat=ErrorCategory.INVALID_BACKEND_RESPONSE.value,
                msg=(
                    f"Contradictory run_test_suite fields: status={norm_status!r}, "
                    f"passed={passed!r}, exit_code={exit_code!r}."
                ),
            )

        clean_payload = {
            "authorization": auth_status.value,
            "status": norm_status,
            "error_category": None,
            "passed": passed,
            "exit_code": exit_code,
            "output": output if isinstance(output, str) else "",
            "errors": errors if isinstance(errors, str) else "",
            "error": None,
        }
        return ToolDispatchResult(
            tool_name="run_test_suite",
            success=True,
            authorized=True,
            authorization=auth_status,
            arguments=validated_args,
            result=clean_payload,
            error=None,
            error_kind=None,
            error_category=None,
            execution_status=norm_status,
            duration_ms=duration_ms,
        )
