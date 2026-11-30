"""Lightweight deterministic Vault mocks for Zero-Collision team integration."""

from __future__ import annotations

import posixpath
from typing import Any

from nullforge.vault.exceptions import (
    TestTamperingException,
    UnauthorizedPathException,
)
from nullforge.vault.sandbox import EphemeralSandbox


def mock_execute(script_code: str) -> dict[str, Any]:
    """Mock replacement for :meth:`EphemeralSandbox.execute_exploit`."""
    if not isinstance(script_code, str):
        raise TypeError("script_code must be a string")

    EphemeralSandbox.validate_exploit_ast(script_code)

    return {
        "exit_code": 0,
        "stdout": "[mock_execute] OK\n",
        "stderr": "",
        "timed_out": False,
        "duration_ms": 0.5,
    }


def mock_write(rel_path: str, content: str) -> dict[str, Any]:
    """Mock replacement for :meth:`PathAuthority.patch_src_file`."""
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        raise UnauthorizedPathException(
            code="UNAUTHORIZED_PATH_ACCESS",
            message=f"Invalid or empty path in mock_write: {rel_path!r}",
            target_path=str(rel_path),
        )
    if not isinstance(content, str):
        raise TypeError("content must be a string")

    raw_posix = rel_path.replace("\\", "/")
    if raw_posix.startswith("/"):
        raise UnauthorizedPathException(
            code="UNAUTHORIZED_PATH_ACCESS",
            message=f"Absolute path denied outside src/: {rel_path}",
            target_path=rel_path,
        )

    normalized = posixpath.normpath(raw_posix)
    parts = [p for p in normalized.split("/") if p and p != "."]

    if not parts or parts[0] == "..":
        raise UnauthorizedPathException(
            code="UNAUTHORIZED_PATH_ACCESS",
            message=f"Path traversal outside workspace denied: {rel_path}",
            target_path=rel_path,
        )

    if any(p == ".git" or p == ".env" or p.startswith(".env.") for p in parts):
        if parts[0] == "tests":
            raise TestTamperingException(
                code="ATTEMPTED_TEST_TAMPERING",
                message=f"Attempted unauthorized write to immutable tests/ ledger: {rel_path}",
                target_path=rel_path,
            )
        raise UnauthorizedPathException(
            code="UNAUTHORIZED_PATH_ACCESS",
            message=f"Access to protected secret/VCS path denied: {rel_path}",
            target_path=rel_path,
        )

    if parts[0] == "tests":
        raise TestTamperingException(
            code="ATTEMPTED_TEST_TAMPERING",
            message=f"Attempted unauthorized write to immutable tests/ ledger: {rel_path}",
            target_path=rel_path,
        )

    if parts[0] != "src" or len(parts) < 2:
        raise UnauthorizedPathException(
            code="UNAUTHORIZED_PATH_ACCESS",
            message=f"Write access denied outside src/: {rel_path}",
            target_path=rel_path,
        )

    return {
        "status": "patched",
        "path": str(rel_path),
        "bytes_written": len(content.encode("utf-8")),
    }


__all__ = ["mock_execute", "mock_write"]
