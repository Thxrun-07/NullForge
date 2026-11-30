"""Minimal diagnostic archive task builder with CWE-78 command injection flaw."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


def build_archive_command(archive_name: str) -> str:
    """Construct a shell command string to package logs cleanly.

    WARNING: Intentionally vulnerable to shell metacharacter injection.
    """
    if not isinstance(archive_name, str) or not archive_name.strip():
        raise ValueError("archive_name must be a non-empty string.")
    # Intentionally vulnerable: shell string interpolation permits `;`, `&&`, `|`, `$()`!
    return f"tar -czf /var/backups/{archive_name}.tar.gz logs/"


def dispatch_archive_job(
    archive_name: str,
    *,
    executor: Callable[[Any], dict[str, Any]],
) -> dict[str, Any]:
    """Build archive command and pass it to the configured job executor."""
    cmd = build_archive_command(archive_name)
    return executor(cmd)
