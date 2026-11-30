"""Duty 1: Path Authority Module (Immutable Test Ledger).

Enforces a hardcoded dual-layer Access Control List (ACL) across the workspace:
- ``src/`` (and all subdirectories): ``READ_WRITE``
- ``tests/`` (and all subdirectories): ``READ_ONLY``
- Everything else (``.env``, ``.env.*``, ``.git/``, ``pyproject.toml``,
  ``requirements.txt``, traversal paths, external symlinks): ``DENIED``
"""

from __future__ import annotations

from collections.abc import Callable
import errno
import os
from pathlib import Path
import posixpath
import stat
from typing import Any

from nullforge.vault.exceptions import (
    KillSwitchException,
    TestTamperingException,
    UnauthorizedPathException,
)

ACL_READ_WRITE: str = "READ_WRITE"
ACL_READ_ONLY: str = "READ_ONLY"
ACL_DENIED: str = "DENIED"

_DENIED_EXACT_SEGMENTS: frozenset[str] = frozenset(
    {".git", ".env", ".ssh", ".github", ".venv", "id_rsa", "id_ed25519"}
)
_DENIED_EXTENSIONS: tuple[str, ...] = (".pem", ".key", ".pfx", ".p12")

_WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
    | {"COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"}
)
_WINDOWS_FORBIDDEN_SEGMENT_CHARS: frozenset[str] = frozenset('<>:"|?*')


def _is_denied_segment(part: str) -> bool:
    """Return True if a path segment names a protected secret, VCS directory, or key."""
    part_l = part.lower()
    return (
        part_l in _DENIED_EXACT_SEGMENTS
        or part_l.startswith(".env.")
        or part_l.endswith(_DENIED_EXTENSIONS)
    )


def _is_reparse_point_or_link(path_obj: Path) -> bool:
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


class PathAuthority:
    """Canonical path enforcement perimeter with an immutable ``tests/`` ledger."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        write_freeze_check: Callable[[], bool] | None = None,
    ) -> None:
        self.workspace_root: Path = Path(workspace_root).resolve()
        self._write_freeze_check = write_freeze_check
        self._raw_src_dir: Path = self.workspace_root / "src"
        self._raw_tests_dir: Path = self.workspace_root / "tests"

        if _is_reparse_point_or_link(self._raw_src_dir):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="Symlinked or junctioned src/ root directory is prohibited.",
                target_path="src",
            )
        if _is_reparse_point_or_link(self._raw_tests_dir):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="Symlinked or junctioned tests/ root directory is prohibited.",
                target_path="tests",
            )

        self.src_root: Path = self._raw_src_dir.resolve()
        self.tests_root: Path = self._raw_tests_dir.resolve()

        if not self.src_root.is_relative_to(self.workspace_root):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="src/ root escapes workspace boundary.",
                target_path="src",
            )
        if not self.tests_root.is_relative_to(self.workspace_root):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="tests/ root escapes workspace boundary.",
                target_path="tests",
            )

    def _normalize_rel_path(self, rel_path: str) -> str:
        """Validate raw path string and normalize separators before resolution."""
        if not isinstance(rel_path, (str, Path)):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="Path argument must be a string.",
                target_path=str(rel_path),
            )
        raw = str(rel_path)
        if not raw or not raw.strip():
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="Empty path argument is denied.",
                target_path=raw,
            )
        if "\x00" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="Control or null byte detected in path argument.",
                target_path=raw.replace("\x00", "\\x00"),
            )
        if raw != raw.strip():
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Leading or trailing whitespace in path is denied: {raw!r}",
                target_path=raw,
            )
        if ":" in raw:
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Colons, drive qualifiers, or NTFS ADS are denied: {raw!r}",
                target_path=raw,
            )
        normalized = raw.replace("\\", "/")
        for seg in normalized.split("/"):
            if not seg or seg in {".", ".."}:
                continue
            if seg != seg.strip():
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Leading or trailing whitespace in path segment {seg!r} is denied.",
                    target_path=raw,
                )
            if seg.endswith("."):
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Trailing dot in path segment {seg!r} is denied.",
                    target_path=raw,
                )
            if any(ch in _WINDOWS_FORBIDDEN_SEGMENT_CHARS for ch in seg):
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Forbidden character in path segment {seg!r} is denied.",
                    target_path=raw,
                )
            device_stem = seg.split(".", 1)[0].upper()
            if device_stem in _WINDOWS_RESERVED_DEVICE_NAMES:
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Reserved Windows device name in path segment {seg!r} is denied.",
                    target_path=raw,
                )
        return normalized

    def _assert_no_reparse_components(self, normalized: str, rel_path: str) -> None:
        """Reject symlinks, junctions, or NTFS reparse points along the unresolved path."""
        if _is_reparse_point_or_link(self.workspace_root):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="Workspace root cannot be a symlink or reparse point.",
                target_path=str(rel_path),
            )
        norm_rel = posixpath.normpath(normalized)
        if norm_rel in {".", ""}:
            return
        current = self.workspace_root
        for seg in norm_rel.split("/"):
            if not seg or seg in {".", ".."}:
                continue
            current = current / seg
            if _is_reparse_point_or_link(current):
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Symlink, junction, or reparse-point component blocked: {rel_path}",
                    target_path=str(rel_path),
                )

    @staticmethod
    def _validate_open_fd(fd: int, resolved: Path, rel_path: str) -> None:
        """Reject post-open reparse points or symlink swaps on an open descriptor."""
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        try:
            fd_stat = os.fstat(fd)
            if reparse_flag and (getattr(fd_stat, "st_file_attributes", 0) & reparse_flag):
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Reparse point blocked during file access: {rel_path}",
                    target_path=str(rel_path),
                )
            if _is_reparse_point_or_link(resolved):
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Symlink or reparse point blocked post-open: {rel_path}",
                    target_path=str(rel_path),
                )
            link_stat = os.lstat(resolved)
            if not os.path.samestat(fd_stat, link_stat):
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Symlink swap detected post-open: {rel_path}",
                    target_path=str(rel_path),
                )
        except Exception:
            os.close(fd)
            raise

    def _resolve_and_classify(self, rel_path: str) -> tuple[Path, str]:
        """Resolve ``rel_path`` canonically and return ``(resolved_path, acl)``."""
        normalized = self._normalize_rel_path(rel_path)
        if normalized.startswith("/"):
            return Path(normalized), ACL_DENIED
        resolved = (self.workspace_root / normalized).resolve()

        if _is_reparse_point_or_link(self._raw_src_dir) or _is_reparse_point_or_link(
            self._raw_tests_dir
        ):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message="Workspace root ACL directories cannot be symlinks or junctions.",
                target_path=str(rel_path),
            )

        if not resolved.is_relative_to(self.workspace_root):
            return resolved, ACL_DENIED

        rel_to_ws = resolved.relative_to(self.workspace_root)
        raw_segments = [s for s in normalized.split("/") if s and s not in {".", ".."}]
        if any(_is_denied_segment(part) for part in rel_to_ws.parts) or any(
            _is_denied_segment(part) for part in raw_segments
        ):
            if resolved.is_relative_to(self.tests_root):
                return resolved, "TESTS_PROTECTED"
            return resolved, ACL_DENIED

        if resolved == self.tests_root or resolved.is_relative_to(self.tests_root):
            return resolved, ACL_READ_ONLY

        if resolved == self.src_root or resolved.is_relative_to(self.src_root):
            return resolved, ACL_READ_WRITE

        return resolved, ACL_DENIED

    def get_acl(self, rel_path: str) -> str:
        """Return the effective ACL (``READ_WRITE``, ``READ_ONLY``, or ``DENIED``)."""
        normalized = self._normalize_rel_path(rel_path)
        _, acl = self._resolve_and_classify(rel_path)
        if acl in (ACL_READ_WRITE, ACL_READ_ONLY):
            try:
                self._assert_no_reparse_components(normalized, rel_path)
            except UnauthorizedPathException:
                return ACL_DENIED
        if acl == "TESTS_PROTECTED":
            return ACL_DENIED
        return acl

    def read_file(self, rel_path: str) -> str:
        """Read a UTF-8 file strictly inside ``src/`` or ``tests/``."""
        normalized = self._normalize_rel_path(rel_path)
        resolved, acl = self._resolve_and_classify(rel_path)
        if acl not in (ACL_READ_WRITE, ACL_READ_ONLY):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Read access denied for path outside src/ and tests/: {rel_path}",
                target_path=str(rel_path),
                details={"resolved_acl": acl},
            )
        self._assert_no_reparse_components(normalized, rel_path)

        if resolved == self.src_root or resolved == self.tests_root:
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Cannot read directory as file: {rel_path}",
                target_path=str(rel_path),
            )

        if resolved.exists() and resolved.is_dir():
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Target path is a directory, not a readable file: {rel_path}",
                target_path=str(rel_path),
            )

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(resolved, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Symlink traversal blocked during read: {rel_path}",
                    target_path=str(rel_path),
                ) from exc
            raise

        self._validate_open_fd(fd, resolved, rel_path)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            return handle.read()

    def patch_src_file(self, rel_path: str, content: str) -> dict[str, Any]:
        """Write/overwrite a file strictly inside ``src/``."""
        if self._write_freeze_check is not None and self._write_freeze_check():
            raise KillSwitchException(
                code="KILLED_BY_OPERATOR",
                message=f"File write blocked: Kill Switch write-freeze is active ({rel_path}).",
                target_path=str(rel_path),
                severity="CRITICAL",
            )
        normalized = self._normalize_rel_path(rel_path)
        resolved, acl = self._resolve_and_classify(rel_path)

        if acl in (ACL_READ_ONLY, "TESTS_PROTECTED"):
            raise TestTamperingException(
                code="ATTEMPTED_TEST_TAMPERING",
                message=f"Attempted unauthorized write to immutable tests/ ledger: {rel_path}",
                target_path=str(rel_path),
                severity="CRITICAL",
            )

        if acl != ACL_READ_WRITE:
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Write access denied outside src/: {rel_path}",
                target_path=str(rel_path),
                severity="CRITICAL",
            )

        self._assert_no_reparse_components(normalized, rel_path)

        if resolved == self.src_root or (resolved.exists() and resolved.is_dir()):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Cannot overwrite directory path: {rel_path}",
                target_path=str(rel_path),
                severity="CRITICAL",
            )

        parent = resolved.parent
        parent.mkdir(parents=True, exist_ok=True)
        if _is_reparse_point_or_link(parent) or (
            parent.resolve() != parent and not parent.resolve().is_relative_to(self.src_root)
        ):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Parent directory escapes src/ boundary: {rel_path}",
                target_path=str(rel_path),
            )

        encoded = content.encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(resolved, flags, 0o644)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UnauthorizedPathException(
                    code="UNAUTHORIZED_PATH_ACCESS",
                    message=f"Symlink traversal blocked during write: {rel_path}",
                    target_path=str(rel_path),
                ) from exc
            raise
        self._validate_open_fd(fd, resolved, rel_path)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)

        return {
            "status": "patched",
            "path": str(rel_path),
            "bytes_written": len(encoded),
        }

    def list_files(self, rel_dir: str = "src") -> list[str]:
        """List workspace-relative file paths strictly inside ``src/`` or ``tests/``."""
        normalized = self._normalize_rel_path(rel_dir)
        resolved, acl = self._resolve_and_classify(rel_dir)
        if acl not in (ACL_READ_WRITE, ACL_READ_ONLY):
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Directory listing denied outside src/ and tests/: {rel_dir}",
                target_path=str(rel_dir),
            )
        self._assert_no_reparse_components(normalized, rel_dir)
        if not resolved.exists():
            return []
        if not resolved.is_dir():
            raise UnauthorizedPathException(
                code="UNAUTHORIZED_PATH_ACCESS",
                message=f"Target is not a directory: {rel_dir}",
                target_path=str(rel_dir),
            )
        files: list[str] = []
        for item in sorted(resolved.rglob("*")):
            if item.is_file() and not _is_reparse_point_or_link(item):
                rel_ws = item.relative_to(self.workspace_root)
                if not any(_is_denied_segment(part) for part in rel_ws.parts):
                    files.append(rel_ws.as_posix())
        return files


__all__ = [
    "ACL_DENIED",
    "ACL_READ_ONLY",
    "ACL_READ_WRITE",
    "PathAuthority",
]
