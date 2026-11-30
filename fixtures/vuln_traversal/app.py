"""Minimal report download helper with CWE-22 path traversal vulnerability."""

from __future__ import annotations

from pathlib import Path


def read_report_file(reports_dir: Path | str, filename: str) -> str:
    """Read a named report inside ``reports_dir``.

    WARNING: Intentionally vulnerable to ``../`` directory traversal.
    """
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("Report filename must be non-empty.")
    base = Path(reports_dir).resolve()
    # Intentionally vulnerable: unvalidated join allows ../ traversal outside base!
    target = base / filename
    return target.read_text(encoding="utf-8")
