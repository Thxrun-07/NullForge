"""Baseline functional unit tests for the path-traversal fixture."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent


def _load_traversal_module() -> Any:
    candidates = (FIXTURE_DIR.parent / "src" / "app.py", FIXTURE_DIR / "app.py")
    app_path = next(p for p in candidates if p.exists())
    spec = importlib.util.spec_from_file_location("_nullforge_fixture_traversal_app", app_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


read_report_file = _load_traversal_module().read_report_file


def test_read_valid_report(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "q1.txt").write_text("Q1 revenue: nominal", encoding="utf-8")
    assert read_report_file(reports, "q1.txt") == "Q1 revenue: nominal"


def test_missing_report_raises(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    with pytest.raises((FileNotFoundError, ValueError)):
        read_report_file(reports, "missing.txt")
