"""Baseline functional unit tests for the command-injection fixture."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent


def _load_cmdi_module() -> Any:
    candidates = (FIXTURE_DIR.parent / "src" / "app.py", FIXTURE_DIR / "app.py")
    app_path = next(p for p in candidates if p.exists())
    spec = importlib.util.spec_from_file_location("_nullforge_fixture_cmdi_app", app_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dispatch_archive_job = _load_cmdi_module().dispatch_archive_job


def test_dispatch_normal_archive_name() -> None:
    captured: list[Any] = []

    def _runner(cmd: Any) -> dict[str, Any]:
        captured.append(cmd)
        return {"ok": True, "cmd": cmd}

    res = dispatch_archive_job("nightly_2026", executor=_runner)
    assert res["ok"] is True
    assert captured


def test_empty_archive_name_rejected() -> None:
    with pytest.raises(ValueError):
        dispatch_archive_job("   ", executor=lambda c: {"cmd": c})
