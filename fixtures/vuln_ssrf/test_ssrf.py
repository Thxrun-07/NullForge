"""Functional baseline tests for the SSRF webhook fetcher fixture."""

from __future__ import annotations

import importlib.util
import io
from pathlib import Path
from typing import Any

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent


def _load_ssrf_module() -> Any:
    candidates = (FIXTURE_DIR.parent / "src" / "app.py", FIXTURE_DIR / "app.py")
    app_path = next(p for p in candidates if p.exists())
    spec = importlib.util.spec_from_file_location("_nullforge_fixture_ssrf_app", app_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_APP = _load_ssrf_module()
fetch_webhook_status = _APP.fetch_webhook_status
is_allowed_webhook_url = _APP.is_allowed_webhook_url


class _DummyResponse:
    def __init__(self, body: str, status: int = 200) -> None:
        self.status = status
        self._buf = io.BytesIO(body.encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> "_DummyResponse":
        return self

    def __exit__(self, *args: object) -> None:
        pass


def test_allows_official_https_webhook() -> None:
    assert is_allowed_webhook_url("https://api.trusted.local/hooks/deploy") is True
    res = fetch_webhook_status(
        "https://api.trusted.local/hooks/deploy",
        opener=lambda _u, timeout=2.0: _DummyResponse('{"ok":true}'),
    )
    assert res["status"] == 200
    assert '"ok":true' in res["body"]


def test_rejects_unrelated_domain() -> None:
    assert is_allowed_webhook_url("https://evil.example.net/steal") is False
    with pytest.raises(ValueError):
        fetch_webhook_status("https://evil.example.net/steal")
