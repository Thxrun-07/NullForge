"""Pytest isolation helpers ensuring local user `.env` credentials never leak into test runs."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_tests_from_repo_dotenv(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Prevent a developer's local `.env` or shell keys from leaking into automated tests."""
    sentinel = Path(tempfile.gettempdir()) / "__nullforge_pytest_isolated__.env"
    if not os.environ.get("NULLFORGE_ENV_FILE"):
        monkeypatch.setenv("NULLFORGE_ENV_FILE", str(sentinel))
    for var in (
        "NULLFORGE_PROVIDER",
        "NULLFORGE_MODEL",
        "NULLFORGE_BASE_URL",
        "NULLFORGE_API_KEY_ENV",
        "NULLFORGE_API_KEY",
        "OPENAI_API_KEY",
        "GROQ_API_KEY",
        "GEMINI_API_KEY",
        "OPENROUTER_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    yield
