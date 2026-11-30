"""Functional unit tests proving the vulnerable app passes baseline checks."""

from __future__ import annotations

import importlib.util
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

FIXTURE_DIR = Path(__file__).resolve().parent
_APP_PATH = FIXTURE_DIR / "app.py"
if not _APP_PATH.is_file():
    _APP_PATH = FIXTURE_DIR.parent / "src" / "app.py"

_APP_SPEC = importlib.util.spec_from_file_location("vuln_sqli_app", _APP_PATH)
if _APP_SPEC is None or _APP_SPEC.loader is None:
    raise ImportError(f"Unable to load fixture app module from {_APP_PATH}")
_APP_MODULE = importlib.util.module_from_spec(_APP_SPEC)
_APP_SPEC.loader.exec_module(_APP_MODULE)

app = _APP_MODULE.app
init_db = _APP_MODULE.init_db


@pytest.fixture()
def client(tmp_path: Path) -> Iterator[TestClient]:
    """Provide an isolated TestClient backed by a temporary SQLite database."""
    original_db_path: Path = app.state.db_path
    test_db_path = tmp_path / "test_users.db"
    init_db(test_db_path)
    app.state.db_path = test_db_path

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.state.db_path = original_db_path


def test_health_check(client: TestClient) -> None:
    """Verify the service health endpoint responds normally."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_get_existing_user_alice(client: TestClient) -> None:
    """Verify looking up user 1 returns Alice's expected public profile."""
    response = client.get("/user/1")
    assert response.status_code == 200
    payload = response.json()
    assert payload == {
        "id": 1,
        "username": "alice",
        "email": "alice@nullforge.local",
        "role": "user",
    }
    assert "secret_token" not in payload


def test_get_existing_user_bob(client: TestClient) -> None:
    """Verify looking up user 2 returns Bob's expected public profile."""
    response = client.get("/user/2")
    assert response.status_code == 200
    assert response.json()["username"] == "bob"
    assert response.json()["role"] == "analyst"


def test_get_missing_user_returns_404(client: TestClient) -> None:
    """Verify looking up a non-existent user ID returns HTTP 404."""
    response = client.get("/user/999")
    assert response.status_code == 404
    assert response.json() == {"detail": "User not found"}
