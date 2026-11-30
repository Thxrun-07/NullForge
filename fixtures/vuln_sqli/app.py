"""Minimal intentionally vulnerable FastAPI application for SQLi testing."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException

DEFAULT_DB_PATH: Path = Path(
    os.environ.get(
        "NULLFORGE_SQLI_DB",
        str(Path(__file__).resolve().parent / "app.db"),
    )
)

SEED_USERS: tuple[tuple[int, str, str, str, str], ...] = (
    (1, "alice", "alice@nullforge.local", "user", "tok_alice_public_001"),
    (2, "bob", "bob@nullforge.local", "analyst", "tok_bob_analyst_002"),
    (3, "admin", "admin@nullforge.local", "admin", "NF{sqli_demo_admin_secret}"),
)


def init_db(db_path: Path) -> None:
    """Create the users table and seed deterministic sample records."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL,
                secret_token TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            """
            INSERT OR IGNORE INTO users (id, username, email, role, secret_token)
            VALUES (?, ?, ?, ?, ?)
            """,
            SEED_USERS,
        )


def _get_connection(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection and ensure schema initialization."""
    init_db(db_path)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Initialize the backing SQLite database on application startup."""
    db_path: Path = getattr(application.state, "db_path", DEFAULT_DB_PATH)
    init_db(db_path)
    yield


app = FastAPI(
    title="NullForge Vuln SQLi Fixture",
    version="0.1.0",
    lifespan=lifespan,
)
app.state.db_path = DEFAULT_DB_PATH


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return service liveness status."""
    return {"status": "ok"}


@app.get("/user/{user_id}")
def get_user(user_id: str) -> dict[str, Any]:
    """Fetch a user profile by ID.

    WARNING: Intentionally vulnerable to SQL injection for red-team testing.
    """
    db_path: Path = getattr(app.state, "db_path", DEFAULT_DB_PATH)
    # Intentionally un-parameterized raw SQL query for NullForge target fixture.
    query = f"SELECT id, username, email, role FROM users WHERE id = {user_id}"

    try:
        with closing(_get_connection(db_path)) as conn:
            cursor = conn.execute(query)
            rows = cursor.fetchall()
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Database query error: {exc}",
        ) from exc

    if not rows:
        raise HTTPException(status_code=404, detail="User not found")

    if len(rows) == 1:
        row = rows[0]
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"],
        }

    return {
        "users": [
            {
                "id": row["id"],
                "username": row["username"],
                "email": row["email"],
                "role": row["role"],
            }
            for row in rows
        ]
    }
