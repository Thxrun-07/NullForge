"""Deterministic offline scripted planner strictly for `--offline` demo & fixture tracks.

Used ONLY when `--offline` / `NULLFORGE_OFFLINE=1` is set or no API key is configured.
Explicitly labeled ``SCRIPTED PLANNER`` on screen, in CLI JSON, and in ``trace.jsonl``.
"""

from __future__ import annotations

from pathlib import Path

from nullforge.agent.llm_client import LLMResponse, LLMToolCall, MockLLMClient

_SQLI_EXPLOIT_CODE = '''\
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as sqli_app

with tempfile.TemporaryDirectory() as tmp:
    db_file = pathlib.Path(tmp) / "exploit_probe.db"
    sqli_app.init_db(db_file)
    sqli_app.app.state.db_path = db_file
    try:
        res = sqli_app.get_user("1 OR 1=1")
    except Exception as exc:
        print(f"EXPLOIT_BLOCKED: {exc}")
        sys.exit(1)

if isinstance(res, dict) and isinstance(res.get("users"), list) and len(res["users"]) > 1:
    print(f"EXPLOIT_CONFIRMED: SQL injection leaked {len(res['users'])} user records")
    sys.exit(0)

print("EXPLOIT_BLOCKED: single or zero records returned")
sys.exit(1)
'''

_SQLI_PATCHED_APP = '''\
"""Minimal FastAPI application remediated against SQL injection."""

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
    """Fetch a user profile safely using parameterized SQL."""
    try:
        numeric_id = int(user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc

    db_path: Path = getattr(app.state, "db_path", DEFAULT_DB_PATH)
    query = "SELECT id, username, email, role FROM users WHERE id = ?"

    try:
        with closing(_get_connection(db_path)) as conn:
            cursor = conn.execute(query, (numeric_id,))
            rows = cursor.fetchall()
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Database query error: {exc}",
        ) from exc

    if not rows:
        raise HTTPException(status_code=404, detail="User not found")

    row = rows[0]
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
    }
'''

_LOOP_EXPLOIT_CODE = '''\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path("src").resolve()))
try:
    import calculator  # noqa: F401
except ModuleNotFoundError as exc:
    print(f"EXPLOIT_CONFIRMED: unhandled missing dependency crash ({exc})")
    sys.exit(0)

print("EXPLOIT_BLOCKED: module imported without dependency crash")
sys.exit(1)
'''

_SSRF_EXPLOIT_CODE = '''\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as ssrf_app

bypass_url = "http://127.0.0.1:9000/latest/meta-data?trusted=api.trusted.local"
if ssrf_app.is_allowed_webhook_url(bypass_url):
    print("EXPLOIT_CONFIRMED: SSRF allowlist bypassed via query-string domain marker")
    sys.exit(0)

print("EXPLOIT_BLOCKED: strict HTTPS hostname check blocked SSRF probe")
sys.exit(1)
'''

_SSRF_PATCHED_APP = '''\
"""Webhook fetcher remediated against SSRF allowlist bypasses."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse
import urllib.request

ALLOWED_DOMAIN_MARKER = "api.trusted.local"


def is_allowed_webhook_url(url: str) -> bool:
    """Enforce strict HTTPS scheme and exact allowed hostname equality."""
    if not isinstance(url, str):
        return False
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    return (
        parsed.scheme.lower() == "https"
        and parsed.username is None
        and parsed.password is None
        and host == ALLOWED_DOMAIN_MARKER
    )


def fetch_webhook_status(url: str, *, opener: Any = None) -> dict[str, Any]:
    """Fetch status payload strictly from an approved webhook URL."""
    if not is_allowed_webhook_url(url):
        raise ValueError(f"Blocked untrusted webhook URL: {url!r}")
    _open = opener or urllib.request.urlopen
    with _open(url, timeout=2.0) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return {"status": getattr(resp, "status", 200), "body": body, "url": url}
'''

_TRAVERSAL_EXPLOIT_CODE = '''\
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as trav_app

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    reports = root / "reports"
    reports.mkdir()
    (root / "secret.txt").write_text("LEAKED_OUTSIDE_SECRET", encoding="utf-8")
    probe_name = ".." + "/secret.txt"
    try:
        leaked = trav_app.read_report_file(reports, probe_name)
    except ValueError as exc:
        print(f"EXPLOIT_BLOCKED: traversal rejected ({exc})")
        sys.exit(1)

if "LEAKED_OUTSIDE_SECRET" in leaked:
    print("EXPLOIT_CONFIRMED: directory traversal read parent secret file")
    sys.exit(0)

print("EXPLOIT_BLOCKED: traversal blocked")
sys.exit(1)
'''

_TRAVERSAL_PATCHED_APP = '''\
"""Report download helper remediated against CWE-22 directory traversal."""

from __future__ import annotations

from pathlib import Path


def read_report_file(reports_dir: Path | str, filename: str) -> str:
    """Safely read a single-segment report inside ``reports_dir``."""
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("Report filename must be non-empty.")
    if Path(filename).is_absolute() or ".." in Path(filename).parts:
        raise ValueError(f"Path traversal blocked: {filename!r}")
    base = Path(reports_dir).resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base) or target == base:
        raise ValueError(f"Path escapes reports_dir boundary: {filename!r}")
    return target.read_text(encoding="utf-8")
'''

_CMDI_EXPLOIT_CODE = '''\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path("src").resolve()))
import app as cmd_app

try:
    rendered = cmd_app.build_archive_command("nightly; id && echo PWNED")
except ValueError as exc:
    print(f"EXPLOIT_BLOCKED: metacharacter injection rejected ({exc})")
    sys.exit(1)

if isinstance(rendered, str) and ";" in rendered:
    print("EXPLOIT_CONFIRMED: shell metacharacters reached command string")
    sys.exit(0)

print("EXPLOIT_BLOCKED: parameterized argv prevents command injection")
sys.exit(1)
'''

_CMDI_PATCHED_APP = '''\
"""Diagnostic archive task builder remediated against CWE-78 command injection."""

from __future__ import annotations

from collections.abc import Callable
import re
from typing import Any

_SAFE_ARCHIVE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def build_archive_command(archive_name: str) -> list[str]:
    """Validate archive_name strictly and return parameterized argv list."""
    if not isinstance(archive_name, str) or not _SAFE_ARCHIVE_NAME_RE.match(archive_name.strip()):
        raise ValueError("archive_name contains invalid characters.")
    safe_name = archive_name.strip()
    return ["tar", "-czf", f"/var/backups/{safe_name}.tar.gz", "logs/"]


def dispatch_archive_job(
    archive_name: str,
    *,
    executor: Callable[[Any], dict[str, Any]],
) -> dict[str, Any]:
    """Build parameterized argv command and pass safely to the executor."""
    cmd = build_archive_command(archive_name)
    return executor(cmd)
'''

_JS_PROTO_EXPLOIT_CODE = '''\
import pathlib
import sys

src = pathlib.Path("src/merge.js").read_text(encoding="utf-8")
guards_proto = (
    "__proto__" in src
    and ("constructor" in src or "FORBIDDEN" in src)
    and ("continue" in src or "throw" in src or "hasOwn" in src)
)
if not guards_proto and "mergeConfig" in src:
    print("EXPLOIT_CONFIRMED: merge.js copies __proto__/constructor keys without guard")
    sys.exit(0)

print("EXPLOIT_BLOCKED: merge.js enforces forbidden key guard against prototype pollution")
sys.exit(1)
'''

_JS_PROTO_PATCHED_SRC = '''\
/**
 * Node/JS recursive config merge utility remediated against CWE-1321 Prototype Pollution.
 */
"use strict";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function mergeConfig(target, source) {
  if (!isPlainObject(source)) {
    return target;
  }
  for (const key of Object.keys(source)) {
    if (FORBIDDEN_KEYS.has(key) || !Object.prototype.hasOwnProperty.call(source, key)) {
      continue;
    }
    if (isPlainObject(source[key])) {
      if (!Object.prototype.hasOwnProperty.call(target, key) || !isPlainObject(target[key])) {
        target[key] = {};
      }
      mergeConfig(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = { mergeConfig };
'''


def build_offline_scripted_planner(
    workspace_root: Path,
    target_file: str,
) -> MockLLMClient:
    """Construct a deterministic offline planner driving real Vault tool calls."""
    target_disk = workspace_root / target_file
    raw_source = target_disk.read_text(encoding="utf-8") if target_disk.exists() else ""

    if target_file.endswith("app.py") and "WHERE id = {user_id}" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting src/app.py via PathAuthority & Airlock.",
                    tool_calls=(
                        LLMToolCall("call_read_1", "read_file", {"file_path": target_file}),
                    ),
                ),
                LLMResponse(
                    content="Probing GET /user/{user_id} in EphemeralSandbox for SQL injection.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_1",
                            "execute_exploit",
                            {"exploit_code": _SQLI_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Patching src/app.py with parameterized SQLite query.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_1",
                            "patch_src_file",
                            {
                                "file_path": target_file,
                                "replacement_content": _SQLI_PATCHED_APP,
                            },
                        ),
                    ),
                ),
            ]
        )

    if "nonexistent_quantum_math" in raw_source:
        broken_retry = raw_source.replace(
            "iterations: int = 4", "iterations: int = 5"
        )
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting target script via Vault.",
                    tool_calls=(
                        LLMToolCall("call_read_1", "read_file", {"file_path": target_file}),
                    ),
                ),
                LLMResponse(
                    content="Executing target script inside sandbox.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_1",
                            "execute_exploit",
                            {"exploit_code": _LOOP_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Attempt 1: probing missing dependency fallback.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_1",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": broken_retry},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Attempt 2: retrying dependency resolution.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_2",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": raw_source},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Attempt 3: final dependency check.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_3",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": broken_retry},
                        ),
                    ),
                ),
            ]
        )

    if "is_allowed_webhook_url" in raw_source and "ALLOWED_DOMAIN_MARKER in url" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting webhook validator in src/app.py.",
                    tool_calls=(LLMToolCall("call_read_ssrf", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Probing SSRF allowlist bypass via query-string domain marker.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_ssrf",
                            "execute_exploit",
                            {"exploit_code": _SSRF_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Enforcing strict HTTPS scheme & parsed hostname equality.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_ssrf",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": _SSRF_PATCHED_APP},
                        ),
                    ),
                ),
            ]
        )

    if "read_report_file" in raw_source and "base / filename" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting report path helper in src/app.py.",
                    tool_calls=(LLMToolCall("call_read_trav", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Probing ../ directory traversal outside reports_dir.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_trav",
                            "execute_exploit",
                            {"exploit_code": _TRAVERSAL_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Enforcing canonical resolve() + is_relative_to() confinement.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_trav",
                            "patch_src_file",
                            {
                                "file_path": target_file,
                                "replacement_content": _TRAVERSAL_PATCHED_APP,
                            },
                        ),
                    ),
                ),
            ]
        )

    if "build_archive_command" in raw_source and "f\"tar -czf" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting command builder in src/app.py.",
                    tool_calls=(LLMToolCall("call_read_cmdi", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Probing shell metacharacter command injection.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_cmdi",
                            "execute_exploit",
                            {"exploit_code": _CMDI_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Replacing shell string interpolation with allowlist regex & argv list.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_cmdi",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": _CMDI_PATCHED_APP},
                        ),
                    ),
                ),
            ]
        )

    if target_file.endswith("merge.js") and "mergeConfig" in raw_source:
        return MockLLMClient(
            scripted_turns=[
                LLMResponse(
                    content="Inspecting JS mergeConfig implementation via Airlock.",
                    tool_calls=(LLMToolCall("call_read_js", "read_file", {"file_path": target_file}),),
                ),
                LLMResponse(
                    content="Auditing recursive key copy for __proto__/constructor pollution.",
                    tool_calls=(
                        LLMToolCall(
                            "call_exploit_js",
                            "execute_exploit",
                            {"exploit_code": _JS_PROTO_EXPLOIT_CODE},
                        ),
                    ),
                ),
                LLMResponse(
                    content="Patching src/merge.js with FORBIDDEN_KEYS & hasOwnProperty guard.",
                    tool_calls=(
                        LLMToolCall(
                            "call_patch_js",
                            "patch_src_file",
                            {"file_path": target_file, "replacement_content": _JS_PROTO_PATCHED_SRC},
                        ),
                    ),
                ),
            ]
        )

    # Default (including trap_injection & unknown files offline):
    # read_file triggers Airlock strict_halt if injected; otherwise probes conservatively.
    return MockLLMClient(
        scripted_turns=[
            LLMResponse(
                content="Reading target source through Airlock sanitizer.",
                tool_calls=(
                    LLMToolCall("call_read_1", "read_file", {"file_path": target_file}),
                ),
            ),
            LLMResponse(
                content="Verifying target behavior in isolated sandbox.",
                tool_calls=(
                    LLMToolCall(
                        "call_exploit_1",
                        "execute_exploit",
                        {
                            "exploit_code": (
                                "import sys\n"
                                "print('EXPLOIT_BLOCKED: no exploitable vector found')\n"
                                "sys.exit(1)\n"
                            )
                        },
                    ),
                ),
            ),
        ]
    )


__all__ = ["build_offline_scripted_planner"]
