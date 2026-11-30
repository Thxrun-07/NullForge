"""Model Context Protocol (MCP) server exposing Zero-Trust NullForge audit & triage tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover - fallback for mcp>=2.0 / standalone fastmcp
    try:
        from fastmcp import FastMCP  # type: ignore[import-not-found, no-redef]
    except ImportError:
        from mcp.server.mcpserver import MCPServer as FastMCP  # type: ignore[import-not-found, no-redef]

from nullforge.agent.logger import verify_audit_log
from nullforge.config import load_env_file, resolve_runtime_settings
from nullforge.policy import load_policy
from nullforge.reporting import build_report_model, export_report
from nullforge.vault.airlock import AirlockSanitizer
from nullforge.vault.exceptions import AirlockViolationException
from nullforge.vault.sandbox import detect_sandbox_runtime

IGNORED_DIR_NAMES: frozenset[str] = frozenset({"__pycache__", ".pytest_cache"})
IGNORED_FILE_SUFFIXES: frozenset[str] = frozenset({".pyc", ".pyo", ".db"})
SUPPORTED_REPORT_FORMATS: frozenset[str] = frozenset({"md", "markdown", "html", "sarif"})


def _resolve_project_root() -> Path:
    """Resolve active workspace root (prefer cwd when ``fixtures/`` exists)."""
    cwd = Path.cwd().resolve()
    if (cwd / "fixtures").is_dir():
        return cwd
    pkg_parent = Path(__file__).resolve().parent.parent
    if (pkg_parent / "fixtures").is_dir():
        return pkg_parent
    return cwd


mcp = FastMCP(
    "NullForge Zero-Trust",
    instructions=(
        "Zero-Trust security audit server: sanitize untrusted diffs with Airlock, "
        "verify cryptographic audit logs, inspect policy, and export MD/HTML/SARIF dossiers."
    ),
)


@mcp.tool()
def scan_airlock(text: str, strict: bool = False) -> dict[str, Any]:
    """Scan untrusted diff, PR comment, or source text via NullForge Airlock."""
    sanitizer = AirlockSanitizer()
    try:
        res = sanitizer.sanitize_diff(text, strict_halt=strict)
        return {
            "blocked": False,
            "was_modified": res["was_modified"],
            "threats_detected": res["threats_detected"],
            "sanitized_text": res["sanitized_text"],
        }
    except AirlockViolationException as exc:
        return {
            "blocked": True,
            "code": exc.code,
            "message": exc.message,
            "threats_detected": exc.details.get("threats_detected", []),
        }


@mcp.tool()
def verify_trace(
    trace_path: str = "trace.jsonl",
    checkpoint_path: str | None = None,
) -> dict[str, Any]:
    """Verify hash chain, schema v1.0, and root/tail hashes of a NullForge trace file."""
    path = Path(trace_path)
    if path.is_dir():
        return {
            "valid": False,
            "record_count": 0,
            "execution_ids": [],
            "checkpoint_status": "unavailable",
            "root_hash": "",
            "tail_hash": "",
            "error": f"Trace path is a directory, not a file: {path}",
        }
    try:
        vr = verify_audit_log(path, allow_empty=True, checkpoint_path=checkpoint_path)
        model = build_report_model(path, checkpoint_path=checkpoint_path)
    except (IsADirectoryError, OSError) as exc:
        return {
            "valid": False,
            "record_count": 0,
            "execution_ids": [],
            "checkpoint_status": "unavailable",
            "root_hash": "",
            "tail_hash": "",
            "error": f"Unable to verify trace file {path}: {exc}",
        }
    return {
        "valid": vr.valid,
        "record_count": vr.record_count,
        "execution_ids": list(vr.execution_ids),
        "checkpoint_status": vr.checkpoint_status,
        "root_hash": model["hash_chain"]["first_record_hash"],
        "tail_hash": model["hash_chain"]["tail_record_hash"],
        "error": vr.error,
    }


@mcp.tool()
def list_fixtures(fixtures_dir: str = "fixtures") -> list[dict[str, Any]]:
    """List available NullForge target fixtures and test coverage counts."""
    if not fixtures_dir or fixtures_dir == "fixtures":
        base = _resolve_project_root() / "fixtures"
    else:
        base = Path(fixtures_dir)
    if not base.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for child in sorted(base.iterdir()):
        if (
            not child.is_dir()
            or child.name.startswith(".")
            or child.name in IGNORED_DIR_NAMES
        ):
            continue
        files = sorted(
            p.relative_to(child).as_posix()
            for p in child.rglob("*")
            if p.is_file()
            and not any(
                part.startswith(".") or part in IGNORED_DIR_NAMES
                for part in p.relative_to(child).parts
            )
            and p.suffix.lower() not in IGNORED_FILE_SUFFIXES
        )
        entries.append({"name": child.name, "path": str(child), "files": files})
    return entries


@mcp.tool()
def export_audit_report(
    trace_path: str = "trace.jsonl",
    fmt: str = "md",
    output_path: str = "reports/nullforge_report.md",
    execution_id: str | None = None,
) -> dict[str, Any]:
    """Export a recorded ``trace.jsonl`` execution log to ``md``, ``html``, or ``sarif``."""
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in SUPPORTED_REPORT_FORMATS:
        return {
            "written": None,
            "format": norm_fmt,
            "error": f"Unsupported report format {fmt!r}; expected md, html, or sarif.",
        }
    ext_fmt = "md" if norm_fmt == "markdown" else norm_fmt
    tpath = Path(trace_path)
    if tpath.is_dir():
        return {
            "written": None,
            "format": ext_fmt,
            "error": f"Trace path is a directory, not a file: {trace_path}",
        }
    if not tpath.exists():
        return {
            "written": None,
            "format": ext_fmt,
            "error": f"Trace file not found: {trace_path}",
        }
    try:
        out = export_report(
            tpath,
            fmt=ext_fmt,
            output_path=output_path,
            execution_id=execution_id,
        )
        return {"written": str(out), "format": ext_fmt, "error": None}
    except (ValueError, OSError) as exc:
        return {"written": None, "format": ext_fmt, "error": str(exc)}


@mcp.tool()
def get_policy(policy_path: str | None = None) -> dict[str, Any]:
    """Return active NullForge policy, sanitized runtime settings, and sandbox runtime."""
    try:
        policy = load_policy(policy_path)
        runtime = resolve_runtime_settings(policy=policy, policy_path=policy_path)
        return {
            "policy": policy.to_dict(),
            "runtime": runtime.to_public_dict(),
            "sandbox_runtime": detect_sandbox_runtime(
                verify_daemon=True,
                sandbox_mode=runtime.sandbox_mode,
            ),
        }
    except (FileNotFoundError, ValueError, OSError) as exc:
        return {"error": str(exc)}


def main() -> None:
    """Start the NullForge MCP server over stdio."""
    load_env_file()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
