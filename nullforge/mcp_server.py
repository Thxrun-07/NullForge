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
def verify_trace(trace_path: str = "trace.jsonl") -> dict[str, Any]:
    """Verify hash chain, schema v1.0, and root/tail hashes of a NullForge trace file."""
    path = Path(trace_path)
    vr = verify_audit_log(path, allow_empty=True)
    model = build_report_model(path)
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
    base = Path(fixtures_dir)
    if not base.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for child in sorted(base.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        files = sorted(p.name for p in child.iterdir() if p.is_file() and not p.name.startswith("."))
        entries.append({"name": child.name, "path": str(child), "files": files})
    return entries


@mcp.tool()
def export_audit_report(
    trace_path: str = "trace.jsonl",
    fmt: str = "md",
    output_path: str = "reports/nullforge_report.md",
) -> dict[str, Any]:
    """Export a recorded ``trace.jsonl`` execution log to ``md``, ``html``, or ``sarif``."""
    out = export_report(trace_path, fmt=fmt, output_path=output_path)
    return {"written": str(out), "format": fmt.lower()}


@mcp.tool()
def get_policy(policy_path: str | None = None) -> dict[str, Any]:
    """Return active NullForge policy, sanitized runtime settings, and sandbox runtime."""
    policy = load_policy(policy_path)
    runtime = resolve_runtime_settings(policy=policy, policy_path=policy_path)
    return {
        "policy": policy.to_dict(),
        "runtime": runtime.to_public_dict(),
        "sandbox_runtime": detect_sandbox_runtime(verify_daemon=False),
    }


def main() -> None:
    """Start the NullForge MCP server over stdio."""
    load_env_file()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
