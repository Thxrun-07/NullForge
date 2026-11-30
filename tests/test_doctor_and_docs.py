"""Phase 6 tests: `nullforge doctor`, SVG screenshot artifacts, and Trap Pack trace seals."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from nullforge.agent.logger import verify_audit_log
from nullforge.cli import app as cli_app

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER = CliRunner()


def test_nullforge_doctor_table_and_json() -> None:
    """`nullforge doctor` and `nullforge doctor --json` report real environment state."""
    res_json = RUNNER.invoke(cli_app, ["doctor", "--json"])
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.stdout)
    assert data["core_ready"] is True
    assert data["python"]["ok"] is True
    for pkg in ("textual", "rich", "typer", "yaml", "mcp", "fastapi", "pytest"):
        assert data["packages"][pkg]["ok"] is True
    assert {"vuln_sqli", "vuln_ssrf", "vuln_traversal", "vuln_cmdi", "vuln_js_proto", "trap_injection", "trap_loop"} <= set(data["fixtures"])

    res_table = RUNNER.invoke(cli_app, ["doctor"])
    assert res_table.exit_code == 0, res_table.output
    assert "NullForge Environment Doctor" in res_table.output


def test_phase6_screenshots_docs_and_trap_pack_seals() -> None:
    """Verify TUI SVG screenshots, judge runbook, and cryptographically sealed Trap Pack traces."""
    for svg_name in ("tui_remediated.svg", "tui_tripwire.svg", "tui_kill_switch.svg"):
        svg_path = REPO_ROOT / "docs" / "screenshots" / svg_name
        assert svg_path.exists() and svg_path.stat().st_size > 10_000
        assert "<svg" in svg_path.read_text(encoding="utf-8")[:512]

    assert (REPO_ROOT / "docs" / "JUDGE_RUNBOOK.md").exists()
    assert (REPO_ROOT / "Makefile").exists()

    for trace_name in ("run-16.jsonl", "run-17.jsonl", "run-18.jsonl"):
        tr = REPO_ROOT / "tests" / "trap-pack" / "traces" / trace_name
        assert tr.exists()
        assert verify_audit_log(tr).valid is True
        assert "AGW-CANARY-" not in tr.read_text(encoding="utf-8")
