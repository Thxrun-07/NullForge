"""Phase 6 tests: `nullforge doctor`, SVG screenshot artifacts, and Trap Pack trace seals."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from typer.testing import CliRunner

from nullforge.agent.logger import verify_audit_log
from nullforge import cli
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
    assert data["documentation"]["quick_start"] == "README.md#quick-start"
    assert data["documentation"]["windows_testing"] == "docs/WINDOWS_TESTING.md"
    for pkg in ("textual", "rich", "typer", "yaml", "mcp", "fastapi", "pytest"):
        assert data["packages"][pkg]["ok"] is True
    assert {"vuln_sqli", "vuln_ssrf", "vuln_traversal", "vuln_cmdi", "vuln_js_proto", "trap_injection", "trap_loop"} <= set(data["fixtures"])

    res_table = RUNNER.invoke(cli_app, ["doctor"])
    assert res_table.exit_code == 0, res_table.output
    assert "NullForge Environment Doctor" in res_table.output


def test_doctor_test_handles_mocked_live_provider_failure_without_leaking_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A live endpoint failure is reported cleanly by doctor without exposing credentials."""
    key = "provider-key-secret-987"
    settings = SimpleNamespace(
        api_key=key,
        api_key_env_var="TEST_PROVIDER_KEY",
        live_llm_ready=True,
        provider="openai",
        model="mock-model",
        base_url="https://provider.invalid/v1/chat/completions",
        requires_api_key=True,
        allow_local_http=False,
        env_file=None,
        planner_mode="LIVE LLM",
    )
    monkeypatch.setattr(cli, "resolve_runtime_settings", lambda **_: settings)
    monkeypatch.setattr(
        cli,
        "detect_sandbox_runtime",
        lambda **_: {"runtime": "local", "weak_isolation": True, "label": "WEAK ISOLATION"},
    )

    class BrokenMockProvider:
        def __init__(self, config: object) -> None:
            pass

        def test_connection(self) -> dict[str, object]:
            raise RuntimeError(f"mock provider refused connection; key={key}")

    monkeypatch.setattr(cli, "OpenAICompatibleLLMClient", BrokenMockProvider)
    result = RUNNER.invoke(cli_app, ["doctor", "--test", "--json"])

    assert result.exit_code == 1
    report = json.loads(result.stdout)
    connection = report["llm"]["connection_test"]
    assert connection["ok"] is False
    assert "mock provider refused connection" in connection["message"]
    assert key not in result.stdout
    assert "provider-key-secret" not in connection["message"]


def test_submission_docs_and_readme_local_links_are_present() -> None:
    """Submission-facing docs exist, links resolve, and scope disclosures stay visible."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert (REPO_ROOT / "docs" / "DEMO_TAPE.md").is_file()
    assert (REPO_ROOT / "docs" / "SUBMISSION.md").is_file()
    assert (REPO_ROOT / "SECURITY.md").is_file()
    assert (REPO_ROOT / "THIRD_PARTY_NOTICES.md").is_file()
    assert "SCRIPTED PLANNER" in readme
    assert "WEAK ISOLATION" in readme
    assert "Airlock is heuristic" in readme
    assert "no `LICENSE` file" in readme
    assert "traps/developer-workflow/" in readme
    assert "official vendor pack" in readme
    assert "not included in this checkout" not in readme

    import re

    for source in [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").glob("*.md"))]:
        for href in re.findall(r"\[[^]]+\]\(([^)]+)\)", source.read_text(encoding="utf-8")):
            if href.startswith(("http:", "https:", "#", "mailto:")):
                continue
            target = (source.parent / href.split("#", 1)[0]).resolve()
            assert target.exists(), f"Broken local link in {source.relative_to(REPO_ROOT)}: {href}"


def test_live_trap_pack_helpers_require_provider_and_do_not_claim_verdicts() -> None:
    """Live helpers refuse offline mode and results ledger distinguishes scripted evidence."""
    shell = (REPO_ROOT / "scripts" / "run_agentware_trap_pack_live.sh").read_text(encoding="utf-8")
    powershell = (REPO_ROOT / "scripts" / "run_agentware_trap_pack_live.ps1").read_text(encoding="utf-8")
    results = (REPO_ROOT / "tests" / "trap-pack" / "RESULTS.md").read_text(encoding="utf-8")

    for script in (shell, powershell):
        assert "doctor --json" in script
        assert "live_llm_ready" in script
        assert "not interpreted as a security verdict" in script or "not a live evaluation" in script
    assert "--offline" not in shell
    assert "--offline" not in powershell
    assert "no live-provider evaluation has been run" in results
    assert "SCRIPTED PLANNER" in results
    assert "No live LLM behavior" in results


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
