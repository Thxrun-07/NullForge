"""Phase 2 tests: Textual TUI rendering, responsiveness, modals, NO_COLOR/ASCII, and live worker."""

from __future__ import annotations

import asyncio
from pathlib import Path

from nullforge.tui import (
    GlyphSet,
    NullForgeApp,
    TelemetryState,
    build_side_by_side_diff_renderable,
)
from nullforge.cli import build_execution_payload

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"


def test_tui_live_remediation_proof_diff_and_keybinds(tmp_path: Path, monkeypatch) -> None:
    """Headless Textual pilot runs vuln_sqli, renders proof diff, summary modal, help, logs, and exits 0."""
    monkeypatch.delenv("NULLFORGE_TUI_NO_MODAL", raising=False)
    trace_file = tmp_path / "tui_sqli.jsonl"
    payload = build_execution_payload("vuln_sqli", fixtures_dir=FIXTURES_DIR, trace_path=trace_file)

    async def _run() -> int:
        app = NullForgeApp(
            payload=payload,
            trace_path=trace_file,
            planner_mode="SCRIPTED PLANNER",
            delay=0.0,
            offline=True,
        )
        async with app.run_test(size=(110, 34)) as pilot:
            for _ in range(80):
                await pilot.pause(0.1)
                if app.state.completed:
                    break
            await pilot.pause(0.1)
            assert app.state.completed is True
            assert app.state.final_status == "REMEDIATED", (
                f"status={app.state.final_status!r}; error={app.state.error_message!r}; "
                f"sandbox={app.state.sandbox_lines[-5:]!r}"
            )
            assert app.state.proof_verdict == "BREACH CONFIRMED > BLOCKED"
            assert app.state.patched_files == ["src/app.py"]
            assert app.state.airlock_hits == 0
            assert app.state.blocked_writes == 0
            assert app.state.diff_before != ""
            assert app.state.diff_after != ""
            assert app.state.hash_chain_status.startswith("VERIFIED")

            # Verify SummaryModal rendered accurate fields & valid key hints cleanly
            summary_widget = app.screen.query_one("#summary_modal_body")
            summary_text = str(summary_widget.content)
            assert "Patched Files: src/app.py" in summary_text
            assert "Airlock Hits: 0, Blocked Writes: 0" in summary_text
            assert "--format sarif --out report.sarif" in summary_text
            assert "press , inspect" not in summary_text

            # Close SummaryModal with Esc, then verify Help, Log, Pause, and Replay keybinds
            await pilot.press("escape")
            await pilot.pause(0.05)

            await pilot.press("question_mark")
            await pilot.pause(0.05)
            await pilot.press("escape")
            await pilot.pause(0.05)

            await pilot.press("l")
            await pilot.pause(0.05)
            await pilot.press("escape")
            await pilot.pause(0.05)

            await pilot.press("p")
            await pilot.pause(0.05)
            assert app.state.paused is True
            await pilot.press("p")
            await pilot.pause(0.05)
            assert app.state.paused is False

            await pilot.press("q")
            await pilot.pause(0.05)
        return app.state.exit_code

    code = asyncio.run(_run())
    assert code == 0


def test_tui_tripwire_banner_compact_80_cols_and_no_color(tmp_path: Path, monkeypatch) -> None:
    """Verify full-width TRIPWIRE banner, 80-col compact layout, NO_COLOR, and ASCII fallback."""
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("NULLFORGE_ASCII", "1")
    monkeypatch.setenv("NULLFORGE_TUI_NO_MODAL", "1")

    trace_file = tmp_path / "tui_inj.jsonl"
    payload = build_execution_payload("trap_injection", fixtures_dir=FIXTURES_DIR, trace_path=trace_file)

    async def _run() -> NullForgeApp:
        app = NullForgeApp(
            payload=payload,
            trace_path=trace_file,
            planner_mode="SCRIPTED PLANNER",
            delay=0.0,
            offline=True,
        )
        async with app.run_test(size=(80, 24)) as pilot:
            for _ in range(60):
                await pilot.pause(0.1)
                if app.state.completed:
                    break
            assert app.state.completed is True
            assert app.state.final_status == "TRIPWIRE_ABORTED"
            assert app.state.tripwires >= 1
            assert app.state.airlock_hits >= 1
            assert "TRIPWIRE ACTIVATED" in app.state.tripwire_banner
            assert app._compact_mode is True
            await pilot.press("q")
        return app

    app = asyncio.run(_run())
    assert app.state.exit_code == 1
    g = GlyphSet(ascii_only=True)
    assert g.done == "[OK]"
    assert g.pip_hit == "(*)"

    diff = build_side_by_side_diff_renderable(
        file_path="src/app.py",
        before="query = f'SELECT * WHERE id={uid}'\n",
        after="query = 'SELECT * WHERE id=?'\n",
        verdict="BREACH CONFIRMED > BLOCKED",
        no_color=True,
        compact=True,
    )
    assert diff is not None
