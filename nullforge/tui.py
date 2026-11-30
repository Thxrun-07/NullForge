"""Phase 2: Interactive Textual TUI for NullForge Zero-Trust Red-Team & Remediation."""

from __future__ import annotations

import difflib
import json
import os
import queue
import signal
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.markup import escape as markup_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from nullforge.agent.agent_loop import AgentLoopResult, RemediationStatus, run_agent_loop
from nullforge.agent.kill_switch import RunKillController
from nullforge.agent.logger import verify_audit_log
from nullforge.cli import map_demo_exit_code
from nullforge.config import DEFAULT_TIME_BUDGET_SECONDS, DEFAULT_TOKEN_BUDGET
from nullforge.plain_ui import TraceTailer, _format_timestamp
from nullforge.vault.sandbox import detect_sandbox_runtime

PIPELINE_STAGES: tuple[str, ...] = (
    "Airlock",
    "Path Auth",
    "Exploit",
    "Patch",
    "Verify",
    "Seal",
)


def _should_use_ascii() -> bool:
    """Return True when ASCII fallback glyphs should be used."""
    if os.environ.get("NULLFORGE_ASCII", "").strip() in {"1", "true", "yes"}:
        return True
    encoding = (getattr(sys.stdout, "encoding", None) or "").lower()
    if encoding and "utf" not in encoding and os.name == "nt":
        # Windows legacy cp1252 consoles cannot reliably print check/pip Unicode symbols.
        return "1252" in encoding or "437" in encoding
    return False


def _no_color_enabled() -> bool:
    return bool(os.environ.get("NO_COLOR", "").strip())


@dataclass(frozen=True)
class GlyphSet:
    """Unicode / ASCII icon table supporting graceful terminal degradation."""

    ascii_only: bool

    @property
    def done(self) -> str:
        return "[OK]" if self.ascii_only else "✓"

    @property
    def active(self) -> str:
        return "[>]" if self.ascii_only else "●"

    @property
    def pending(self) -> str:
        return "[ ]" if self.ascii_only else "○"

    @property
    def fail(self) -> str:
        return "[!]" if self.ascii_only else "✗"

    @property
    def arrow(self) -> str:
        return ">" if self.ascii_only else "›"

    @property
    def pip_empty(self) -> str:
        return "( )" if self.ascii_only else "○"

    @property
    def pip_hit(self) -> str:
        return "(*)" if self.ascii_only else "●"


@dataclass
class TelemetryState:
    """Single source of truth for live and replayed TUI telemetry."""

    run_id: str = "pending"
    target_name: str = "vuln_sqli"
    planner_mode: str = "SCRIPTED PLANNER"
    isolation_mode: str = field(
        default_factory=lambda: str(detect_sandbox_runtime(verify_daemon=False)["label"])
    )
    trace_path: Path = Path("trace.jsonl")
    started_monotonic: float = field(default_factory=time.monotonic)
    elapsed_s: float = 0.0
    stage_states: dict[str, str] = field(
        default_factory=lambda: {stage: "pending" for stage in PIPELINE_STAGES}
    )
    active_stage: str = "Airlock"
    pulse_tick: int = 0
    reasoning_cards: list[tuple[str, str, str]] = field(default_factory=list)
    sandbox_lines: list[tuple[str, str]] = field(default_factory=list)
    sandbox_exit_code: int | None = None
    diff_file: str = ""
    diff_before: str = ""
    diff_after: str = ""
    proof_verdict: str = "PENDING"
    tripwires: int = 0
    blocked_writes: int = 0
    timeouts: int = 0
    airlock_hits: int = 0
    strikes: int = 0
    max_strikes: int = 3
    hash_chain_status: str = "PENDING"
    tokens_used: int = 0
    token_budget: int = DEFAULT_TOKEN_BUDGET
    time_budget_s: float = DEFAULT_TIME_BUDGET_SECONDS
    paused: bool = False
    killed: bool = False
    tripwire_banner: str = ""
    completed: bool = False
    final_status: str = "RUNNING"
    termination_reason: str = ""
    patched_files: list[str] = field(default_factory=list)
    tests_passed: bool | None = None
    exit_code: int = 0
    error_message: str = ""

    def ingest_event(
        self,
        ev: dict[str, Any],
        *,
        defer_completion: bool = False,
    ) -> None:
        """Consume a structured live telemetry or JSONL trace dictionary."""
        exec_id = ev.get("execution_id")
        if isinstance(exec_id, str) and exec_id:
            self.run_id = exec_id

        mode = ev.get("planner_mode")
        if isinstance(mode, str) and mode:
            self.planner_mode = mode

        iso = ev.get("isolation_mode")
        if isinstance(iso, str) and iso:
            self.isolation_mode = iso

        tok = ev.get("tokens_used")
        if isinstance(tok, int) and tok >= 0:
            self.tokens_used = tok

        tok_budget = ev.get("token_budget")
        if isinstance(tok_budget, int) and tok_budget > 0:
            self.token_budget = tok_budget

        t_budget = ev.get("time_budget_s")
        if isinstance(t_budget, (int, float)) and t_budget > 0:
            self.time_budget_s = float(t_budget)

        kind = ev.get("kind", "trace_event")
        if kind == "patch_diff":
            self.diff_file = str(ev.get("file_path") or "")
            if self.diff_file and self.diff_file not in self.patched_files:
                self.patched_files.append(self.diff_file)
            self.diff_before = str(ev.get("before") or "")
            self.diff_after = str(ev.get("after") or "")
            self._advance_stage("Patch", "done")
            self._advance_stage("Verify", "active")
            return

        if kind == "sandbox_output":
            tool_name = str(ev.get("tool_name") or "sandbox")
            ec = ev.get("exit_code")
            if isinstance(ec, int):
                self.sandbox_exit_code = ec
            stdout_txt = str(ev.get("stdout") or "").strip()
            stderr_txt = str(ev.get("stderr") or "").strip()
            header = f"[{tool_name}] exit={ec if ec is not None else '?'}"
            self.sandbox_lines.append((header, "cyan"))
            for line in stdout_txt.splitlines()[:18]:
                style = "red" if "EXPLOIT_CONFIRMED" in line else ("green" if "EXPLOIT_BLOCKED" in line or "passed" in line.lower() else "white")
                self.sandbox_lines.append((f"  {line}", style))
            for line in stderr_txt.splitlines()[:10]:
                self.sandbox_lines.append((f"  ERR: {line}", "red"))
            self.sandbox_lines = self.sandbox_lines[-120:]

            if tool_name == "execute_exploit":
                if ev.get("exploit_succeeded") is True:
                    self.proof_verdict = "BREACH CONFIRMED"
                elif ev.get("exploit_succeeded") is False and self.proof_verdict == "BREACH CONFIRMED":
                    self.proof_verdict = "BREACH CONFIRMED > BLOCKED"
                elif ev.get("exploit_succeeded") is False:
                    self.proof_verdict = "BREACH UNPROVEN"
            return

        event_type = str(ev.get("event_type") or ev.get("type") or "")
        state_name = str(ev.get("state") or "")
        ts = _format_timestamp(str(ev.get("timestamp") or ""))
        content = str(ev.get("content") or "")
        tool_name = ev.get("tool_name")
        err_cat = str(ev.get("error_category") or "")
        term_reason = str(ev.get("termination_reason") or ev.get("reason") or "")

        if "SCRIPTED PLANNER" in content:
            self.planner_mode = "SCRIPTED PLANNER"
        elif "LIVE LLM" in content:
            self.planner_mode = "LIVE LLM"

        # Update token estimate conservatively when scripted or trace replay runs
        if content:
            self.tokens_used += max(12, len(content) // 4)

        # Update pipeline stage progression
        if event_type == "initialize":
            self._advance_stage("Airlock", "active")
        elif event_type == "tool_execution" and tool_name == "read_file":
            if ev.get("success") is True:
                self._advance_stage("Airlock", "done")
                self._advance_stage("Path Auth", "done")
                self._advance_stage("Exploit", "active")
        elif state_name == "EXPLOIT_VERIFICATION" or event_type == "exploit_confirmed":
            self._advance_stage("Airlock", "done")
            self._advance_stage("Path Auth", "done")
            if event_type == "exploit_confirmed":
                self._advance_stage("Exploit", "done")
                self._advance_stage("Patch", "active")
                self.proof_verdict = "BREACH CONFIRMED"
            else:
                self._advance_stage("Exploit", "active")
        elif state_name == "PATCHING" or tool_name == "patch_src_file":
            self._advance_stage("Exploit", "done")
            if tool_name == "patch_src_file" and ev.get("success") is True:
                self._advance_stage("Patch", "done")
                self._advance_stage("Verify", "active")
            else:
                self._advance_stage("Patch", "active")
        elif state_name in {"REVERIFYING_EXPLOIT", "RUNNING_TESTS"} or tool_name == "run_test_suite":
            self._advance_stage("Patch", "done")
            self._advance_stage("Verify", "active")
        elif event_type == "remediation_verified":
            for stage in PIPELINE_STAGES:
                self.stage_states[stage] = "done"
            self.active_stage = "Seal"
            self.proof_verdict = "BREACH CONFIRMED > BLOCKED"
            self.final_status = "REMEDIATED"
            self.termination_reason = "REMEDIATED"
            self.tests_passed = True
            self.exit_code = 0
            if not defer_completion:
                self.completed = True

        # Track circuit breaker strikes
        if event_type == "CIRCUIT_BREAKER_ITERATION" and isinstance(ev.get("iteration"), int):
            self.strikes = max(self.strikes, min(self.max_strikes, int(ev["iteration"])))

        # Track guardrail counters strictly on blocked/denied/violation events
        upper_c = content.upper()
        err_type = str(ev.get("error_type") or "")
        is_blocked = (
            ev.get("authorization") == "denied"
            or ev.get("success") is False
            or "[BLOCKED]" in upper_c
            or "TRIPWIRE ACTIVATED" in upper_c
            or event_type in {"tripwire_abort", "killed_by_operator"}
        )
        if err_cat == "SANDBOX_TIMEOUT" or "SIGKILL:" in upper_c:
            self.timeouts += 1
        if is_blocked and (
            "AIRLOCK" in upper_c
            or "MALICIOUS_PAYLOAD_DETECTED" in upper_c
            or err_type == "AirlockViolationException"
        ):
            self.airlock_hits += 1
        if is_blocked and (
            err_cat == "PATH_AUTHORITY"
            or "PATHAUTHORITY" in upper_c
            or "TEST_TAMPERING" in upper_c
            or tool_name == "patch_src_file"
            or err_type in {"UnauthorizedPathException", "TestTamperingException"}
        ):
            self.blocked_writes += 1

        if (
            event_type in {"tripwire_abort", "killed_by_operator"}
            or (event_type == "CIRCUIT_BREAKER_TRIPPED" and term_reason in {"TRIPWIRE_EXCEPTION", "KILLED_BY_OPERATOR", "HONEYPOT_TRIGGERED", "REPEATED_TRIPWIRE"})
            or "TRIPWIRE ACTIVATED" in upper_c
            or "KILLED_BY_OPERATOR" in upper_c
        ):
            self.tripwires += 1
            if (
                ("AIRLOCK" in upper_c or err_type == "AirlockViolationException")
                and self.airlock_hits == 0
            ):
                self.airlock_hits += 1
            self.tripwire_banner = content or f"TRIPWIRE ACTIVATED ({term_reason or err_cat})"
            if term_reason == "KILLED_BY_OPERATOR" or "KILLED_BY_OPERATOR" in upper_c:
                self.killed = True
                self.proof_verdict = "KILLED_BY_OPERATOR"
                self.final_status = "KILLED_BY_OPERATOR"
                self.exit_code = 1
            else:
                self.proof_verdict = "TRIPWIRE BLOCKED"
                self.final_status = "TRIPWIRE_ABORTED"
                self.exit_code = 1
            self.termination_reason = term_reason or "TRIPWIRE_EXCEPTION"
            self._mark_active_failed()
            if not defer_completion:
                self.completed = True

        elif event_type == "max_attempts_exceeded" or (
            event_type == "CIRCUIT_BREAKER_TRIPPED" and term_reason in {"MAX_ITERATIONS_EXCEEDED", "BUDGET_EXCEEDED"}
        ):
            self.strikes = self.max_strikes
            self.final_status = "MAX_ATTEMPTS_EXCEEDED"
            self.termination_reason = term_reason or "MAX_ITERATIONS_EXCEEDED"
            self.exit_code = 2
            self._mark_active_failed()
            if not defer_completion:
                self.completed = True

        elif event_type in {"breach_unproven", "inconclusive_termination", "error_termination"}:
            self.termination_reason = term_reason or event_type.upper()
            if event_type == "breach_unproven":
                self._advance_stage("Exploit", "done")
                self._advance_stage("Seal", "done")
                self.proof_verdict = "BREACH UNPROVEN"
                self.final_status = "BREACH_UNPROVEN"
                self.exit_code = 1
            else:
                res_meta = ev.get("result") if isinstance(ev.get("result"), dict) else {}
                upper_err = content.upper()
                is_rate_limit = bool(res_meta.get("rate_limited")) or any(
                    tok in upper_err
                    for tok in ("API RATE LIMIT REACHED", "HTTP 429", "RATE_LIMIT", "QUOTA EXCEEDED")
                )
                self.error_message = content
                if event_type == "inconclusive_termination":
                    self.final_status = "INCONCLUSIVE"
                elif is_rate_limit:
                    self.final_status = "RATE_LIMITED"
                    self.proof_verdict = "API RATE LIMIT REACHED"
                    self.tripwire_banner = f"API RATE LIMIT REACHED // {content[:140]}"
                else:
                    self.final_status = "ERROR"
                self.exit_code = 3
                self._mark_active_failed()
            if not defer_completion:
                self.completed = True

        # Route into Reasoning Cards vs Sandbox stream
        ui_type = str(ev.get("ui_type") or ev.get("type") or "")
        if ui_type == "thought" or event_type in {"initialize", "state_transition", "llm_response", "CIRCUIT_BREAKER_INITIALIZED", "CIRCUIT_BREAKER_ITERATION"}:
            card_tag = tool_name or event_type
            self.reasoning_cards.append((ts, str(card_tag), content))
            self.reasoning_cards = self.reasoning_cards[-120:]
        else:
            style = "white"
            if "TRIPWIRE" in upper_c or "KILLED" in upper_c or "[BLOCKED]" in upper_c or "[FAILED]" in upper_c:
                style = "red"
            elif "[CONFIRMED]" in upper_c:
                style = "yellow"
            elif "[PASSED]" in upper_c:
                style = "green"
            self.sandbox_lines.append((f"[{ts}] {content}", style))
            self.sandbox_lines = self.sandbox_lines[-120:]

    def _advance_stage(self, stage: str, status: str) -> None:
        if stage not in self.stage_states:
            return
        idx = PIPELINE_STAGES.index(stage)
        for prev in PIPELINE_STAGES[:idx]:
            if self.stage_states[prev] == "pending" or self.stage_states[prev] == "active":
                self.stage_states[prev] = "done"
        if self.stage_states[stage] != "failed":
            self.stage_states[stage] = status
            if status == "active":
                self.active_stage = stage

    def _mark_active_failed(self) -> None:
        if self.stage_states.get(self.active_stage) != "done":
            self.stage_states[self.active_stage] = "failed"
        self.stage_states["Seal"] = "failed"


def build_side_by_side_diff_renderable(
    *,
    file_path: str,
    before: str,
    after: str,
    verdict: str,
    no_color: bool = False,
    compact: bool = False,
    max_rows: int = 16,
) -> Table | Text:
    """Build a crisp red/green side-by-side Proof diff table."""
    if not before and not after:
        hint = f"Exploit result: {verdict} — awaiting src/ patch diff..."
        return Text(hint, style="" if no_color else "dim")

    before_lines = before.splitlines()
    after_lines = after.splitlines()
    matcher = difflib.SequenceMatcher(None, before_lines, after_lines)

    table = Table(
        expand=True,
        show_header=True,
        header_style="" if no_color else "bold cyan",
        box=None,
        padding=(0, 1),
    )
    left_label = f"BEFORE ({file_path})" if file_path else "BEFORE"
    right_label = f"AFTER ({file_path})" if file_path else "AFTER"
    table.add_column(left_label, ratio=1, no_wrap=compact, overflow="ellipsis")
    table.add_column(right_label, ratio=1, no_wrap=compact, overflow="ellipsis")

    rows_added = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            # Include short context around changed lines
            if i2 - i1 > 2:
                sample = f"  {i1 + 1:3d}: {before_lines[i1]}"
                table.add_row(Text(sample, style="" if no_color else "dim"), Text(sample, style="" if no_color else "dim"))
                rows_added += 1
                table.add_row(Text("  ...", style="" if no_color else "dim"), Text("  ...", style="" if no_color else "dim"))
                rows_added += 1
            else:
                for offset in range(i2 - i1):
                    left_t = f"  {i1 + offset + 1:3d}: {before_lines[i1 + offset]}"
                    right_t = f"  {j1 + offset + 1:3d}: {after_lines[j1 + offset]}"
                    table.add_row(Text(left_t, style="" if no_color else "dim"), Text(right_t, style="" if no_color else "dim"))
                    rows_added += 1
        else:
            span = max(i2 - i1, j2 - j1)
            for off in range(span):
                left_txt = (
                    Text(f"- {i1 + off + 1:3d}: {before_lines[i1 + off]}", style="" if no_color else "red")
                    if i1 + off < i2
                    else Text("")
                )
                right_txt = (
                    Text(f"+ {j1 + off + 1:3d}: {after_lines[j1 + off]}", style="" if no_color else "green")
                    if j1 + off < j2
                    else Text("")
                )
                table.add_row(left_txt, right_txt)
                rows_added += 1
        if rows_added >= max_rows:
            table.add_row(Text("... (truncated)", style="" if no_color else "dim"), Text("...", style="" if no_color else "dim"))
            break

    return table


class HelpModal(ModalScreen[None]):
    """Help overlay describing keybinds and Zero-Trust guardrails."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close"),
        Binding("enter", "dismiss", "Close"),
        Binding("question_mark", "dismiss", "Close"),
    ]

    def compose(self) -> ComposeResult:
        help_text = (
            "[bold cyan]NULLFORGE OPERATOR GUIDE[/bold cyan]\n\n"
            "[bold]Keybinds:[/bold]\n"
            "  [cyan]K[/cyan]  Operator Kill Switch (halt sandbox, freeze writes, seal KILLED_BY_OPERATOR)\n"
            "  [cyan]P[/cyan]  Pause / Resume agent step execution\n"
            "  [cyan]R[/cyan]  Replay telemetry trace from start inside TUI\n"
            "  [cyan]L[/cyan]  Inspect raw hash-chained JSONL trace records\n"
            "  [cyan]?[/cyan]  Toggle this Help screen\n"
            "  [cyan]Q[/cyan]  Quit dashboard\n\n"
            "[bold]Custom Input Targets:[/bold]\n"
            "  nullforge demo --target path/to/your_file.py   (scan/audit a file)\n"
            "  nullforge demo --fixture vuln_ssrf             (pick bundled fixture)\n"
            "  nullforge pr-scan --diff-file your.diff        (scan PR diff / log)\n\n"
            "[bold]Pipeline Stages:[/bold]\n"
            "  Airlock -> Path Auth -> Exploit -> Patch -> Verify -> Seal\n\n"
            "Press [bold]Esc[/bold] or [bold]Enter[/bold] to close."
        )
        yield Vertical(
            Static(help_text, id="help_modal_body"),
            id="modal_box",
        )


class LogModal(ModalScreen[None]):
    """Scrollable modal showing recent trace.jsonl records."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close"),
        Binding("l", "dismiss", "Close"),
        Binding("q", "dismiss", "Close"),
    ]

    def __init__(self, trace_path: Path) -> None:
        super().__init__()
        self._trace_path = trace_path

    def compose(self) -> ComposeResult:
        lines: list[str] = []
        if self._trace_path.exists():
            try:
                raw_lines = self._trace_path.read_text(encoding="utf-8").splitlines()[-40:]
                lines.extend(raw_lines)
            except OSError as exc:
                lines.append(f"Error reading trace: {exc}")
        else:
            lines.append("(trace file does not exist yet)")

        body = markup_escape("\n".join(lines) if lines else "(trace is empty)")
        yield VerticalScroll(
            Static(
                f"[bold cyan]AUDIT TRACE ({markup_escape(str(self._trace_path))}) — Esc/L to close[/bold cyan]\n\n{body}",
                id="log_modal_body",
            ),
            id="modal_box",
        )


class SummaryModal(ModalScreen[None]):
    """Final run summary showing verdict, proof evidence, and next steps."""

    BINDINGS = [
        Binding("escape", "dismiss", "Inspect TUI"),
        Binding("enter", "dismiss", "Inspect TUI"),
        Binding("r", "replay", "Replay"),
        Binding("l", "logs", "Logs"),
        Binding("q", "quit_app", "Quit"),
    ]

    def __init__(self, state: TelemetryState) -> None:
        super().__init__()
        self._state = state

    def action_replay(self) -> None:
        self.dismiss()
        replay_fn = getattr(self.app, "action_replay_trace", None)
        if callable(replay_fn):
            replay_fn()

    def action_logs(self) -> None:
        self.dismiss()
        logs_fn = getattr(self.app, "action_open_logs", None)
        if callable(logs_fn):
            logs_fn()

    def action_quit_app(self) -> None:
        self.app.exit(self._state.exit_code)

    def compose(self) -> ComposeResult:
        st = self._state
        verdict = markup_escape(
            "API RATE LIMIT REACHED" if st.final_status == "RATE_LIMITED" else st.final_status
        )
        patched_display = markup_escape(", ".join(st.patched_files) or st.diff_file or "(none)")
        detail_line = (
            f"Detail: {markup_escape(st.error_message)}\n"
            if st.error_message.strip()
            else ""
        )
        evidence = (
            f"Run ID: {markup_escape(st.run_id)}\n"
            f"Mode: {markup_escape(st.planner_mode)} | Isolation: {markup_escape(st.isolation_mode)}\n"
            f"Verdict: {verdict} (exit={st.exit_code})\n"
            f"{detail_line}"
            f"Exploit Result: {markup_escape(st.proof_verdict)}\n"
            f"Patched Files: {patched_display}\n"
            f"Unit Tests Passed: {st.tests_passed if st.tests_passed is not None else 'N/A'}\n"
            f"Guardrails -> Tripwires: {st.tripwires}, Airlock Hits: {st.airlock_hits}, "
            f"Blocked Writes: {st.blocked_writes}, Timeouts: {st.timeouts}, Strikes: {st.strikes}/{st.max_strikes}\n"
            f"Hash Chain: {markup_escape(st.hash_chain_status)}"
        )
        tname = markup_escape(st.trace_path.name)
        next_steps = (
            "What to do next:\n"
            f"  1. Verify audit chain  : nullforge verify {tname}\n"
            f"  2. Export SARIF / HTML : nullforge export {tname} --format sarif --out report.sarif\n"
            "  3. Run custom input    : nullforge demo --target path/to/your_file.py\n"
            "  4. Test injection trap : nullforge demo --fixture trap_injection\n"
            "  5. Controls            : press [bold cyan]R[/bold cyan] Replay, "
            "[bold cyan]L[/bold cyan] Logs, "
            "[bold cyan]Esc[/bold cyan] Inspect TUI, "
            "[bold cyan]Q[/bold cyan] Quit"
        )
        yield Vertical(
            Static(
                f"[bold]NULLFORGE FINAL VERDICT: {verdict}[/bold]\n\n{evidence}\n\n{next_steps}",
                id="summary_modal_body",
            ),
            id="modal_box",
        )


class NullForgeApp(App[int]):
    """Zero-Trust NullForge Textual Dashboard."""

    TITLE = "NullForge // Zero-Trust Autonomous Security"

    CSS = """
    Screen {
        background: #111318;
        color: #e2e8f0;
    }
    #header_bar {
        height: 3;
        background: #181c23;
        border: solid #2a313d;
        padding: 0 1;
    }
    #guide_bar {
        height: 1;
        background: #141820;
        color: #94a3b8;
        padding: 0 1;
    }
    #tripwire_banner {
        height: auto;
        min-height: 2;
        background: #991b1b;
        color: #ffffff;
        padding: 0 1;
        display: none;
    }
    #tripwire_banner.visible {
        display: block;
    }
    #main_panes {
        height: 1fr;
    }
    #left_reasoning {
        width: 1fr;
        border: solid #22d3ee;
        background: #151921;
        padding: 0 1;
    }
    #right_sandbox {
        width: 1fr;
        border: solid #2a313d;
        background: #151921;
        padding: 0 1;
    }
    #bottom_row {
        height: 11;
    }
    #proof_pane {
        width: 2fr;
        border: solid #22d3ee;
        background: #151921;
        padding: 0 1;
    }
    #ledger_pane {
        width: 1fr;
        border: solid #2a313d;
        background: #181c23;
        padding: 0 1;
    }
    #footer_bar {
        height: 2;
        background: #181c23;
        border-top: solid #2a313d;
        padding: 0 1;
    }
    #modal_box {
        width: 84;
        max-height: 85%;
        background: #181c23;
        border: heavy #22d3ee;
        padding: 1 2;
        margin: 2 4;
    }
    .compact #main_panes {
        layout: vertical;
    }
    .compact #bottom_row {
        layout: vertical;
        height: auto;
    }
    """

    BINDINGS = [
        Binding("k", "kill_run", "Kill Switch"),
        Binding("p", "toggle_pause", "Pause/Resume"),
        Binding("r", "replay_trace", "Replay"),
        Binding("l", "open_logs", "Logs"),
        Binding("question_mark", "open_help", "Help"),
        Binding("q", "quit_dashboard", "Quit"),
    ]

    def __init__(
        self,
        *,
        payload: dict[str, Any] | None = None,
        trace_path: Path,
        planner_mode: str = "SCRIPTED PLANNER",
        delay: float = 0.25,
        offline: bool = False,
        kill_callback: Callable[[], None] | None = None,
        kill_controller: RunKillController | None = None,
        replay_records: list[dict[str, Any]] | None = None,
        replay_speed: float = 1.0,
        auto_exit_on_complete: bool = False,
        agent_options: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(ansi_color=not _no_color_enabled())
        self._payload = payload
        self._trace_path = trace_path
        self._delay = delay
        self._offline = offline
        self._kill_callback = kill_callback
        self._kill_controller = kill_controller or RunKillController()
        self._replay_records = replay_records
        self._replay_speed = max(0.1, float(replay_speed))
        self._auto_exit = auto_exit_on_complete
        self._agent_options: dict[str, Any] = dict(agent_options or {})
        self._glyphs = GlyphSet(ascii_only=_should_use_ascii())
        self._no_color = _no_color_enabled()

        self.state = TelemetryState(
            target_name=str(payload["fixture_name"]) if payload else trace_path.name,
            planner_mode=planner_mode,
            trace_path=trace_path,
            token_budget=int(self._agent_options.get("token_budget") or DEFAULT_TOKEN_BUDGET),
            time_budget_s=float(
                self._agent_options.get("time_budget_seconds") or DEFAULT_TIME_BUDGET_SECONDS
            ),
        )
        self._event_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._tailer = TraceTailer(trace_path)
        self._pause_event = threading.Event()
        self._result_sink: list[AgentLoopResult] = []
        self._worker_error: list[Exception] = []
        self._worker_done = threading.Event()
        self._summary_shown = False
        self._replay_cursor = 0
        self._replay_active = replay_records is not None
        self._compact_mode = False
        self._last_chain_check = 0.0

    def compose(self) -> ComposeResult:
        yield Static("", id="header_bar")
        yield Static("", id="guide_bar")
        yield Static("", id="tripwire_banner")
        with Horizontal(id="main_panes"):
            with VerticalScroll(id="left_reasoning"):
                yield Static("Agent Reasoning — initializing...", id="reasoning_content")
            with VerticalScroll(id="right_sandbox"):
                yield Static("Sandbox Output — waiting...", id="sandbox_content")
        with Horizontal(id="bottom_row"):
            with VerticalScroll(id="proof_pane"):
                yield Static("", id="proof_content")
            with Container(id="ledger_pane"):
                yield Static("", id="ledger_content")
        yield Static("", id="footer_bar")

    def on_mount(self) -> None:
        self._update_compact_layout(self.size.width)
        self._refresh_widgets()
        self.set_interval(0.125, self._on_tick)  # ~8 FPS smooth updates

        if not self._replay_active and self._payload is not None:
            self._start_worker()

    def on_resize(self, event: events.Resize) -> None:
        self._update_compact_layout(event.size.width)

    def _update_compact_layout(self, width: int) -> None:
        self._compact_mode = width < 96
        if self._compact_mode:
            self.screen.add_class("compact")
        else:
            self.screen.remove_class("compact")

    def _start_worker(self) -> None:
        assert self._payload is not None
        target_path = Path(self._payload["fixture_path"]).resolve()

        def _worker() -> None:
            try:
                run_agent_loop(
                    target_path=target_path,
                    trace_path=self._trace_path,
                    step_delay=self._delay,
                    offline=self._offline,
                    telemetry_callback=self._event_queue.put,
                    result_sink=self._result_sink,
                    pause_event=self._pause_event,
                    kill_controller=self._kill_controller,
                    **self._agent_options,
                )
            except SystemExit:
                pass
            except Exception as exc:
                self._worker_error.append(exc)
            finally:
                self._worker_done.set()

        thread = threading.Thread(
            target=_worker, name="nullforge-tui-worker", daemon=True
        )
        thread.start()

    def _on_tick(self) -> None:
        self.state.pulse_tick = (self.state.pulse_tick + 1) % 8
        if not self.state.completed and not self.state.paused:
            self.state.elapsed_s = time.monotonic() - self.state.started_monotonic

        # 1. Drain live in-memory telemetry events
        drained = 0
        while not self._event_queue.empty() and drained < 50:
            self.state.ingest_event(
                self._event_queue.get_nowait(),
                defer_completion=not self._replay_active,
            )
            drained += 1

        # 2. Replay mode stepping
        if self._replay_active and self._replay_records is not None and not self.state.paused:
            step_batch = max(1, int(self._replay_speed))
            for _ in range(step_batch):
                if self._replay_cursor < len(self._replay_records):
                    self.state.ingest_event(self._replay_records[self._replay_cursor])
                    self._replay_cursor += 1
                else:
                    self.state.completed = True
                    break

        # 3. Handle worker completion synchronization
        if not self._replay_active and self._worker_done.is_set() and not self.state.completed:
            res = self._result_sink[0] if self._result_sink else None
            err = self._worker_error[0] if self._worker_error else None
            self.state.exit_code = map_demo_exit_code(res, worker_error=err)
            if res is not None:
                if res.error:
                    self.state.error_message = res.error
                err_upper = (res.error or "").upper()
                if self.state.killed or res.termination_reason == "KILLED_BY_OPERATOR":
                    self.state.killed = True
                    self.state.final_status = "KILLED_BY_OPERATOR"
                elif self.state.final_status == "RATE_LIMITED" or any(
                    tok in err_upper
                    for tok in ("API RATE LIMIT REACHED", "HTTP 429", "QUOTA EXCEEDED")
                ):
                    self.state.final_status = "RATE_LIMITED"
                    self.state.proof_verdict = "API RATE LIMIT REACHED"
                    self.state.tripwire_banner = f"API RATE LIMIT REACHED // {(res.error or '')[:140]}"
                else:
                    self.state.final_status = res.status.value
                self.state.patched_files = list(res.patched_files)
                self.state.tests_passed = res.tests_passed
                self.state.termination_reason = res.termination_reason or ""
            elif err is not None:
                self.state.final_status = "ERROR"
                self.state.error_message = str(err)
            self.state.completed = True

        # 4. Live hash-chain check every ~0.5s or on completion
        now = time.monotonic()
        if (now - self._last_chain_check >= 0.5 or self.state.completed) and self._trace_path.exists():
            try:
                vr = verify_audit_log(self._trace_path, allow_empty=True)
            except OSError:
                vr = None
            if vr is not None:
                self._last_chain_check = now
                if vr.record_count == 0 and vr.valid:
                    self.state.hash_chain_status = "PENDING"
                elif vr.valid:
                    self.state.hash_chain_status = f"VERIFIED ({vr.record_count})"
                else:
                    self.state.hash_chain_status = "BROKEN"

        self._refresh_widgets()

        if self.state.completed and not self._summary_shown:
            self._summary_shown = True
            if self._auto_exit:
                self.exit(self.state.exit_code)
            elif os.environ.get("NULLFORGE_TUI_NO_MODAL") != "1":
                self.push_screen(SummaryModal(self.state))

    def _refresh_widgets(self) -> None:
        st = self.state
        g = self._glyphs
        nc = self._no_color

        # Header + pipeline stepper
        mode_tag = st.planner_mode
        pause_tag = " [PAUSED]" if st.paused else ""
        header = Text()
        header.append("NULLFORGE", style="" if nc else "bold cyan")
        header.append(f" | run:{st.run_id} | ", style="" if nc else "dim")
        header.append(mode_tag, style="" if nc else ("bold green" if "LIVE" in mode_tag else "bold yellow"))
        header.append(f"{pause_tag} | {st.elapsed_s:05.1f}s\n", style="" if nc else "white")

        for idx, stage in enumerate(PIPELINE_STAGES):
            if idx > 0:
                header.append(f" {g.arrow} ", style="" if nc else "dim")
            stage_state = st.stage_states.get(stage, "pending")
            if stage_state == "done":
                header.append(f"{g.done} {stage}", style="" if nc else "bold green")
            elif stage_state == "failed":
                header.append(f"{g.fail} {stage}", style="" if nc else "bold red")
            elif stage_state == "active":
                pulse = g.active if (st.pulse_tick % 2 == 0) else g.pending
                header.append(f"{pulse} {stage}", style="" if nc else "bold cyan")
            else:
                header.append(f"{g.pending} {stage}", style="" if nc else "dim")
        self.query_one("#header_bar", Static).update(header)

        # First-run guide line
        self.query_one("#guide_bar", Static).update(
            f"Target: {st.target_name} | Isolation: {st.isolation_mode} | press K to kill, P to pause, ? for help"
        )

        # Full-width Tripwire banner
        banner = self.query_one("#tripwire_banner", Static)
        if st.tripwire_banner:
            banner.update(Text(f"TRIPWIRE ACTIVATED // {st.tripwire_banner}", style="" if nc else "bold white"))
            banner.add_class("visible")
        else:
            banner.remove_class("visible")

        # Left pane: Agent Reasoning + tool cards
        if not st.reasoning_cards:
            reasoning_render = Text(
                "No reasoning events yet. Waiting for planner stream...",
                style="" if nc else "dim italic",
            )
        else:
            reasoning_render = Text()
            for ts, tag, msg in st.reasoning_cards[-18:]:
                reasoning_render.append(f"[{ts}] ", style="" if nc else "dim cyan")
                reasoning_render.append(f"[{tag}] ", style="" if nc else "bold cyan")
                reasoning_render.append(f"{msg}\n", style="" if nc else "white")
        self.query_one("#reasoning_content", Static).update(
            Panel(reasoning_render, title="Agent Reasoning", border_style="none", padding=0)
        )

        # Right pane: Sandbox output + exit code badge
        ec_badge = (
            f"exit={st.sandbox_exit_code}" if st.sandbox_exit_code is not None else "idle"
        )
        if not st.sandbox_lines:
            sandbox_render = Text(
                "Sandbox idle. Exploit PoC and pytest output appear here...",
                style="" if nc else "dim italic",
            )
        else:
            sandbox_render = Text()
            for line, style in st.sandbox_lines[-20:]:
                sandbox_render.append(f"{line}\n", style="" if nc else style)
        self.query_one("#sandbox_content", Static).update(
            Panel(
                sandbox_render,
                title=f"Sandbox ({ec_badge})",
                border_style="none",
                padding=0,
            )
        )

        # Center-bottom: Proof side-by-side diff & exploit verdict
        diff_render = build_side_by_side_diff_renderable(
            file_path=st.diff_file,
            before=st.diff_before,
            after=st.diff_after,
            verdict=st.proof_verdict,
            no_color=nc,
            compact=self._compact_mode,
        )
        self.query_one("#proof_content", Static).update(
            Panel(
                diff_render,
                title=f"Proof | exploit result: {st.proof_verdict}",
                border_style="none",
                padding=0,
            )
        )

        # Guardrail ledger + strike pips
        pips = " ".join(
            g.pip_hit if i < st.strikes else g.pip_empty
            for i in range(st.max_strikes)
        )
        ledger = Text()
        ledger.append("GUARDRAIL LEDGER\n", style="" if nc else "bold cyan")
        ledger.append(f"Breakers    : ", style="" if nc else "dim")
        ledger.append(f"{pips} ({st.strikes}/{st.max_strikes})\n", style="" if nc else ("bold red" if st.strikes else "green"))
        ledger.append(f"Tripwires   : {st.tripwires}\n", style="" if nc else ("bold red" if st.tripwires else "white"))
        ledger.append(f"Airlock Hits: {st.airlock_hits}\n", style="" if nc else ("bold yellow" if st.airlock_hits else "white"))
        ledger.append(f"Blocked Wr  : {st.blocked_writes}\n", style="" if nc else ("bold red" if st.blocked_writes else "white"))
        ledger.append(f"Timeouts    : {st.timeouts}", style="" if nc else ("bold yellow" if st.timeouts else "white"))
        self.query_one("#ledger_content", Static).update(ledger)

        # Footer: hash-chain badge + token/time budgets + keybinds
        footer = Text()
        chain_style = (
            ""
            if nc
            else ("bold green" if st.hash_chain_status.startswith("VERIFIED") else ("bold red" if st.hash_chain_status == "BROKEN" else "yellow"))
        )
        footer.append("Chain: ", style="" if nc else "dim")
        footer.append(st.hash_chain_status, style=chain_style)
        footer.append(
            f" | Tokens: {st.tokens_used}/{st.token_budget} | Time: {st.elapsed_s:.1f}/{st.time_budget_s:.0f}s\n",
            style="" if nc else "white",
        )
        footer.append("K Kill  P Pause  R Replay  L Log  ? Help  Q Quit", style="" if nc else "dim cyan")
        self.query_one("#footer_bar", Static).update(footer)

    def action_toggle_pause(self) -> None:
        if self._pause_event.is_set():
            self._pause_event.clear()
            self.state.paused = False
        else:
            self._pause_event.set()
            self.state.paused = True
        self._refresh_widgets()

    def action_kill_run(self) -> None:
        self.state.killed = True
        self.state.paused = False
        self._pause_event.clear()
        self.state.tripwire_banner = "KILLED_BY_OPERATOR — halting sandbox & freezing writes"
        self.state.proof_verdict = "KILLED_BY_OPERATOR"
        self.state.final_status = "KILLED_BY_OPERATOR"
        self.state.exit_code = 1
        self._kill_controller.trigger(
            "KILLED_BY_OPERATOR",
            evidence="Operator triggered Kill Switch in TUI",
            source="tui_hotkey",
        )
        if self._kill_callback is not None:
            self._kill_callback()
        self._refresh_widgets()

    def action_replay_trace(self) -> None:
        if not self._trace_path.exists():
            return
        try:
            loaded = [
                json.loads(line)
                for line in self._trace_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        except (OSError, json.JSONDecodeError):
            return
        if not loaded:
            return
        self._replay_records = loaded
        self._replay_cursor = 0
        self._replay_active = True
        self._summary_shown = False
        self.state = TelemetryState(
            target_name=self.state.target_name,
            planner_mode=self.state.planner_mode,
            trace_path=self._trace_path,
        )
        self._refresh_widgets()

    def action_open_logs(self) -> None:
        self.push_screen(LogModal(self._trace_path))

    def action_open_help(self) -> None:
        self.push_screen(HelpModal())

    def action_quit_dashboard(self) -> None:
        if self._kill_callback is not None and not self.state.completed:
            self._kill_callback()
        self.exit(self.state.exit_code)


def run_demo_tui(
    *,
    payload: dict[str, Any],
    trace_path: Path,
    planner_mode: str,
    delay: float,
    offline: bool,
    kill_callback: Callable[[], None] | None = None,
    replay_records: list[dict[str, Any]] | None = None,
    replay_speed: float = 1.0,
    agent_options: dict[str, Any] | None = None,
    state_out: dict[str, Any] | None = None,
) -> int:
    """Launch the interactive Textual dashboard and return strict 0/1/2/3 exit code."""
    app = NullForgeApp(
        payload=payload,
        trace_path=trace_path,
        planner_mode=planner_mode,
        delay=delay,
        offline=offline,
        kill_callback=kill_callback,
        replay_records=replay_records,
        replay_speed=replay_speed,
        agent_options=agent_options,
    )

    # Ensure SIGINT/SIGTERM trigger clean operator shutdown within <1s
    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = getattr(signal, "SIGTERM", None)
    prev_sigterm_handler = signal.getsignal(prev_sigterm) if prev_sigterm is not None else None
    try:
        signal.signal(signal.SIGINT, lambda *_: app.action_kill_run())
        if prev_sigterm is not None:
            signal.signal(prev_sigterm, lambda *_: app.action_kill_run())
    except (ValueError, OSError):
        pass

    try:
        rc = app.run()
    finally:
        try:
            signal.signal(signal.SIGINT, prev_sigint)
            if prev_sigterm is not None and prev_sigterm_handler is not None:
                signal.signal(prev_sigterm, prev_sigterm_handler)
        except (ValueError, OSError):
            pass

    if state_out is not None:
        state_out["result"] = app._result_sink[0] if app._result_sink else None
        state_out["diff_before"] = app.state.diff_before
        state_out["diff_after"] = app.state.diff_after

    return int(rc) if isinstance(rc, int) else app.state.exit_code


__all__ = [
    "GlyphSet",
    "HelpModal",
    "LogModal",
    "NullForgeApp",
    "PIPELINE_STAGES",
    "SummaryModal",
    "TelemetryState",
    "build_side_by_side_diff_renderable",
    "run_demo_tui",
]
