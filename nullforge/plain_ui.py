"""Real-time split-screen Rich telemetry dashboard and JSONL trace tailer for NullForge."""

from __future__ import annotations

import argparse
import json
import os
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from rich import box
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

DEFAULT_TRACE_PATH: Final[Path] = Path.cwd() / "trace.jsonl"
DEFAULT_POLL_INTERVAL: Final[float] = 0.2
DEFAULT_REFRESH_RATE: Final[float] = 8.0
MAX_EVENT_HISTORY: Final[int] = 500


@dataclass(frozen=True)
class TraceEvent:
    """Single telemetry entry read from ``trace.jsonl``."""

    timestamp: str
    event_type: str
    content: str


@dataclass(frozen=True)
class TailPollResult:
    """Outcome of a single non-blocking poll of the trace file."""

    events: list[TraceEvent]
    file_exists: bool
    truncated: bool
    parse_errors: int


class TraceTailer:
    """Non-blocking, truncation-resilient tailer for JSONL trace files."""

    def __init__(self, path: Path) -> None:
        self.path: Path = path
        self._offset: int = 0
        self._inode: int | None = None
        self._file_seen: bool = False
        self._partial_bytes: bytes = b""

    def reset(self) -> None:
        """Reset internal read cursors to start from byte zero."""
        self._offset = 0
        self._inode = None
        self._partial_bytes = b""

    def poll(self) -> TailPollResult:
        """Read any newly appended complete JSONL records without blocking."""
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            was_seen = self._file_seen or self._offset > 0 or bool(self._partial_bytes)
            self.reset()
            self._file_seen = False
            return TailPollResult(
                events=[],
                file_exists=False,
                truncated=was_seen,
                parse_errors=0,
            )
        except OSError:
            return TailPollResult(
                events=[],
                file_exists=self._file_seen,
                truncated=False,
                parse_errors=0,
            )

        truncated = False
        file_size = stat.st_size
        inode = getattr(stat, "st_ino", 0)

        if file_size < self._offset or (
            self._inode is not None and inode not in (0, self._inode)
        ):
            self.reset()
            truncated = True

        self._inode = inode
        self._file_seen = True

        if file_size <= self._offset:
            return TailPollResult(
                events=[],
                file_exists=True,
                truncated=truncated,
                parse_errors=0,
            )

        try:
            with self.path.open("rb") as handle:
                handle.seek(self._offset)
                chunk = handle.read()
        except OSError:
            return TailPollResult(
                events=[],
                file_exists=True,
                truncated=truncated,
                parse_errors=0,
            )

        if not chunk:
            return TailPollResult(
                events=[],
                file_exists=True,
                truncated=truncated,
                parse_errors=0,
            )

        self._offset += len(chunk)
        buffer = self._partial_bytes + chunk
        raw_lines = buffer.split(b"\n")
        self._partial_bytes = raw_lines.pop()

        events: list[TraceEvent] = []
        parse_errors = 0

        for raw_line in raw_lines:
            line_text = raw_line.rstrip(b"\r").decode("utf-8", errors="replace").strip()
            if not line_text:
                continue

            event = self._parse_line(line_text)
            if event is None:
                parse_errors += 1
            else:
                events.append(event)

        return TailPollResult(
            events=events,
            file_exists=True,
            truncated=truncated,
            parse_errors=parse_errors,
        )

    @staticmethod
    def _parse_line(line_text: str) -> TraceEvent | None:
        """Parse a single JSONL line into a ``TraceEvent`` if valid."""
        try:
            payload = json.loads(line_text)
        except json.JSONDecodeError:
            return None

        if not isinstance(payload, dict):
            return None

        event_type = payload.get("type")
        content = payload.get("content")
        if not isinstance(event_type, str) or content is None:
            return None

        timestamp_raw = payload.get("timestamp", "")
        timestamp = str(timestamp_raw).strip() if timestamp_raw is not None else ""

        return TraceEvent(
            timestamp=timestamp,
            event_type=event_type.strip(),
            content=str(content),
        )


def _should_use_ascii_box(console: Console) -> bool:
    """Return True when Rich panels should use ASCII box borders."""
    ascii_env = os.environ.get("NULLFORGE_ASCII", "").strip().lower()
    return ascii_env in {"1", "true", "yes"} or bool(
        getattr(console, "legacy_windows", False)
    )


def _format_timestamp(raw_ts: str) -> str:
    """Format an ISO-8601 timestamp concisely for terminal display."""
    if not raw_ts:
        return "--:--:--"
    if "T" in raw_ts:
        time_part = raw_ts.split("T", maxsplit=1)[1]
        return time_part.rstrip("Z")[:8]
    return raw_ts[:19]


def _style_execution_content(content: str) -> str:
    """Choose a Rich style tag based on execution outcome markers."""
    upper = content.upper()
    if "TRIPWIRE ACTIVATED" in upper or "KILLED_BY_OPERATOR" in upper:
        return "bold white on red"
    if any(token in upper for token in ("[FAILED]", "[ERROR]", "TRACEBACK", "EXCEPTION", "[BLOCKED]", "[TRIPPED]")):
        return "bold red"
    if any(token in upper for token in ("[SUCCESS]", "[PASSED]", "[CONFIRMED]", "[EXPLOITED]")):
        return "bold green"
    if any(token in upper for token in ("[WARN]", "[TRIPWIRE]", "[CIRCUIT_BREAKER]")):
        return "bold yellow"
    return "white"


@dataclass
class NullForgeDashboard:
    """Stateful dual-pane Rich telemetry renderer backed by ``TraceTailer``."""

    trace_path: Path
    max_history: int = MAX_EVENT_HISTORY
    thoughts: deque[TraceEvent] = field(init=False)
    executions: deque[TraceEvent] = field(init=False)
    other_events: int = 0
    parse_errors: int = 0
    reset_count: int = 0
    tripwire_active: bool = False
    file_exists: bool = False
    last_event_timestamp: str = "--:--:--"
    status_note: str = "Initializing stream..."

    def __post_init__(self) -> None:
        self.thoughts = deque(maxlen=self.max_history)
        self.executions = deque(maxlen=self.max_history)

    def apply_poll(self, result: TailPollResult) -> None:
        """Update dashboard buffers and counters from a tailer poll result."""
        self.file_exists = result.file_exists

        if result.truncated:
            self.thoughts.clear()
            self.executions.clear()
            self.other_events = 0
            self.parse_errors = 0
            self.tripwire_active = False
            self.reset_count += 1
            self.last_event_timestamp = "--:--:--"
            self.status_note = (
                "Trace file missing - waiting..."
                if not result.file_exists
                else "Trace reset detected - reloaded stream"
            )
        elif not result.file_exists:
            self.status_note = f"Waiting for {self.trace_path.name}..."
        elif result.events:
            self.status_note = "Streaming live telemetry"
        elif not self.thoughts and not self.executions:
            self.status_note = f"Watching {self.trace_path.name} (awaiting events)"

        self.parse_errors += result.parse_errors

        for event in result.events:
            if event.timestamp:
                self.last_event_timestamp = _format_timestamp(event.timestamp)

            if event.event_type == "thought":
                self.thoughts.append(event)
            elif event.event_type == "execution":
                self.executions.append(event)
                if "TRIPWIRE ACTIVATED" in event.content.upper():
                    self.tripwire_active = True
                    self.status_note = "TRIPWIRE ACTIVATED - Vault blocked execution!"
            else:
                self.other_events += 1

    def render(self, console: Console) -> Layout:
        """Build the split-screen Rich ``Layout`` sized to the current terminal."""
        width = max(40, console.size.width)
        height = max(14, console.size.height)
        panel_width = max(20, (width // 2) - 4)
        panel_height = max(4, height - 8)
        panel_box = box.ASCII if _should_use_ascii_box(console) else box.ROUNDED

        layout = Layout(name="root")
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body", ratio=1),
            Layout(name="footer", size=3),
        )
        layout["body"].split_row(
            Layout(name="reasoning", ratio=1),
            Layout(name="execution", ratio=1),
        )

        layout["header"].update(self._build_header(panel_box=panel_box))
        layout["reasoning"].update(
            self._build_event_panel(
                title="Agent Reasoning",
                events=self.thoughts,
                border_style="cyan",
                empty_message="No reasoning telemetry yet. Waiting for 'thought' events...",
                is_execution=False,
                console=console,
                inner_width=panel_width,
                inner_height=panel_height,
                panel_box=panel_box,
            )
        )
        layout["execution"].update(
            self._build_event_panel(
                title="Sandbox Execution" + (" [TRIPWIRE ACTIVATED]" if self.tripwire_active else ""),
                events=self.executions,
                border_style="bold red" if self.tripwire_active else "cyan",
                empty_message="No sandbox telemetry yet. Waiting for 'execution' events...",
                is_execution=True,
                console=console,
                inner_width=panel_width,
                inner_height=panel_height,
                panel_box=panel_box,
            )
        )
        layout["footer"].update(self._build_footer(panel_box=panel_box))
        return layout

    def _build_header(self, *, panel_box: box.Box = box.ROUNDED) -> Panel:
        """Render the top status bar."""
        grid = Table.grid(expand=True)
        grid.add_column(justify="left", ratio=2, no_wrap=True, overflow="ellipsis")
        grid.add_column(justify="right", ratio=1, no_wrap=True, overflow="ellipsis")

        title = Text("NULLFORGE // AUTONOMOUS RED-TEAM TELEMETRY", style="bold white")
        if self.tripwire_active:
            badge = Text(" TRIPWIRE ACTIVATED ", style="bold white on red")
            badge.append(" ")
        elif self.file_exists:
            badge = Text("LIVE ", style="bold green")
        else:
            badge = Text("WAITING ", style="bold yellow")
        badge.append(f"| {self.trace_path}", style="dim white")

        grid.add_row(title, badge)
        return Panel(
            grid,
            box=panel_box,
            style="bold red" if self.tripwire_active else "cyan",
        )

    def _build_footer(self, *, panel_box: box.Box = box.ROUNDED) -> Panel:
        """Render bottom counters and controls without wrapping on 80-col terminals."""
        grid = Table.grid(expand=True)
        grid.add_column(justify="left", ratio=1, no_wrap=True, overflow="ellipsis")
        grid.add_column(justify="right", no_wrap=True, overflow="ellipsis")

        stats = Text()
        stats.append("Status: ", style="dim")
        stats.append(
            self.status_note,
            style="bold red" if self.tripwire_active else "white",
        )
        stats.append(" | Thoughts: ", style="dim")
        stats.append(str(len(self.thoughts)), style="bold cyan")
        stats.append(" | Exec: ", style="dim")
        stats.append(str(len(self.executions)), style="bold cyan")
        stats.append(" | Last: ", style="dim")
        stats.append(self.last_event_timestamp, style="white")
        if self.reset_count > 0:
            stats.append(f" | Resets: {self.reset_count}", style="yellow")
        if self.parse_errors > 0:
            stats.append(f" | Skipped: {self.parse_errors}", style="red")

        hint = Text("  Ctrl+C to exit", style="dim")
        grid.add_row(stats, hint)
        return Panel(
            grid,
            box=panel_box,
            style="red" if self.tripwire_active else "dim cyan",
        )

    @staticmethod
    def _build_event_panel(
        title: str,
        events: Sequence[TraceEvent],
        border_style: str,
        empty_message: str,
        is_execution: bool,
        console: Console,
        inner_width: int,
        inner_height: int,
        *,
        panel_box: box.Box = box.ROUNDED,
    ) -> Panel:
        """Render the newest events that fit inside the visible panel height."""
        if not events:
            body = Group(Text(empty_message, style="dim italic"))
            return Panel(
                body,
                title=title,
                subtitle="0 events",
                border_style=border_style,
                box=panel_box,
            )

        selected_lines: list[Text] = []
        used_lines = 0

        for event in reversed(events):
            entry = Text()
            ts_label = f"[{_format_timestamp(event.timestamp)}] "
            entry.append(ts_label, style="dim cyan")
            content_style = (
                _style_execution_content(event.content) if is_execution else "white"
            )
            entry.append(event.content, style=content_style)

            wrapped = entry.wrap(console, inner_width)
            wrapped_lines = list(wrapped)
            line_cost = max(1, len(wrapped_lines))

            if selected_lines and used_lines + line_cost > inner_height:
                break

            if line_cost > inner_height and not selected_lines:
                selected_lines.extend(reversed(wrapped_lines[-inner_height:]))
                used_lines = inner_height
                break

            selected_lines.extend(reversed(wrapped_lines))
            used_lines += line_cost
            if used_lines >= inner_height:
                break

        visible_lines = list(reversed(selected_lines))
        return Panel(
            Group(*visible_lines),
            title=title,
            subtitle=f"{len(events)} events",
            border_style=border_style,
            box=panel_box,
        )


def run_dashboard(
    trace_path: Path = DEFAULT_TRACE_PATH,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    refresh_per_second: float = DEFAULT_REFRESH_RATE,
    screen: bool = True,
    max_cycles: int | None = None,
    console: Console | None = None,
) -> int:
    """Run the live split-screen dashboard loop until interrupted or complete."""
    active_console = console or Console()
    tailer = TraceTailer(trace_path)
    dashboard = NullForgeDashboard(trace_path=trace_path)

    cycles = 0
    try:
        with Live(
            dashboard.render(active_console),
            console=active_console,
            refresh_per_second=refresh_per_second,
            screen=screen,
        ) as live:
            while max_cycles is None or cycles < max_cycles:
                poll_result = tailer.poll()
                dashboard.apply_poll(poll_result)
                live.update(dashboard.render(active_console))
                cycles += 1
                if max_cycles is not None and cycles >= max_cycles:
                    break
                time.sleep(poll_interval)
    except KeyboardInterrupt:
        return 0

    return 0


def _build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for standalone UI execution."""
    parser = argparse.ArgumentParser(
        description="NullForge Real-Time Telemetry Dashboard",
    )
    parser.add_argument(
        "--trace",
        type=Path,
        default=DEFAULT_TRACE_PATH,
        help=f"Path to trace.jsonl log contract (default: {DEFAULT_TRACE_PATH.name})",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL,
        help="File polling interval in seconds (default: 0.2)",
    )
    parser.add_argument(
        "--refresh-rate",
        type=float,
        default=DEFAULT_REFRESH_RATE,
        help="Rich UI refreshes per second (default: 8.0)",
    )
    parser.add_argument(
        "--no-alt-screen",
        action="store_true",
        help="Disable alternate screen buffer when rendering Live UI.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for launching the NullForge telemetry UI."""
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.poll_interval <= 0:
        parser.error("--poll-interval must be greater than 0")
    if args.refresh_rate <= 0:
        parser.error("--refresh-rate must be greater than 0")

    trace_path = Path(os.fspath(args.trace)).expanduser()
    return run_dashboard(
        trace_path=trace_path,
        poll_interval=args.poll_interval,
        refresh_per_second=args.refresh_rate,
        screen=not args.no_alt_screen,
    )
