"""Standalone Rich split-screen telemetry UI wrapper (separate-terminal fallback)."""

from __future__ import annotations

from nullforge.plain_ui import (
    DEFAULT_POLL_INTERVAL,
    DEFAULT_REFRESH_RATE,
    DEFAULT_TRACE_PATH,
    MAX_EVENT_HISTORY,
    NullForgeDashboard,
    TailPollResult,
    TraceEvent,
    TraceTailer,
    _build_arg_parser,
    _format_timestamp,
    _style_execution_content,
    main,
    run_dashboard,
)

__all__ = [
    "DEFAULT_POLL_INTERVAL",
    "DEFAULT_REFRESH_RATE",
    "DEFAULT_TRACE_PATH",
    "MAX_EVENT_HISTORY",
    "NullForgeDashboard",
    "TailPollResult",
    "TraceEvent",
    "TraceTailer",
    "_build_arg_parser",
    "_format_timestamp",
    "_style_execution_content",
    "main",
    "run_dashboard",
]

if __name__ == "__main__":
    raise SystemExit(main())
