"""Unified CLI wrapper delegating cleanly to ``nullforge.cli``."""

from __future__ import annotations

from nullforge.cli import (
    DEFAULT_FIXTURES_DIR,
    DEFAULT_TRACE_PATH,
    IGNORED_DIR_NAMES,
    IGNORED_FILE_SUFFIXES,
    PROJECT_ROOT,
    FixtureValidationError,
    TargetValidationError,
    app,
    build_execution_payload,
    build_target_execution_payload,
    demo_command,
    list_available_fixtures,
    main,
    map_demo_exit_code,
    run_command,
    stderr_console,
    stdout_console,
    validate_fixture,
    validate_target_file,
)

__all__ = [
    "DEFAULT_FIXTURES_DIR",
    "DEFAULT_TRACE_PATH",
    "FixtureValidationError",
    "IGNORED_DIR_NAMES",
    "IGNORED_FILE_SUFFIXES",
    "PROJECT_ROOT",
    "TargetValidationError",
    "app",
    "build_execution_payload",
    "build_target_execution_payload",
    "demo_command",
    "list_available_fixtures",
    "main",
    "map_demo_exit_code",
    "run_command",
    "stderr_console",
    "stdout_console",
    "validate_fixture",
    "validate_target_file",
]

if __name__ == "__main__":
    main()
