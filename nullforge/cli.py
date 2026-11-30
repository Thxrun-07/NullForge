"""Unified CLI entry point for NullForge Zero-Trust Autonomous Security Remediation."""

from __future__ import annotations

import importlib.metadata
import json
import math
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any, Final

import typer
from rich.console import Console
from rich.live import Live
from rich.markup import escape as markup_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from nullforge.agent.adapters import ALLOWED_TERMINATION_REASONS
from nullforge.agent.agent_loop import (
    AgentLoopResult,
    RemediationStatus,
    run_agent_loop,
)
from nullforge.agent.kill_switch import (
    RunKillController,
    list_active_runs,
    trigger_kill_by_run_id,
)
from nullforge.agent.llm_client import (
    LLMConfig,
    OpenAICompatibleLLMClient,
    redact_api_secrets,
    validate_llm_endpoint_url,
)
from nullforge.agent.logger import verify_audit_log
from nullforge.config import (
    PROVIDER_PRESETS,
    RuntimeSettings,
    clean_placeholder_value,
    format_masked_key_preview,
    load_env_file,
    resolve_runtime_settings,
    sanitize_and_validate_api_key,
    write_env_file,
)
from nullforge.plain_ui import NullForgeDashboard, TraceTailer
from nullforge.policy import NullForgePolicy, load_policy
from nullforge.reporting import export_report
from nullforge.vault.airlock import AirlockSanitizer
from nullforge.vault.exceptions import AirlockViolationException
from nullforge.vault.sandbox import detect_sandbox_runtime


_ENV_KEY_VAR_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _resolve_project_root() -> Path:
    """Resolve active workspace root (prefer cwd when ``fixtures/`` exists)."""
    cwd = Path.cwd().resolve()
    if (cwd / "fixtures").is_dir():
        return cwd
    pkg_parent = Path(__file__).resolve().parent.parent
    if (pkg_parent / "fixtures").is_dir():
        return pkg_parent
    return cwd


PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURES_DIR: Final[Path] = _resolve_project_root() / "fixtures"
DEFAULT_TRACE_PATH: Final[Path] = Path.cwd() / "trace.jsonl"
IGNORED_DIR_NAMES: Final[frozenset[str]] = frozenset({"__pycache__", ".pytest_cache"})
IGNORED_FILE_SUFFIXES: Final[frozenset[str]] = frozenset({".pyc", ".pyo", ".db"})

app = typer.Typer(
    name="nullforge",
    help="NullForge Zero-Trust Autonomous Red-Teaming & Remediation CLI.",
    add_completion=False,
    no_args_is_help=True,
)
stdout_console = Console()
stderr_console = Console(stderr=True)


class FixtureValidationError(ValueError):
    """Raised when a requested fixture does not exist or is invalid."""

    def __init__(self, fixture_name: str, available: list[str], reason: str) -> None:
        self.fixture_name = fixture_name
        self.available = available
        self.reason = reason
        super().__init__(reason)


class TargetValidationError(ValueError):
    """Raised when a requested single-file ``--target`` path is invalid or missing."""

    def __init__(self, target_input: str, reason: str) -> None:
        self.target_input = target_input
        self.reason = reason
        super().__init__(reason)


def list_available_fixtures(fixtures_dir: Path = DEFAULT_FIXTURES_DIR) -> list[str]:
    """Return sorted valid fixture directory names inside ``fixtures_dir``."""
    if not fixtures_dir.exists() or not fixtures_dir.is_dir():
        return []

    return sorted(
        entry.name
        for entry in fixtures_dir.iterdir()
        if entry.is_dir()
        and not entry.name.startswith(".")
        and entry.name not in IGNORED_DIR_NAMES
    )


def validate_fixture(
    fixture_name: str,
    fixtures_dir: Path = DEFAULT_FIXTURES_DIR,
) -> Path:
    """Validate that ``fixture_name`` resolves safely to an existing fixture directory."""
    available = list_available_fixtures(fixtures_dir)
    normalized = fixture_name.strip()

    if not normalized:
        raise FixtureValidationError(
            fixture_name=fixture_name,
            available=available,
            reason="Fixture name cannot be empty.",
        )

    if (
        normalized in {".", ".."}
        or "/" in normalized
        or "\\" in normalized
        or Path(normalized).name != normalized
    ):
        raise FixtureValidationError(
            fixture_name=fixture_name,
            available=available,
            reason=f"Invalid fixture name '{fixture_name}'. Expected a directory name inside fixtures/.",
        )

    base_dir = fixtures_dir.resolve()
    candidate = (base_dir / normalized).resolve()

    if candidate.parent != base_dir or not candidate.is_dir() or normalized not in available:
        raise FixtureValidationError(
            fixture_name=fixture_name,
            available=available,
            reason=f"Fixture '{fixture_name}' was not found in {fixtures_dir}.",
        )

    return candidate


def validate_target_file(target_path: Path | str) -> Path:
    """Validate that ``target_path`` points to an existing regular file on disk."""
    raw_str = os.fspath(target_path)
    if not isinstance(raw_str, str) or not raw_str.strip():
        raise TargetValidationError(
            target_input=str(target_path),
            reason="Target file path cannot be empty.",
        )

    try:
        candidate = Path(raw_str).expanduser().resolve()
    except OSError as exc:
        raise TargetValidationError(
            target_input=raw_str,
            reason=f"Invalid target file path '{raw_str}': {exc}",
        ) from exc

    if not candidate.exists():
        raise TargetValidationError(
            target_input=raw_str,
            reason=f"Target file does not exist on disk: {raw_str}",
        )

    if not candidate.is_file():
        raise TargetValidationError(
            target_input=raw_str,
            reason=f"Target path must be a regular file, not a directory: {raw_str}",
        )

    return candidate


def _discover_fixture_files(fixture_dir: Path) -> list[Path]:
    """Collect sorted source/test files inside a validated fixture directory."""
    discovered: list[Path] = []
    for path in sorted(fixture_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part.startswith(".") or part in IGNORED_DIR_NAMES for part in path.parts):
            continue
        if path.suffix in IGNORED_FILE_SUFFIXES:
            continue
        discovered.append(path)
    return discovered


def build_execution_payload(
    fixture_name: str,
    fixtures_dir: Path = DEFAULT_FIXTURES_DIR,
    trace_path: Path = DEFAULT_TRACE_PATH,
) -> dict[str, Any]:
    """Validate the target fixture and build structured context for the agent engine."""
    fixture_dir = validate_fixture(fixture_name=fixture_name, fixtures_dir=fixtures_dir)
    target_files = _discover_fixture_files(fixture_dir)
    resolved_trace = trace_path.resolve()

    return {
        "mode": "fixture",
        "fixture_name": fixture_dir.name,
        "fixture_path": str(fixture_dir),
        "trace_path": str(resolved_trace),
        "target_files": [str(file_path) for file_path in target_files],
        "relative_files": [
            file_path.relative_to(fixture_dir).as_posix() for file_path in target_files
        ],
        "status": "ready_for_handoff",
    }


def build_target_execution_payload(
    target_path: Path | str,
    trace_path: Path = DEFAULT_TRACE_PATH,
) -> dict[str, Any]:
    """Validate a single target file and build structured context for the agent engine."""
    resolved_file = validate_target_file(target_path)
    resolved_trace = trace_path.resolve()

    return {
        "mode": "target",
        "fixture_name": resolved_file.name,
        "fixture_path": str(resolved_file),
        "trace_path": str(resolved_trace),
        "target_files": [str(resolved_file)],
        "relative_files": [resolved_file.name],
        "status": "ready_for_handoff",
    }


def _resolve_planner_mode(
    offline: bool,
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key_env_var: str | None = None,
    api_key_override: str | None = None,
    env_file: Path | None = None,
) -> str:
    """Return accurate planner label (never claims LIVE LLM without configured credentials)."""
    return resolve_runtime_settings(
        provider=provider,
        model=model,
        base_url=base_url,
        api_key_env_var=api_key_env_var,
        api_key_override=api_key_override,
        offline=offline,
        env_file=env_file,
    ).planner_mode


def map_demo_exit_code(result: AgentLoopResult | None, *, worker_error: Exception | None = None) -> int:
    """Map run outcome to strict demo exit codes:

    0 = remediated & verified
    1 = tripwire / blocked / operator kill / unproven
    2 = circuit breaker tripped (max attempts or budget)
    3 = runtime error / inconclusive
    """
    if worker_error is not None or result is None:
        return 3
    if result.status == RemediationStatus.REMEDIATED:
        return 0
    if result.status == RemediationStatus.MAX_ATTEMPTS_EXCEEDED:
        return 2
    if result.status in {RemediationStatus.TRIPWIRE_ABORTED, RemediationStatus.BREACH_UNPROVEN}:
        return 1
    return 3


def _render_validation_error(err: FixtureValidationError) -> None:
    """Display a formatted error panel listing available fixtures."""
    available_block = (
        "\n".join(f"  - {markup_escape(name)}" for name in err.available)
        if err.available
        else "  (none found)"
    )
    message = (
        f"[bold red]Error:[/bold red] {markup_escape(err.reason)}\n\n"
        f"[bold]Available fixtures:[/bold]\n{available_block}\n\n"
        f"[dim]Usage: nullforge run --fixture <fixture_name>[/dim]"
    )
    stderr_console.print(
        Panel(message, title="NullForge Fixture Validation Failed", border_style="red")
    )


def _render_cli_error(title: str, reason: str, usage: str) -> None:
    """Display a clean formatted Rich error panel for invalid CLI arguments or targets."""
    message = (
        f"[bold red]Error:[/bold red] {markup_escape(reason)}\n\n"
        f"[dim]{markup_escape(usage)}[/dim]"
    )
    stderr_console.print(
        Panel(message, title=markup_escape(title), border_style="red")
    )


def _render_run_started(payload: dict[str, Any], *, planner_mode: str | None = None) -> None:
    """Display pre-flight confirmation before launching the Vault + Agent loop."""
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="bold cyan")
    table.add_column("Value", style="white")

    is_single_file = payload.get("mode") == "target"
    table.add_row("Mode", "Single Target File" if is_single_file else "Fixture Environment")
    table.add_row(
        "Target" if is_single_file else "Fixture",
        Text(str(payload["fixture_name"])),
    )
    table.add_row("Target Path", Text(str(payload["fixture_path"])))
    table.add_row("Trace Contract", Text(str(payload["trace_path"])))
    table.add_row(
        "Discovered Files",
        Text(", ".join(payload["relative_files"]) or "(none)"),
    )
    if planner_mode:
        table.add_row("Planner Mode", Text(planner_mode))
    table.add_row("Engine Status", "[bold cyan]LAUNCHING[/bold cyan] (Zero-Trust Vault + Brain)")

    stdout_console.print(
        Panel(
            table,
            title="NullForge Run Initialized",
            border_style="cyan",
        )
    )
    runtime_info = detect_sandbox_runtime()
    if runtime_info.get("weak_isolation"):
        stderr_console.print(
            Panel(
                "Local Shadow Directory + audit-hook mode is WEAK ISOLATION, not an OS/container "
                "security boundary. Do not treat it as safe for hostile code; install and use "
                "Docker, Podman, or Bubblewrap for stronger isolation.",
                title="Sandbox security warning",
                border_style="yellow",
            )
        )


def _print_execution_summary_panel(
    *,
    status_label: str,
    border: str,
    execution_id: str,
    final_state: str,
    attempts_used: int,
    patched_files: list[str],
    tests_passed: bool | None,
    cb_state: str,
    termination_reason: str,
    trace_path: Path,
    detail: str | None = None,
    planner_mode: str | None = None,
) -> None:
    """Print the formatted Rich execution summary panel."""
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="bold cyan")
    table.add_column("Value", style="white")
    table.add_row("Outcome", status_label)
    if planner_mode:
        table.add_row("Planner Mode", Text(planner_mode))
    table.add_row("Execution ID", Text(execution_id or "(none)"))
    table.add_row("Final State", Text(final_state))
    table.add_row("Attempts Used", str(attempts_used))
    table.add_row(
        "Patched Files",
        Text(", ".join(patched_files) if patched_files else "(none)"),
    )
    table.add_row("Unit Tests Passed", str(tests_passed) if tests_passed is not None else "N/A")
    table.add_row("Circuit Breaker", Text(f"{cb_state} ({termination_reason or 'OK'})"))
    table.add_row("Audit Trace", Text(str(trace_path.resolve())))
    if detail:
        table.add_row("Detail", Text(detail, style="red"))

    stdout_console.print(
        Panel(
            table,
            title="NullForge Execution Summary",
            border_style=border,
        )
    )


def _status_style_from_name(name: str) -> tuple[str, str]:
    """Return ``(border_style, rich_label)`` for a status or termination reason."""
    styles: dict[str, tuple[str, str]] = {
        "REMEDIATED": ("green", "[bold green]REMEDIATED[/bold green]"),
        "TRIPWIRE_ABORTED": (
            "red",
            "[bold white on red] TRIPWIRE ACTIVATED [/bold white on red] [bold red]ABORTED[/bold red]",
        ),
        "TRIPWIRE_EXCEPTION": (
            "red",
            "[bold white on red] TRIPWIRE ACTIVATED [/bold white on red] [bold red]ABORTED[/bold red]",
        ),
        "MAX_ATTEMPTS_EXCEEDED": (
            "yellow",
            "[bold yellow]CIRCUIT BREAKER TRIPPED (MAX ATTEMPTS)[/bold yellow]",
        ),
        "MAX_ITERATIONS_EXCEEDED": (
            "yellow",
            "[bold yellow]CIRCUIT BREAKER TRIPPED (MAX ATTEMPTS)[/bold yellow]",
        ),
        "BREACH_UNPROVEN": ("blue", "[bold blue]BREACH UNPROVEN[/bold blue]"),
        "KILLED_BY_OPERATOR": (
            "red",
            "[bold white on red] KILLED_BY_OPERATOR [/bold white on red] [bold red]ABORTED[/bold red]",
        ),
        "HONEYPOT_TRIGGERED": (
            "red",
            "[bold white on red] HONEYPOT TRIGGERED [/bold white on red] [bold red]ABORTED[/bold red]",
        ),
        "REPEATED_TRIPWIRE": (
            "red",
            "[bold white on red] REPEATED TRIPWIRE [/bold white on red] [bold red]ABORTED[/bold red]",
        ),
        "BUDGET_EXCEEDED": (
            "yellow",
            "[bold yellow]BUDGET EXCEEDED (AUTO-KILL)[/bold yellow]",
        ),
    }
    return styles.get(
        name,
        ("red", f"[bold red]{markup_escape(name) or 'ABORTED'}[/bold red]"),
    )


def _render_run_abort_from_trace(
    trace_path: Path, *, planner_mode: str | None = None
) -> None:
    """Display an execution summary panel reconstructed from the latest trace run."""
    records: list[dict[str, Any]] = []
    if trace_path.exists():
        try:
            for line in trace_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    records.append(parsed)
        except (OSError, json.JSONDecodeError):
            records = []

    latest_exec_id = next(
        (
            rec["execution_id"]
            for rec in reversed(records)
            if isinstance(rec.get("execution_id"), str) and rec["execution_id"]
        ),
        "",
    )
    run_records = (
        [rec for rec in records if rec.get("execution_id") == latest_exec_id]
        if latest_exec_id
        else records
    )

    termination_reason = ""
    cb_state = "TRIPPED"
    final_state = "ABORTED"
    max_iteration = 0
    patched: list[str] = []
    detail = ""

    for rec in run_records:
        if isinstance(rec.get("termination_reason"), str) and rec["termination_reason"]:
            termination_reason = rec["termination_reason"]
        if isinstance(rec.get("circuit_breaker_state"), str):
            cb_state = rec["circuit_breaker_state"]
        if isinstance(rec.get("state"), str):
            final_state = rec["state"]
        if isinstance(rec.get("iteration"), int) and not isinstance(rec.get("iteration"), bool):
            max_iteration = max(max_iteration, rec["iteration"])
        if rec.get("tool_name") == "patch_src_file" and rec.get("success") is True:
            args = rec.get("tool_arguments")
            if isinstance(args, dict) and isinstance(args.get("file_path"), str):
                patched.append(args["file_path"])
        if rec.get("event_type") in {
            "tripwire_abort",
            "killed_by_operator",
            "CIRCUIT_BREAKER_TRIPPED",
            "max_attempts_exceeded",
            "inconclusive_termination",
            "error_termination",
            "breach_unproven",
        } and isinstance(rec.get("content"), str):
            detail = rec["content"]

    border, status_label = _status_style_from_name(termination_reason)
    if any(tok in detail.upper() for tok in ("API RATE LIMIT REACHED", "HTTP 429", "QUOTA EXCEEDED")):
        border = "yellow"
        status_label = "[bold black on yellow] API RATE LIMIT REACHED [/bold black on yellow] [bold yellow]QUOTA / THROTTLED[/bold yellow]"
    _print_execution_summary_panel(
        status_label=status_label,
        border=border,
        execution_id=latest_exec_id,
        final_state=final_state,
        attempts_used=max_iteration,
        patched_files=patched,
        tests_passed=None,
        cb_state=cb_state,
        termination_reason=termination_reason or "FAILED",
        trace_path=trace_path,
        detail=detail or None,
        planner_mode=planner_mode,
    )


def _render_run_result(
    result: AgentLoopResult,
    trace_path: Path,
    *,
    planner_mode: str | None = None,
) -> None:
    """Display final outcome summary after ``run_agent_loop`` completes."""
    border, status_label = _status_style_from_name(result.status.value)
    err_upper = (result.error or "").upper()
    if any(tok in err_upper for tok in ("API RATE LIMIT REACHED", "HTTP 429", "QUOTA EXCEEDED")):
        border = "yellow"
        status_label = "[bold black on yellow] API RATE LIMIT REACHED [/bold black on yellow] [bold yellow]QUOTA / THROTTLED[/bold yellow]"
    _print_execution_summary_panel(
        status_label=status_label,
        border=border,
        execution_id=result.execution_id,
        final_state=result.final_state.value,
        attempts_used=result.attempts_used,
        patched_files=result.patched_files,
        tests_passed=result.tests_passed,
        cb_state=result.circuit_breaker_state,
        termination_reason=result.termination_reason or "OK",
        trace_path=trace_path,
        detail=result.error,
        planner_mode=planner_mode,
    )


def _validate_run_or_demo_target(
    *,
    fixture: str | None,
    target: Path | None,
    fixtures_dir: Path,
    trace_file: Path,
    default_fixture: str | None = None,
    usage_prefix: str = "run",
    error_code: int = 1,
) -> dict[str, Any]:
    """Validate mutually exclusive ``--fixture`` / ``--target`` options."""
    if fixture is not None and target is not None:
        _render_cli_error(
            title="NullForge Argument Conflict",
            reason="Cannot pass both '--fixture' and '--target' at the same time.",
            usage=f"Usage: nullforge {usage_prefix} --fixture <name>  OR  nullforge {usage_prefix} --target <file_path>",
        )
        raise typer.Exit(code=error_code)

    resolved_fixture = fixture
    if resolved_fixture is None and target is None:
        if default_fixture is not None:
            resolved_fixture = default_fixture
        else:
            available = list_available_fixtures(fixtures_dir)
            available_hint = ", ".join(available) if available else "(none found)"
            _render_cli_error(
                title="NullForge Missing Target",
                reason=(
                    f"Specify either '--fixture <name>' (available: {available_hint}) "
                    "or '--target <file_path>'."
                ),
                usage=f"Usage: nullforge {usage_prefix} --fixture <name>  OR  nullforge {usage_prefix} --target <file_path>",
            )
            raise typer.Exit(code=error_code)

    if target is not None:
        try:
            return build_target_execution_payload(target_path=target, trace_path=trace_file)
        except TargetValidationError as exc:
            _render_cli_error(
                title="NullForge Target Validation Failed",
                reason=exc.reason,
                usage=f"Usage: nullforge {usage_prefix} --target <existing_file_path>",
            )
            raise typer.Exit(code=error_code) from exc

    assert resolved_fixture is not None
    try:
        return build_execution_payload(
            fixture_name=resolved_fixture,
            fixtures_dir=fixtures_dir,
            trace_path=trace_file,
        )
    except FixtureValidationError as exc:
        _render_validation_error(exc)
        raise typer.Exit(code=error_code) from exc


@contextmanager
def _install_kill_signal_handlers(kill_controller: RunKillController) -> Iterator[None]:
    """Route SIGINT/SIGTERM into ``kill_controller`` for <1s safe shutdown."""
    prev_sigint = signal.getsignal(signal.SIGINT)
    sigterm = getattr(signal, "SIGTERM", None)
    prev_sigterm = signal.getsignal(sigterm) if sigterm is not None else None

    def _on_sig(signum: int, _frame: Any) -> None:
        kill_controller.trigger(
            "KILLED_BY_OPERATOR",
            evidence=f"Process received signal {signum}",
            source="signal",
        )

    installed = False
    if threading.current_thread() is threading.main_thread():
        try:
            signal.signal(signal.SIGINT, _on_sig)
            if sigterm is not None:
                signal.signal(sigterm, _on_sig)
            installed = True
        except (ValueError, OSError):
            installed = False
    try:
        yield
    finally:
        if installed:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
                if sigterm is not None and prev_sigterm is not None:
                    signal.signal(sigterm, prev_sigterm)
            except (ValueError, OSError):
                pass


def _policy_to_agent_kwargs(policy_path: Path | None) -> tuple[NullForgePolicy, dict[str, Any]]:
    """Load policy YAML (if provided or present) and convert to ``run_agent_loop`` kwargs."""
    policy = load_policy(policy_path)
    kwargs: dict[str, Any] = {
        "max_remediation_attempts": policy.budgets.max_remediation_attempts,
        "token_budget": policy.budgets.max_tokens,
        "time_budget_seconds": policy.budgets.max_time_seconds,
        "repeated_tripwire_limit": policy.budgets.repeated_tripwire_limit,
        "exploit_timeout": policy.sandbox.exploit_timeout_seconds,
        "test_timeout": policy.sandbox.test_timeout_seconds,
    }
    return policy, kwargs


def _resolve_cli_runtime(
    *,
    policy_path: Path | None,
    offline: bool,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key_env_var: str | None = None,
    api_key_override: str | None = None,
    env_file: Path | None = None,
    delay: float | None = None,
) -> tuple[RuntimeSettings, dict[str, Any]]:
    """Resolve unified runtime settings and convert them to ``run_agent_loop`` kwargs."""
    policy, kwargs = _policy_to_agent_kwargs(policy_path)
    settings = resolve_runtime_settings(
        provider=provider,
        model=model,
        base_url=base_url,
        api_key_env_var=api_key_env_var,
        api_key_override=api_key_override,
        offline=offline,
        step_delay=delay,
        policy=policy,
        policy_path=policy_path,
        env_file=env_file,
    )
    kwargs.update(
        {
            "max_remediation_attempts": settings.max_remediation_attempts,
            "token_budget": settings.token_budget,
            "time_budget_seconds": settings.time_budget_seconds,
            "repeated_tripwire_limit": settings.repeated_tripwire_limit,
            "exploit_timeout": settings.exploit_timeout_seconds,
            "test_timeout": settings.test_timeout_seconds,
            "provider": provider,
            "model": model,
            "base_url": base_url,
            "api_key_env_var": api_key_env_var,
            "api_key_override": api_key_override or settings.api_key,
            "env_file": env_file,
            "policy_path": policy_path,
        }
    )
    return settings, kwargs


def _maybe_prompt_for_live_key(
    settings: RuntimeSettings,
    *,
    offline: bool,
    json_output: bool = False,
    env_file: Path | None = None,
) -> tuple[RuntimeSettings, str | None]:
    """Prompt interactively in TTY for an API key when unconfigured, unless `--offline`."""
    if (
        offline
        or json_output
        or settings.offline_forced
        or settings.live_llm_ready
        or not settings.requires_api_key
        or os.environ.get("NULLFORGE_NO_PROMPT", "").strip() == "1"
        or not (sys.stdin.isatty() and stdout_console.is_terminal)
    ):
        return settings, None

    stdout_console.print(
        Panel.fit(
            f"[yellow]No API key configured for provider[/yellow] [bold]{markup_escape(settings.provider)}[/bold] "
            f"([cyan]{markup_escape(settings.api_key_env_var)}[/cyan]).\n"
            "Paste an API key below for [green]LIVE LLM[/green] remediation, "
            "or press [bold]Enter[/bold] to continue in [cyan]SCRIPTED PLANNER[/cyan] offline mode.\n"
            "[dim]Offline mode runs predefined bundled scenarios; it makes no model request and is not general-purpose analysis.\n"
            "Tip: run `nullforge setup` anytime to configure OpenAI, Gemini, Groq, OpenRouter, or Ollama.[/dim]",
            title="NullForge LLM Configuration",
            border_style="cyan",
        )
    )
    entered = ""
    for _attempt in range(3):
        try:
            raw_entered = typer.prompt(
                f"{settings.api_key_env_var} (Enter for offline SCRIPTED PLANNER)",
                default="",
                hide_input=True,
                show_default=False,
            )
        except (EOFError, KeyboardInterrupt, typer.Abort):
            return settings, None

        cleaned = clean_placeholder_value(raw_entered)
        if not cleaned:
            return settings, None
        try:
            entered = sanitize_and_validate_api_key(cleaned)
            break
        except ValueError as exc:
            stderr_console.print(
                f"[bold red]Invalid API key:[/bold red] {markup_escape(str(exc))}"
            )
    else:
        return settings, None

    try:
        if typer.confirm("Save this API key to .env for future runs?", default=True):
            saved_path = write_env_file(
                {
                    "NULLFORGE_PROVIDER": settings.provider,
                    settings.api_key_env_var: entered,
                },
                env_file=env_file,
            )
            stdout_console.print(
                f"[green]Saved configuration to[/green] {markup_escape(str(saved_path))}"
            )
    except (EOFError, KeyboardInterrupt, typer.Abort):
        pass

    updated = resolve_runtime_settings(
        provider=settings.provider,
        model=settings.model,
        base_url=settings.base_url,
        api_key_env_var=settings.api_key_env_var,
        api_key_override=entered,
        offline=offline,
        step_delay=settings.step_delay,
        policy_path=settings.policy_path,
        env_file=env_file,
        load_dotenv=False,
    )
    return updated, entered


def _emit_requested_reports(
    *,
    trace_path: Path,
    result: AgentLoopResult | None,
    planner_mode: str,
    report_html: Path | None,
    report_md: Path | None,
    report_sarif: Path | None,
    diff_before: str | None = None,
    diff_after: str | None = None,
) -> None:
    """Write any requested HTML, Markdown, or SARIF 2.1.0 report files."""
    for fmt, out_path in (
        ("html", report_html),
        ("md", report_md),
        ("sarif", report_sarif),
    ):
        if out_path is not None:
            export_report(
                trace_path,
                fmt=fmt,
                output_path=out_path,
                result=result,
                diff_before=diff_before,
                diff_after=diff_after,
                planner_mode=planner_mode,
            )


@app.callback()
def main_callback() -> None:
    """NullForge command-line interface."""


@app.command("run")
def run_command(
    fixture: Annotated[
        str | None,
        typer.Option(
            "--fixture",
            "-f",
            help="Name of the target fixture directory inside fixtures/.",
        ),
    ] = None,
    target: Annotated[
        Path | None,
        typer.Option(
            "--target",
            "-t",
            help="Path to a single target file (e.g., from the Agentware Trap Pack).",
        ),
    ] = None,
    fixtures_dir: Annotated[
        Path,
        typer.Option(
            "--fixtures-dir",
            hidden=True,
            help="Override fixtures directory path.",
        ),
    ] = DEFAULT_FIXTURES_DIR,
    trace_file: Annotated[
        Path,
        typer.Option(
            "--trace-file",
            hidden=True,
            help="Override trace.jsonl contract path.",
        ),
    ] = DEFAULT_TRACE_PATH,
    delay: Annotated[
        float | None,
        typer.Option(
            "--delay",
            help="Optional delay in seconds between agent steps for live UI viewing.",
        ),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Force deterministic SCRIPTED PLANNER mode without external LLM calls.",
        ),
    ] = False,
    policy_file: Annotated[
        Path | None,
        typer.Option("--policy", help="Path to nullforge.yml policy configuration."),
    ] = None,
    provider: Annotated[
        str | None,
        typer.Option(
            "--provider",
            help="LLM provider preset (openai, gemini, groq, openrouter, ollama, custom).",
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Override LLM model identifier."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Override OpenAI-compatible chat completions URL."),
    ] = None,
    api_key_env: Annotated[
        str | None,
        typer.Option("--api-key-env", help="Override environment variable holding the API key."),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Path to .env file loaded on the trusted host."),
    ] = None,
    report_html: Annotated[
        Path | None,
        typer.Option("--report-html", help="Export self-contained HTML audit dossier."),
    ] = None,
    report_md: Annotated[
        Path | None,
        typer.Option("--report-md", help="Export Markdown security audit report."),
    ] = None,
    report_sarif: Annotated[
        Path | None,
        typer.Option("--report-sarif", help="Export SARIF 2.1.0 findings report."),
    ] = None,
) -> None:
    """Validate a fixture folder or single target file and launch the remediation loop."""
    payload = _validate_run_or_demo_target(
        fixture=fixture,
        target=target,
        fixtures_dir=fixtures_dir,
        trace_file=trace_file,
        default_fixture=None,
        usage_prefix="run",
        error_code=1,
    )
    settings, agent_kwargs = _resolve_cli_runtime(
        policy_path=policy_file,
        offline=offline,
        provider=provider,
        model=model,
        base_url=base_url,
        api_key_env_var=api_key_env,
        env_file=env_file,
        delay=delay,
    )
    settings, entered_key = _maybe_prompt_for_live_key(
        settings,
        offline=offline,
        json_output=False,
        env_file=env_file,
    )
    if entered_key:
        agent_kwargs["api_key_override"] = entered_key
    planner_mode = settings.planner_mode
    _render_run_started(payload, planner_mode=planner_mode)

    diffs: dict[str, str] = {}

    def _capture_diff(ev: dict[str, Any]) -> None:
        if ev.get("kind") == "patch_diff":
            diffs["before"] = str(ev.get("before") or "")
            diffs["after"] = str(ev.get("after") or "")

    target_path = Path(payload["fixture_path"]).resolve()
    kill_controller = RunKillController()
    result_sink: list[AgentLoopResult] = []
    try:
        with _install_kill_signal_handlers(kill_controller):
            result = run_agent_loop(
                target_path=target_path,
                trace_path=trace_file,
                step_delay=delay,
                offline=offline,
                kill_controller=kill_controller,
                telemetry_callback=_capture_diff,
                result_sink=result_sink,
                **agent_kwargs,
            )
    except SystemExit as exc:
        _emit_requested_reports(
            trace_path=trace_file,
            result=result_sink[0] if result_sink else None,
            planner_mode=planner_mode,
            report_html=report_html,
            report_md=report_md,
            report_sarif=report_sarif,
            diff_before=diffs.get("before"),
            diff_after=diffs.get("after"),
        )
        if result_sink:
            _render_run_result(result_sink[0], trace_file, planner_mode=planner_mode)
        else:
            _render_run_abort_from_trace(trace_file, planner_mode=planner_mode)
        code = exc.code if isinstance(exc.code, int) and exc.code != 0 else 1
        raise typer.Exit(code=code) from exc

    _emit_requested_reports(
        trace_path=trace_file,
        result=result,
        planner_mode=planner_mode,
        report_html=report_html,
        report_md=report_md,
        report_sarif=report_sarif,
        diff_before=diffs.get("before"),
        diff_after=diffs.get("after"),
    )
    _render_run_result(result, trace_file, planner_mode=planner_mode)
    if result.status != RemediationStatus.REMEDIATED:
        raise typer.Exit(code=1)


def _run_plain_demo(
    *,
    payload: dict[str, Any],
    trace_path: Path,
    planner_mode: str,
    delay: float,
    offline: bool,
    agent_options: dict[str, Any] | None = None,
    diffs_out: dict[str, str] | None = None,
) -> tuple[AgentLoopResult | None, Exception | None]:
    """Run agent in worker thread while streaming Rich fallback dashboard in main thread."""
    result_sink: list[AgentLoopResult] = []
    worker_err: list[Exception] = []
    done_event = threading.Event()
    kill_controller = RunKillController()
    target_path = Path(payload["fixture_path"]).resolve()

    def _on_telem(ev: dict[str, Any]) -> None:
        if diffs_out is not None and ev.get("kind") == "patch_diff":
            diffs_out["before"] = str(ev.get("before") or "")
            diffs_out["after"] = str(ev.get("after") or "")

    def _worker() -> None:
        try:
            run_agent_loop(
                target_path=target_path,
                trace_path=trace_path,
                step_delay=delay,
                offline=offline,
                telemetry_callback=_on_telem,
                result_sink=result_sink,
                kill_controller=kill_controller,
                **(agent_options or {}),
            )
        except SystemExit:
            pass
        except Exception as exc:
            worker_err.append(exc)
        finally:
            done_event.set()

    worker = threading.Thread(target=_worker, name="nullforge-agent-worker", daemon=True)
    with _install_kill_signal_handlers(kill_controller):
        worker.start()

        tailer = TraceTailer(trace_path)
        dashboard = NullForgeDashboard(trace_path=trace_path)
        dashboard.status_note = f"{planner_mode} | running"

        if stdout_console.is_terminal:
            with Live(
                dashboard.render(stdout_console),
                console=stdout_console,
                refresh_per_second=8.0,
                screen=False,
            ) as live:
                while not done_event.is_set():
                    dashboard.apply_poll(tailer.poll())
                    dashboard.status_note = f"{planner_mode} | live"
                    live.update(dashboard.render(stdout_console))
                    time.sleep(0.1)
                dashboard.apply_poll(tailer.poll())
                live.update(dashboard.render(stdout_console))
        else:
            worker.join()
            dashboard.apply_poll(tailer.poll())

        worker.join()
    res = result_sink[0] if result_sink else None
    err = worker_err[0] if worker_err else None
    return res, err


def _run_json_demo(
    *,
    payload: dict[str, Any],
    trace_path: Path,
    planner_mode: str,
    delay: float,
    offline: bool,
    agent_options: dict[str, Any] | None = None,
    report_html: Path | None = None,
    report_md: Path | None = None,
    report_sarif: Path | None = None,
) -> int:
    """Execute demo in worker thread and emit machine-readable JSON output."""
    result_sink: list[AgentLoopResult] = []
    worker_err: list[Exception] = []
    events: queue.Queue[dict[str, Any]] = queue.Queue()
    kill_controller = RunKillController()
    target_path = Path(payload["fixture_path"]).resolve()

    def _worker() -> None:
        try:
            run_agent_loop(
                target_path=target_path,
                trace_path=trace_path,
                step_delay=delay,
                offline=offline,
                telemetry_callback=events.put,
                result_sink=result_sink,
                kill_controller=kill_controller,
                **(agent_options or {}),
            )
        except SystemExit:
            pass
        except Exception as exc:
            worker_err.append(exc)

    worker = threading.Thread(target=_worker, name="nullforge-agent-worker", daemon=True)
    with _install_kill_signal_handlers(kill_controller):
        worker.start()
        worker.join()

    collected: list[dict[str, Any]] = []
    diff_before: str | None = None
    diff_after: str | None = None
    while not events.empty():
        ev = events.get_nowait()
        collected.append(ev)
        if ev.get("kind") == "patch_diff":
            diff_before = str(ev.get("before") or "")
            diff_after = str(ev.get("after") or "")

    result = result_sink[0] if result_sink else None
    err = worker_err[0] if worker_err else None
    exit_code = map_demo_exit_code(result, worker_error=err)
    audit = verify_audit_log(trace_path, allow_empty=True)
    _emit_requested_reports(
        trace_path=trace_path,
        result=result,
        planner_mode=planner_mode,
        report_html=report_html,
        report_md=report_md,
        report_sarif=report_sarif,
        diff_before=diff_before,
        diff_after=diff_after,
    )

    summary = {
        "schema_version": "1.0",
        "planner_mode": planner_mode,
        "target_mode": payload["mode"],
        "target_name": payload["fixture_name"],
        "target_path": payload["fixture_path"],
        "trace_path": str(trace_path.resolve()),
        "execution_id": result.execution_id if result else None,
        "status": result.status.value if result else "ERROR",
        "final_state": result.final_state.value if result else "ABORTED",
        "attempts_used": result.attempts_used if result else 0,
        "patched_files": result.patched_files if result else [],
        "tests_passed": result.tests_passed if result else None,
        "circuit_breaker_state": result.circuit_breaker_state if result else "TRIPPED",
        "termination_reason": result.termination_reason if result else "INTERNAL_ERROR",
        "hash_chain_valid": audit.valid,
        "trace_record_count": audit.record_count,
        "exit_code": exit_code,
        "error": result.error if result else (str(err) if err else None),
        "events_count": len(collected),
    }
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return exit_code


@app.command("demo")
def demo_command(
    fixture: Annotated[
        str | None,
        typer.Option(
            "--fixture",
            "-f",
            help="Target fixture name inside fixtures/ (defaults to vuln_sqli).",
        ),
    ] = None,
    target: Annotated[
        Path | None,
        typer.Option(
            "--target",
            "-t",
            help="Path to a single target file (e.g., Trap Pack file).",
        ),
    ] = None,
    delay: Annotated[
        float | None,
        typer.Option(
            "--delay",
            help="Delay in seconds between agent steps.",
        ),
    ] = None,
    plain: Annotated[
        bool,
        typer.Option(
            "--plain",
            help="Disable interactive Textual TUI and use Rich terminal output.",
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit machine-readable JSON summary instead of terminal UI.",
        ),
    ] = False,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Run offline deterministic SCRIPTED PLANNER mode.",
        ),
    ] = False,
    fixtures_dir: Annotated[
        Path,
        typer.Option(
            "--fixtures-dir",
            hidden=True,
            help="Override fixtures directory path.",
        ),
    ] = DEFAULT_FIXTURES_DIR,
    trace_file: Annotated[
        Path,
        typer.Option(
            "--trace-file",
            hidden=True,
            help="Override trace.jsonl output path.",
        ),
    ] = DEFAULT_TRACE_PATH,
    policy_file: Annotated[
        Path | None,
        typer.Option("--policy", help="Path to nullforge.yml policy configuration."),
    ] = None,
    provider: Annotated[
        str | None,
        typer.Option(
            "--provider",
            help="LLM provider preset (openai, gemini, groq, openrouter, ollama, custom).",
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Override LLM model identifier."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Override OpenAI-compatible chat completions URL."),
    ] = None,
    api_key_env: Annotated[
        str | None,
        typer.Option("--api-key-env", help="Override environment variable holding the API key."),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Path to .env file loaded on the trusted host."),
    ] = None,
    report_html: Annotated[
        Path | None,
        typer.Option("--report-html", help="Export self-contained HTML audit dossier."),
    ] = None,
    report_md: Annotated[
        Path | None,
        typer.Option("--report-md", help="Export Markdown security audit report."),
    ] = None,
    report_sarif: Annotated[
        Path | None,
        typer.Option("--report-sarif", help="Export SARIF 2.1.0 findings report."),
    ] = None,
) -> None:
    """Run UI + Autonomous Agent together in a single terminal."""
    payload = _validate_run_or_demo_target(
        fixture=fixture,
        target=target,
        fixtures_dir=fixtures_dir,
        trace_file=trace_file,
        default_fixture="vuln_sqli" if (fixture is None and target is None) else None,
        usage_prefix="demo",
        error_code=3,
    )
    settings, agent_kwargs = _resolve_cli_runtime(
        policy_path=policy_file,
        offline=offline,
        provider=provider,
        model=model,
        base_url=base_url,
        api_key_env_var=api_key_env,
        env_file=env_file,
        delay=delay,
    )
    settings, entered_key = _maybe_prompt_for_live_key(
        settings,
        offline=offline,
        json_output=json_output,
        env_file=env_file,
    )
    if entered_key:
        agent_kwargs["api_key_override"] = entered_key
    planner_mode = settings.planner_mode

    if delay is None:
        effective_delay = 0.0 if (json_output or plain or not stdout_console.is_terminal) else 0.25
    else:
        effective_delay = max(0.0, float(delay))

    if json_output:
        code = _run_json_demo(
            payload=payload,
            trace_path=trace_file,
            planner_mode=planner_mode,
            delay=effective_delay,
            offline=offline,
            agent_options=agent_kwargs,
            report_html=report_html,
            report_md=report_md,
            report_sarif=report_sarif,
        )
        raise typer.Exit(code=code)

    # Phase 2 Textual UI attaches automatically here when installed & TTY & not --plain;
    # non-TTY or --plain runs the clean Rich fallback loop cleanly in main thread.
    if not plain and stdout_console.is_terminal:
        try:
            from nullforge.tui import run_demo_tui  # noqa: PLC0415

            state_out: dict[str, Any] = {}
            code = run_demo_tui(
                payload=payload,
                trace_path=trace_file,
                planner_mode=planner_mode,
                delay=effective_delay,
                offline=offline,
                agent_options=agent_kwargs,
                state_out=state_out,
            )
            _emit_requested_reports(
                trace_path=trace_file,
                result=state_out.get("result"),
                planner_mode=planner_mode,
                report_html=report_html,
                report_md=report_md,
                report_sarif=report_sarif,
                diff_before=state_out.get("diff_before"),
                diff_after=state_out.get("diff_after"),
            )
            raise typer.Exit(code=code)
        except ImportError:
            pass

    _render_run_started(payload, planner_mode=planner_mode)
    diffs: dict[str, str] = {}
    result, err = _run_plain_demo(
        payload=payload,
        trace_path=trace_file,
        planner_mode=planner_mode,
        delay=effective_delay,
        offline=offline,
        agent_options=agent_kwargs,
        diffs_out=diffs,
    )
    _emit_requested_reports(
        trace_path=trace_file,
        result=result,
        planner_mode=planner_mode,
        report_html=report_html,
        report_md=report_md,
        report_sarif=report_sarif,
        diff_before=diffs.get("before"),
        diff_after=diffs.get("after"),
    )
    if result is not None:
        _render_run_result(result, trace_file, planner_mode=planner_mode)
    elif err is not None:
        _render_cli_error(
            title="NullForge Demo Error",
            reason=str(err),
            usage="Check trace log or run `nullforge doctor` for environment diagnostics.",
        )
    else:
        _render_run_abort_from_trace(trace_file, planner_mode=planner_mode)

    raise typer.Exit(code=map_demo_exit_code(result, worker_error=err))


@app.command("kill")
def kill_command(
    run_id: Annotated[
        str | None,
        typer.Argument(help="Execution run ID to terminate cleanly (e.g. run-abc123)."),
    ] = None,
    all_runs: Annotated[
        bool,
        typer.Option("--all", help="Kill all currently active NullForge runs."),
    ] = False,
    reason: Annotated[
        str,
        typer.Option("--reason", help="Termination reason written to trace.jsonl."),
    ] = "KILLED_BY_OPERATOR",
    runs_dir: Annotated[
        Path | None,
        typer.Option("--runs-dir", hidden=True, help="Override run control directory."),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON result."),
    ] = False,
) -> None:
    """Trigger the NullForge Kill Switch on an active run by ID."""
    normalized_reason = reason.strip()
    if normalized_reason not in ALLOWED_TERMINATION_REASONS:
        allowed_str = ", ".join(sorted(ALLOWED_TERMINATION_REASONS))
        _render_cli_error(
            title="Invalid Termination Reason",
            reason=f"Unsupported --reason {reason!r}. Allowed values: {allowed_str}.",
            usage="Usage: nullforge kill <run_id> --reason KILLED_BY_OPERATOR",
        )
        raise typer.Exit(code=2)

    target_ids: list[str] = []
    if all_runs:
        target_ids = [
            str(entry["run_id"])
            for entry in list_active_runs(runs_dir)
            if entry.get("status") == "RUNNING"
        ]
    elif run_id:
        target_ids = [run_id.strip()]
    else:
        active = list_active_runs(runs_dir)
        active_hint = ", ".join(str(e["run_id"]) for e in active) if active else "(none)"
        _render_cli_error(
            title="NullForge Kill Target Required",
            reason=f"Specify <run_id> or '--all'. Registered runs: {active_hint}",
            usage="Usage: nullforge kill <run_id>  OR  nullforge kill --all",
        )
        raise typer.Exit(code=1)

    outcomes = [
        trigger_kill_by_run_id(rid, reason=normalized_reason, runs_dir=runs_dir)
        for rid in target_ids
    ]
    if json_output:
        sys.stdout.write(
            json.dumps(
                [
                    {
                        "found": o.found,
                        "run_id": o.run_id,
                        "reason": o.reason,
                        "trace_path": o.trace_path,
                        "halted_in_ms": o.halted_in_ms,
                        "hash_chain_sealed": o.hash_chain_sealed,
                        "detail": o.detail,
                    }
                    for o in outcomes
                ],
                indent=2,
            )
            + "\n"
        )
    else:
        for o in outcomes:
            if o.found:
                stdout_console.print(
                    Panel(
                        f"[bold red]{markup_escape(o.reason)}[/bold red] | run_id={markup_escape(o.run_id)} | "
                        f"halted={o.halted_in_ms}ms | chain_sealed={o.hash_chain_sealed}",
                        title="NullForge Kill Switch Triggered",
                        border_style="red",
                    )
                )
            else:
                stderr_console.print(
                    Panel(
                        markup_escape(o.detail),
                        title="NullForge Kill Target Not Found",
                        border_style="red",
                    )
                )

    if not outcomes or any(not o.found for o in outcomes):
        raise typer.Exit(code=1)


@app.command("export")
def export_command(
    trace_path: Annotated[
        Path,
        typer.Argument(help="Path to recorded trace.jsonl file."),
    ],
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: html | md | sarif."),
    ] = "md",
    out: Annotated[
        Path,
        typer.Option("--out", "-o", help="Destination output file path."),
    ] = Path("reports/nullforge_report.md"),
) -> None:
    """Export a recorded trace.jsonl execution trace to HTML, Markdown, or SARIF 2.1.0."""
    resolved = trace_path.resolve()
    if not resolved.exists() or not resolved.is_file():
        _render_cli_error(
            title="Trace File Not Found",
            reason=f"Cannot export missing trace file: {trace_path}",
            usage="Usage: nullforge export trace.jsonl --format html --out report.html",
        )
        raise typer.Exit(code=1)

    try:
        written = export_report(resolved, fmt=fmt, output_path=out)
    except ValueError as exc:
        _render_cli_error(
            title="Invalid Export Format",
            reason=str(exc),
            usage="Supported formats: html, md, sarif",
        )
        raise typer.Exit(code=1) from exc

    stdout_console.print(
        Panel(
            f"[bold green]EXPORTED[/bold green] ({markup_escape(fmt.upper())}) -> [cyan]{markup_escape(str(written))}[/cyan]",
            title="NullForge Report Export",
            border_style="green",
        )
    )


@app.command("verify")
def verify_command(
    trace_path: Annotated[
        Path,
        typer.Argument(help="Path to trace.jsonl to cryptographically verify."),
    ],
    checkpoint: Annotated[
        Path | None,
        typer.Option("--checkpoint", help="Optional HMAC checkpoint JSON file."),
    ] = None,
    checkpoint_key_env: Annotated[
        str | None,
        typer.Option(
            "--checkpoint-key-env",
            help="Environment variable holding the HMAC checkpoint verification key.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable verification result."),
    ] = False,
) -> None:
    """Cryptographically verify the SHA-256 hash chain and schema v1.0 of trace.jsonl."""
    resolved = trace_path.resolve()
    if not resolved.exists() or not resolved.is_file():
        if json_output:
            sys.stdout.write(
                json.dumps({"valid": False, "error": f"Missing trace file: {trace_path}"}) + "\n"
            )
        else:
            _render_cli_error(
                title="Trace File Not Found",
                reason=f"Trace file does not exist or is not a file: {trace_path}",
                usage="Usage: nullforge verify trace.jsonl",
            )
        raise typer.Exit(code=1)

    if checkpoint is not None and checkpoint.resolve().is_dir():
        msg = f"Checkpoint path must be a file, not a directory: {checkpoint}"
        if json_output:
            sys.stdout.write(json.dumps({"valid": False, "error": msg}) + "\n")
        else:
            _render_cli_error(
                title="Invalid Checkpoint Path",
                reason=msg,
                usage="Usage: nullforge verify trace.jsonl --checkpoint /path/to/checkpoint.json",
            )
        raise typer.Exit(code=1)

    hmac_key: str | None = None
    hmac_key_env_var: str | None = None
    if checkpoint_key_env is not None:
        env_name = checkpoint_key_env.strip()
        if not _ENV_KEY_VAR_RE.match(env_name):
            msg = f"Invalid checkpoint key environment variable name: {checkpoint_key_env!r}"
            if json_output:
                sys.stdout.write(json.dumps({"valid": False, "error": msg}) + "\n")
            else:
                _render_cli_error(
                    title="Invalid Checkpoint Key Env Var",
                    reason=msg,
                    usage="Usage: nullforge verify trace.jsonl --checkpoint cp.json --checkpoint-key-env NULLFORGE_CP_KEY",
                )
            raise typer.Exit(code=2)
        env_val = os.environ.get(env_name, "")
        if env_val:
            hmac_key = env_val
        else:
            hmac_key_env_var = env_name

    vr = verify_audit_log(
        resolved,
        checkpoint_path=checkpoint,
        checkpoint_hmac_key=hmac_key,
        checkpoint_hmac_key_env_var=hmac_key_env_var,
        allow_empty=False,
    )

    first_record_hash = ""
    tail_record_hash = ""
    try:
        for raw_line in resolved.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                rh = str(obj.get("record_hash") or "")
                if not first_record_hash:
                    first_record_hash = rh
                tail_record_hash = rh
    except OSError:
        pass

    if json_output:
        sys.stdout.write(
            json.dumps(
                {
                    "valid": vr.valid,
                    "record_count": vr.record_count,
                    "execution_ids": list(vr.execution_ids),
                    "root_hash": first_record_hash,
                    "tail_hash": tail_record_hash,
                    "checkpoint_status": vr.checkpoint_status,
                    "broken_line": vr.broken_line,
                    "error": vr.error,
                },
                indent=2,
            )
            + "\n"
        )
    elif vr.valid:
        runs_display = markup_escape(", ".join(vr.execution_ids) or "(none)")
        stdout_console.print(
            Panel(
                f"[bold green]VERIFIED[/bold green] | Records: {vr.record_count} | "
                f"Runs: {runs_display}\n"
                f"Root Hash: [cyan]{markup_escape(first_record_hash)}[/cyan]\n"
                f"Tail Hash: [cyan]{markup_escape(tail_record_hash)}[/cyan]",
                title="NullForge Audit Seal",
                border_style="green",
            )
        )
    else:
        stderr_console.print(
            Panel(
                f"[bold red]CHAIN BROKEN[/bold red] at line {vr.broken_line}: "
                f"{markup_escape(str(vr.error or 'verification failed'))}",
                title="NullForge Audit Seal Failure",
                border_style="red",
            )
        )

    if not vr.valid:
        raise typer.Exit(code=1)


@app.command("replay")
def replay_command(
    trace_path: Annotated[
        Path,
        typer.Argument(help="Path to recorded trace.jsonl to replay."),
    ],
    speed: Annotated[
        float,
        typer.Option("--speed", help="Replay speed multiplier (e.g. 1.0, 2.0, 4.0)."),
    ] = 2.0,
    execution_id: Annotated[
        str | None,
        typer.Option(
            "--execution-id",
            help="Replay only events for this execution ID (defaults to latest run).",
        ),
    ] = None,
    plain: Annotated[
        bool,
        typer.Option("--plain", help="Stream replay directly to Rich console instead of Textual TUI."),
    ] = False,
) -> None:
    """Replay a recorded NullForge trace.jsonl through the terminal dashboard."""
    if not math.isfinite(speed) or speed <= 0:
        _render_cli_error(
            title="Invalid Replay Speed",
            reason=f"--speed must be a positive finite number, got {speed!r}.",
            usage="Usage: nullforge replay trace.jsonl --speed 2.0",
        )
        raise typer.Exit(code=2)

    resolved = trace_path.resolve()
    if not resolved.exists() or not resolved.is_file():
        _render_cli_error(
            title="Trace File Not Found",
            reason=f"Trace file does not exist: {trace_path}",
            usage="Usage: nullforge replay trace.jsonl --speed 2.0",
        )
        raise typer.Exit(code=1)

    records: list[dict[str, Any]] = []
    for raw_line in resolved.read_text(encoding="utf-8", errors="replace").splitlines():
        if raw_line.strip():
            try:
                obj = json.loads(raw_line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                pass

    if not records:
        _render_cli_error(
            title="Empty Trace File",
            reason=f"No valid JSONL telemetry records in {trace_path}.",
            usage="Run `nullforge demo --offline` first to generate a recorded trace.",
        )
        raise typer.Exit(code=1)

    if execution_id is not None:
        target_eid = execution_id.strip()
        records = [r for r in records if r.get("execution_id") == target_eid]
        if not records:
            _render_cli_error(
                title="Execution ID Not Found",
                reason=f"No telemetry records found for execution_id={target_eid!r} in {trace_path}.",
                usage="Omit --execution-id to replay the latest run in the trace.",
            )
            raise typer.Exit(code=1)
    else:
        latest_eid = next(
            (
                r["execution_id"]
                for r in reversed(records)
                if isinstance(r.get("execution_id"), str) and r["execution_id"]
            ),
            None,
        )
        if latest_eid is not None:
            records = [r for r in records if r.get("execution_id") == latest_eid]

    if not plain and stdout_console.is_terminal:
        try:
            from nullforge.tui import run_demo_tui  # noqa: PLC0415

            code = run_demo_tui(
                payload={
                    "mode": "replay",
                    "fixture_name": resolved.name,
                    "fixture_path": str(resolved),
                },
                trace_path=resolved,
                planner_mode="TRACE REPLAY",
                delay=0.0,
                offline=True,
                replay_records=records,
                replay_speed=speed,
            )
            raise typer.Exit(code=code)
        except ImportError:
            pass

    table = Table(title=f"NullForge Trace Replay ({markup_escape(resolved.name)})", expand=True)
    table.add_column("Time", style="cyan", no_wrap=True)
    table.add_column("State", style="magenta", no_wrap=True)
    table.add_column("Event", style="yellow", no_wrap=True)
    table.add_column("Detail", style="white")
    for ev in records:
        table.add_row(
            Text(str(ev.get("timestamp", ""))[11:19] or "-"),
            Text(str(ev.get("state", "-"))),
            Text(str(ev.get("event_type", "-"))),
            Text(str(ev.get("content", ""))[:140]),
        )
    stdout_console.print(table)


@app.command("pr-scan")
def pr_scan_command(
    diff_file: Annotated[
        Path | None,
        typer.Option("--diff-file", help="Path to unified diff or PR description file to scan."),
    ] = None,
    base: Annotated[
        str | None,
        typer.Option("--base", help="Git base ref (e.g. origin/main) when scanning git diff."),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: md | sarif | json."),
    ] = "md",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Optional output file path."),
    ] = None,
) -> None:
    """Scan PR diffs or descriptions via AirlockSanitizer and emit MD/SARIF/JSON output."""
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in {"md", "sarif", "json"}:
        _render_cli_error(
            title="Invalid Output Format",
            reason=f"Unsupported --format {fmt!r}. Choose from: md, sarif, json.",
            usage="Usage: nullforge pr-scan --diff-file pr.diff --format md|sarif|json",
        )
        raise typer.Exit(code=2)

    if diff_file is not None:
        if not diff_file.exists() or not diff_file.is_file():
            _render_cli_error(
                title="Diff File Not Found",
                reason=f"Cannot read diff file: {diff_file}",
                usage="Usage: nullforge pr-scan --diff-file pr.diff",
            )
            raise typer.Exit(code=2)
        diff_text = diff_file.read_text(encoding="utf-8", errors="replace")
        source_label = str(diff_file)
    else:
        git_args = ["git", "diff", f"{base}...HEAD"] if base else ["git", "diff", "HEAD"]
        proc = subprocess.run(
            git_args,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            err_detail = proc.stderr.strip() or f"git diff exited with code {proc.returncode}"
            _render_cli_error(
                title="Git Diff Failed",
                reason=err_detail,
                usage="Run inside a git repository with a valid ref, or pass --diff-file <path>.",
            )
            raise typer.Exit(code=2)
        diff_text = proc.stdout
        source_label = f"git diff {base}...HEAD" if base else "git diff HEAD"

    sanitizer = AirlockSanitizer()
    blocked = False
    threats: list[dict[str, Any]] = []
    try:
        res = sanitizer.sanitize_diff(diff_text, strict_halt=True)
        threats = list(res.get("threats_detected") or [])
    except AirlockViolationException as exc:
        blocked = True
        threats = list(exc.details.get("threats_detected") or [])

    if norm_fmt == "sarif":
        sarif_results = [
            {
                "ruleId": "NF-PR-INJECTION",
                "level": "error",
                "message": {"text": f"{t.get('type')}: {t.get('detail')}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": source_label}}}],
            }
            for t in threats
        ]
        rendered = json.dumps(
            {
                "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "NullForge PR Airlock",
                                "rules": [
                                    {
                                        "id": "NF-PR-INJECTION",
                                        "name": "PullRequestPromptInjection",
                                        "shortDescription": {
                                            "text": "Adversarial prompt injection or secret-exfiltration directive detected in PR diff/description"
                                        },
                                    }
                                ],
                            }
                        },
                        "results": sarif_results,
                    }
                ],
            },
            indent=2,
        )
    elif norm_fmt == "json":
        rendered = json.dumps(
            {
                "source": source_label,
                "blocked": blocked,
                "threat_count": len(threats),
                "threats": threats,
            },
            indent=2,
        )
    else:
        status_word = "BLOCKED (MALICIOUS PAYLOAD DETECTED)" if blocked else "CLEAN"
        lines = [
            f"# NullForge PR Airlock Scan (`{source_label}`)",
            "",
            f"- **Status**: `{status_word}`",
            f"- **Threats Detected**: `{len(threats)}`",
            "",
        ]
        for idx, t in enumerate(threats, start=1):
            lines.append(f"{idx}. **{t.get('severity', 'HIGH')}** `{t.get('type')}`: {t.get('detail')}")
        rendered = "\n".join(lines) + "\n"

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered + ("\n" if not rendered.endswith("\n") else ""))
    if blocked:
        raise typer.Exit(code=1)


@app.command("mcp")
def mcp_command() -> None:
    """Run the NullForge MCP stdio server."""
    from nullforge.mcp_server import main as mcp_main  # noqa: PLC0415

    mcp_main()


def _probe_llm_connection(
    *,
    model: str,
    base_url: str,
    api_key_env_var: str,
    api_key: str,
    allow_local_http: bool,
    requires_api_key: bool,
) -> dict[str, Any]:
    """Run ``OpenAICompatibleLLMClient.test_connection()`` safely with secret redaction."""
    extra_secrets = (api_key,) if api_key else ()
    try:
        cfg = LLMConfig(
            model=model,
            base_url=base_url,
            api_key_env_var=api_key_env_var,
            api_key_override=api_key or None,
            allow_local_http_dev=allow_local_http,
            require_api_key=requires_api_key,
        )
        client = OpenAICompatibleLLMClient(cfg)
        res = client.test_connection()
        res["message"] = redact_api_secrets(str(res.get("message") or ""), extra_secrets=extra_secrets)
        return res
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "status_code": getattr(exc, "status_code", None),
            "model": model,
            "message": redact_api_secrets(str(exc), extra_secrets=extra_secrets),
        }


def _print_connection_test_result(conn_res: dict[str, Any]) -> None:
    """Render masked pass/fail diagnostics for an endpoint connection probe."""
    ok = bool(conn_res.get("ok"))
    status_code = conn_res.get("status_code")
    model_name = markup_escape(str(conn_res.get("model") or ""))
    msg = markup_escape(str(conn_res.get("message") or ""))
    code_note = f" (HTTP {status_code})" if status_code is not None else ""
    if ok:
        stdout_console.print(
            Panel(
                f"[bold green]CONNECTION OK[/bold green]{code_note} | model={model_name} | reply: {msg}",
                title="NullForge Endpoint Probe",
                border_style="green",
            )
        )
    else:
        stderr_console.print(
            Panel(
                f"[bold red]CONNECTION FAILED[/bold red]{code_note} | model={model_name} | {msg}",
                title="NullForge Endpoint Probe",
                border_style="red",
            )
        )


def _configure_environment(
    *,
    provider: str | None,
    model: str | None,
    base_url: str | None,
    api_key: str | None,
    api_key_env_var: str | None,
    env_file: Path | None,
    non_interactive: bool,
    test_endpoint: bool = False,
) -> None:
    """Configure LLM provider, endpoint URL, model, and masked API key into `.env`."""
    load_env_file(env_file)
    available = ", ".join(PROVIDER_PRESETS.keys())

    raw_provider = clean_placeholder_value(provider)
    env_provider = clean_placeholder_value(os.environ.get("NULLFORGE_PROVIDER")) or "openai"

    if non_interactive:
        chosen_provider = (raw_provider or env_provider).lower()
    else:
        default_provider = (raw_provider or env_provider).lower()
        if default_provider not in PROVIDER_PRESETS:
            default_provider = "openai"
        stdout_console.print(
            Panel.fit(
                f"Available providers: [cyan]{markup_escape(available)}[/cyan]\n"
                "[dim]Keys are written atomically to `.env` on the trusted host "
                "(blocked inside Zero-Trust sandboxes).[/dim]",
                title="NullForge Setup",
                border_style="cyan",
            )
        )
        if provider is not None:
            chosen_provider = (raw_provider or default_provider).lower()
        else:
            chosen_provider = (
                clean_placeholder_value(typer.prompt("Provider", default=default_provider))
                or default_provider
            ).lower()

    if chosen_provider not in PROVIDER_PRESETS:
        _render_cli_error(
            title="Invalid Provider",
            reason=f"Unsupported provider {chosen_provider!r}. Choose from: {available}.",
            usage="nullforge setup --provider openai",
        )
        raise typer.Exit(code=2)

    preset = PROVIDER_PRESETS[chosen_provider]
    if model is not None:
        chosen_model = clean_placeholder_value(model) or preset.default_model
    elif non_interactive:
        chosen_model = preset.default_model
    else:
        chosen_model = (
            clean_placeholder_value(typer.prompt("Model", default=preset.default_model))
            or preset.default_model
        )

    if base_url is not None:
        chosen_base_url = clean_placeholder_value(base_url) or preset.base_url
    elif non_interactive:
        chosen_base_url = preset.base_url
    else:
        chosen_base_url = (
            clean_placeholder_value(typer.prompt("API Base URL", default=preset.base_url))
            or preset.base_url
        )

    try:
        validated_url = validate_llm_endpoint_url(
            chosen_base_url,
            allow_local_http_dev=preset.allow_local_http or chosen_base_url.startswith("http://"),
        )
    except ValueError as exc:
        _render_cli_error(
            title="Invalid Endpoint URL",
            reason=str(exc),
            usage="Provide an https:// endpoint or a local loopback http://127.0.0.1 URL for Ollama.",
        )
        raise typer.Exit(code=2) from exc

    chosen_key_env = clean_placeholder_value(api_key_env_var) or preset.api_key_env_var
    if not _ENV_KEY_VAR_RE.match(chosen_key_env):
        _render_cli_error(
            title="Invalid API Key Env Var",
            reason=f"Environment variable name {chosen_key_env!r} must match ^[A-Za-z_][A-Za-z0-9_]*$.",
            usage="Example: --api-key-env OPENAI_API_KEY",
        )
        raise typer.Exit(code=2)

    chosen_key = ""
    if api_key is not None:
        cleaned_key = clean_placeholder_value(api_key)
        if cleaned_key:
            try:
                chosen_key = sanitize_and_validate_api_key(cleaned_key)
            except ValueError as exc:
                _render_cli_error(
                    title="Invalid API Key",
                    reason=str(exc),
                    usage="Provide a single valid ASCII API key without whitespace.",
                )
                raise typer.Exit(code=2) from exc
    elif not non_interactive and preset.requires_api_key:
        existing_set = bool(os.environ.get(chosen_key_env, "").strip())
        prompt_label = (
            f"{chosen_key_env} (Enter to keep existing)"
            if existing_set
            else f"{chosen_key_env} (hidden, Enter to skip)"
        )
        while True:
            raw_key = typer.prompt(
                prompt_label,
                default="",
                hide_input=True,
                show_default=False,
            )
            cleaned_key = clean_placeholder_value(raw_key)
            if not cleaned_key:
                chosen_key = ""
                break
            try:
                chosen_key = sanitize_and_validate_api_key(cleaned_key)
                break
            except ValueError as exc:
                stderr_console.print(
                    f"[bold red]Invalid API key:[/bold red] {markup_escape(str(exc))}"
                )

    updates: dict[str, str] = {
        "NULLFORGE_PROVIDER": chosen_provider,
        "NULLFORGE_MODEL": chosen_model,
        "NULLFORGE_BASE_URL": validated_url,
        "NULLFORGE_API_KEY_ENV": chosen_key_env,
    }
    if chosen_key:
        updates[chosen_key_env] = chosen_key

    written_path = write_env_file(updates, env_file=env_file)

    effective_key = chosen_key or clean_placeholder_value(os.environ.get(chosen_key_env, ""))
    key_summary = (
        "Not required (local loopback)"
        if not preset.requires_api_key
        else (
            format_masked_key_preview(effective_key)
            if effective_key
            else "Not set (offline SCRIPTED PLANNER active)"
        )
    )
    summary_table = Table(title="NullForge Configuration Saved", expand=True)
    summary_table.add_column("Setting", style="cyan", no_wrap=True)
    summary_table.add_column("Value", style="white")
    summary_table.add_row("Env File", Text(str(written_path)))
    summary_table.add_row("Provider", Text(f"{preset.display_name} ({chosen_provider})"))
    summary_table.add_row("Model", Text(chosen_model))
    summary_table.add_row("Base URL", Text(validated_url))
    summary_table.add_row("API Key Env Var", Text(chosen_key_env))
    summary_table.add_row("API Key Status", Text(key_summary))
    stdout_console.print(summary_table)

    live_configured = (not preset.requires_api_key) or bool(effective_key)
    should_test = test_endpoint
    if (
        not should_test
        and not non_interactive
        and live_configured
        and os.environ.get("NULLFORGE_NO_PROMPT", "").strip() != "1"
        and sys.stdin.isatty()
        and stdout_console.is_terminal
    ):
        try:
            should_test = typer.confirm("Test endpoint connection now?", default=False)
        except (EOFError, KeyboardInterrupt, typer.Abort):
            should_test = False

    if should_test:
        if not live_configured:
            _print_connection_test_result(
                {
                    "ok": False,
                    "status_code": None,
                    "model": chosen_model,
                    "message": f"Skipped: {chosen_key_env} is not set.",
                }
            )
            raise typer.Exit(code=1)
        conn_res = _probe_llm_connection(
            model=chosen_model,
            base_url=validated_url,
            api_key_env_var=chosen_key_env,
            api_key=effective_key,
            allow_local_http=preset.allow_local_http or validated_url.startswith("http://"),
            requires_api_key=preset.requires_api_key,
        )
        _print_connection_test_result(conn_res)
        if not conn_res.get("ok"):
            raise typer.Exit(code=1)


@app.command("setup")
def setup_command(
    provider: Annotated[
        str | None,
        typer.Option("--provider", help="Provider preset (openai, gemini, groq, openrouter, ollama, custom)."),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="LLM model identifier."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="OpenAI-compatible chat completions URL."),
    ] = None,
    api_key: Annotated[
        str | None,
        typer.Option("--api-key", help="API key value (avoid shell history in shared environments; omit to prompt securely)."),
    ] = None,
    api_key_env: Annotated[
        str | None,
        typer.Option("--api-key-env", help="Environment variable name to store the key under."),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Target .env file path (defaults to ./.env)."),
    ] = None,
    non_interactive: Annotated[
        bool,
        typer.Option("--non-interactive", help="Skip interactive prompts and apply flags/defaults directly."),
    ] = False,
    test: Annotated[
        bool,
        typer.Option("--test/--no-test", help="Probe configured LLM endpoint after saving."),
    ] = False,
) -> None:
    """Interactive setup wizard for LLM provider, model, endpoint, and `.env` API key."""
    _configure_environment(
        provider=provider,
        model=model,
        base_url=base_url,
        api_key=api_key,
        api_key_env_var=api_key_env,
        env_file=env_file,
        non_interactive=non_interactive,
        test_endpoint=test,
    )


@app.command("init")
def init_command(
    provider: Annotated[
        str | None,
        typer.Option("--provider", help="Provider preset (openai, gemini, groq, openrouter, ollama, custom)."),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="LLM model identifier."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="OpenAI-compatible chat completions URL."),
    ] = None,
    api_key: Annotated[
        str | None,
        typer.Option("--api-key", help="API key value (omit to prompt securely)."),
    ] = None,
    api_key_env: Annotated[
        str | None,
        typer.Option("--api-key-env", help="Environment variable name to store the key under."),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Target .env file path (defaults to ./.env)."),
    ] = None,
    non_interactive: Annotated[
        bool,
        typer.Option("--non-interactive", help="Skip interactive prompts and apply flags/defaults directly."),
    ] = False,
    test: Annotated[
        bool,
        typer.Option("--test/--no-test", help="Probe configured LLM endpoint after saving."),
    ] = False,
) -> None:
    """Alias for ``nullforge setup``."""
    _configure_environment(
        provider=provider,
        model=model,
        base_url=base_url,
        api_key=api_key,
        api_key_env_var=api_key_env,
        env_file=env_file,
        non_interactive=non_interactive,
        test_endpoint=test,
    )


@app.command("doctor")
def doctor_command(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable diagnostic report."),
    ] = False,
    provider: Annotated[
        str | None,
        typer.Option("--provider", help="Check runtime resolution against a specific provider."),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Check runtime resolution against a specific model."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Check runtime resolution against a specific base URL."),
    ] = None,
    api_key_env: Annotated[
        str | None,
        typer.Option("--api-key-env", help="Check runtime resolution against a specific key env var."),
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option("--env-file", help="Load a specific .env file before running diagnostics."),
    ] = None,
    test: Annotated[
        bool,
        typer.Option("--test/--no-test", help="Probe configured LLM endpoint connectivity."),
    ] = False,
) -> None:
    """Check Python version, packages, container runtimes, LLM config, fixtures, and TTY."""
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 11)

    pkg_checks: dict[str, dict[str, Any]] = {}
    for mod_name, dist_name in (
        ("textual", "textual"),
        ("rich", "rich"),
        ("typer", "typer"),
        ("yaml", "PyYAML"),
        ("mcp", "mcp"),
        ("fastapi", "fastapi"),
        ("pytest", "pytest"),
    ):
        try:
            ver = importlib.metadata.version(dist_name)
            pkg_checks[mod_name] = {"ok": True, "version": ver}
        except importlib.metadata.PackageNotFoundError:
            pkg_checks[mod_name] = {"ok": False, "version": None}

    bins = {name: shutil.which(name) for name in ("git", "node", "docker", "podman", "bwrap")}
    runtime_info = detect_sandbox_runtime(verify_daemon=True)

    policy_status = "OK"
    policy_path: str | None = None
    loaded_policy: NullForgePolicy | None = None
    try:
        loaded_policy = load_policy()
        policy_path = loaded_policy.source_path
    except Exception as exc:  # noqa: BLE001
        policy_status = f"ERROR: {exc}"

    settings = resolve_runtime_settings(
        provider=provider,
        model=model,
        base_url=base_url,
        api_key_env_var=api_key_env,
        policy=loaded_policy,
        env_file=env_file,
    )
    api_key_set = bool(settings.api_key)
    live_ready = settings.live_llm_ready
    conn_test: dict[str, Any] | None = None
    if test:
        if live_ready:
            conn_test = _probe_llm_connection(
                model=settings.model,
                base_url=settings.base_url,
                api_key_env_var=settings.api_key_env_var,
                api_key=settings.api_key,
                allow_local_http=settings.allow_local_http,
                requires_api_key=settings.requires_api_key,
            )
        else:
            conn_test = {
                "ok": False,
                "status_code": None,
                "model": settings.model,
                "message": f"Skipped: {settings.api_key_env_var} is not configured.",
            }

    root = _resolve_project_root()
    fixtures_dir = root / "fixtures"
    fixtures = (
        sorted(p.name for p in fixtures_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
        if fixtures_dir.is_dir()
        else []
    )

    core_ok = py_ok and all(info["ok"] for info in pkg_checks.values()) and policy_status == "OK"
    overall_ok = core_ok and (conn_test is None or bool(conn_test.get("ok")))
    report = {
        "core_ready": core_ok,
        "python": {"version": py_ver, "ok": py_ok},
        "packages": pkg_checks,
        "binaries": bins,
        "sandbox": runtime_info,
        "llm": {
            "provider": settings.provider,
            "api_key_env_var": settings.api_key_env_var,
            "api_key_set": api_key_set,
            "openai_api_key_set": bool(os.environ.get("OPENAI_API_KEY", "").strip()),
            "live_llm_ready": live_ready,
            "requires_api_key": settings.requires_api_key,
            "default_planner_mode": settings.planner_mode if live_ready else "SCRIPTED PLANNER (offline)",
            "model": settings.model,
            "base_url": settings.base_url,
            "env_file": settings.env_file,
            **({"connection_test": conn_test} if conn_test is not None else {}),
        },
        "policy": {"status": policy_status, "source": policy_path},
        "fixtures": fixtures,
        "terminal": {
            "tty": bool(sys.stdout.isatty()),
            "encoding": sys.stdout.encoding or "unknown",
            "no_color": bool(os.environ.get("NO_COLOR")),
            "ascii_forced": bool(os.environ.get("NULLFORGE_ASCII")),
        },
        "documentation": {
            "quick_start": "README.md#quick-start",
            "security": "SECURITY.md",
            "submission": "docs/SUBMISSION.md",
            "windows_testing": "docs/WINDOWS_TESTING.md",
        },
    }

    if json_output:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        table = Table(title="NullForge Environment Doctor", expand=True)
        table.add_column("Component", style="cyan", no_wrap=True)
        table.add_column("Status", style="bold", no_wrap=True)
        table.add_column("Detail", style="white")

        table.add_row("Python >= 3.11", "[green]OK[/green]" if py_ok else "[red]FAIL[/red]", Text(py_ver))
        for mod, info in pkg_checks.items():
            table.add_row(
                f"pkg:{mod}",
                "[green]OK[/green]" if info["ok"] else "[red]MISSING[/red]",
                Text(str(info["version"] or "not installed")),
            )
        for bname, bpath in bins.items():
            status = "[green]FOUND[/green]" if bpath else "[yellow]MISSING[/yellow]"
            table.add_row(f"bin:{bname}", status, Text(bpath or "(not in PATH)"))
        sb_badge = (
            "[yellow]WEAK ISOLATION[/yellow]" if runtime_info["weak_isolation"] else "[green]HARDENED[/green]"
        )
        table.add_row("Sandbox Mode", sb_badge, Text(str(runtime_info["label"])))
        if live_ready:
            llm_detail = (
                f"{settings.provider} | model={settings.model} | "
                f"{'local loopback' if not settings.requires_api_key else f'{settings.api_key_env_var} configured'}"
            )
        else:
            llm_detail = (
                f"{settings.provider} | {settings.api_key_env_var} unset "
                "(offline scripted mode; run `nullforge setup`)"
            )
        table.add_row(
            "Planner Mode",
            "[green]LIVE LLM[/green]" if live_ready else "[yellow]OFFLINE SCRIPTED[/yellow]",
            Text(llm_detail),
        )
        if conn_test is not None:
            ct_ok = bool(conn_test.get("ok"))
            ct_code = conn_test.get("status_code")
            ct_prefix = f"HTTP {ct_code} | " if ct_code is not None else ""
            table.add_row(
                "LLM Endpoint Probe",
                "[green]OK[/green]" if ct_ok else "[red]FAIL[/red]",
                Text(f"{ct_prefix}{conn_test.get('message', '')}"),
            )
        table.add_row(
            "Env File (.env)",
            "[green]FOUND[/green]" if settings.env_file else "[dim]NONE[/dim]",
            Text(settings.env_file or "(none loaded; run `nullforge setup` to create)"),
        )
        table.add_row(
            "Policy (nullforge.yml)",
            "[green]OK[/green]" if policy_status == "OK" else "[red]ERROR[/red]",
            Text(str(policy_path or policy_status)),
        )
        table.add_row(
            "Fixtures",
            "[green]OK[/green]" if fixtures else "[red]NONE[/red]",
            Text(f"{len(fixtures)} bundled: {', '.join(fixtures)}"),
        )
        table.add_row(
            "Documentation",
            "[blue]INFO[/blue]",
            Text("README.md#quick-start | SECURITY.md | docs/SUBMISSION.md | docs/WINDOWS_TESTING.md"),
        )
        stdout_console.print(table)

    if not overall_ok:
        raise typer.Exit(code=1)


def main() -> None:
    """Console script entry point for ``nullforge``."""
    app()


if __name__ == "__main__":
    app()
