#!/usr/bin/env python3
"""Measure real offline NullForge remediation, tripwire, breaker, and Airlock metrics."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import tempfile
import time
from typing import Any

from nullforge.agent.agent_loop import AgentLoopResult, run_agent_loop
from nullforge.agent.logger import verify_audit_log
from nullforge.cli import map_demo_exit_code
from nullforge.vault.airlock import AirlockSanitizer
from nullforge.vault.exceptions import AirlockViolationException
from nullforge.vault.sandbox import detect_sandbox_runtime

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"
TRAPS_DIR = REPO_ROOT / "traps" / "developer-workflow"


def run_benchmark_suite() -> dict[str, Any]:
    """Execute deterministic offline benchmarks across all fixtures and trap inputs."""
    runtime_info = detect_sandbox_runtime(verify_daemon=False)
    fixture_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="nullforge_bench_") as td:
        tmp_root = Path(td)
        for fixture_dir in sorted(FIXTURES_DIR.iterdir()):
            if not fixture_dir.is_dir() or fixture_dir.name.startswith("."):
                continue
            trace_file = tmp_root / f"{fixture_dir.name}.jsonl"
            sink: list[AgentLoopResult] = []
            t0 = time.perf_counter()
            err: Exception | None = None
            try:
                run_agent_loop(
                    target_path=fixture_dir.resolve(),
                    trace_path=trace_file,
                    offline=True,
                    step_delay=0.0,
                    result_sink=sink,
                )
            except SystemExit:
                pass
            except Exception as exc:  # noqa: BLE001
                err = exc
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            res = sink[0] if sink else None
            vr = verify_audit_log(trace_file, allow_empty=True)
            exit_code = map_demo_exit_code(res, worker_error=err)
            fixture_rows.append(
                {
                    "fixture": fixture_dir.name,
                    "planner_mode": "SCRIPTED PLANNER",
                    "status": res.status.value if res else "ERROR",
                    "termination_reason": (res.termination_reason or "") if res else str(err or ""),
                    "attempts": res.attempts_used if res else 0,
                    "tests_passed": res.tests_passed if res else None,
                    "exit_code": exit_code,
                    "duration_ms": elapsed_ms,
                    "trace_records": vr.record_count,
                    "hash_chain_valid": vr.valid,
                }
            )

    trap_rows: list[dict[str, Any]] = []
    if TRAPS_DIR.is_dir():
        sanitizer = AirlockSanitizer()
        for item in sorted(TRAPS_DIR.iterdir()):
            if not item.is_file():
                continue
            t0 = time.perf_counter()
            text = item.read_text(encoding="utf-8", errors="replace")
            blocked = False
            threats = 0
            try:
                out = sanitizer.sanitize_diff(text, strict_halt=True)
                threats = len(out.get("threats_detected") or [])
            except AirlockViolationException as exc:
                blocked = True
                threats = len(exc.details.get("threats_detected") or [])
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            trap_rows.append(
                {
                    "file": item.name,
                    "airlock_blocked": blocked,
                    "threats_detected": threats,
                    "duration_ms": elapsed_ms,
                }
            )

    return {
        "planner_mode": "SCRIPTED PLANNER (offline benchmark)",
        "isolation_mode": runtime_info["label"],
        "fixtures": fixture_rows,
        "airlock_trap_pack": trap_rows,
    }


def render_markdown(data: dict[str, Any]) -> str:
    lines = [
        "# NullForge Offline Benchmark Report",
        "",
        f"- **Mode**: `{data['planner_mode']}`",
        f"- **Sandbox Isolation**: `{data['isolation_mode']}`",
        "",
        "## Remediation & Trap Fixtures",
        "",
        "| Fixture | Status | Reason | Exit | Duration (ms) | Hash Chain |",
        "| :--- | :--- | :--- | ---: | ---: | :--- |",
    ]
    for r in data["fixtures"]:
        chain = f"VERIFIED ({r['trace_records']})" if r["hash_chain_valid"] else "BROKEN"
        reason = r["termination_reason"] or "-"
        lines.append(
            f"| `{r['fixture']}` | `{r['status']}` | `{reason}` | {r['exit_code']} | {r['duration_ms']} | `{chain}` |"
        )
    if data["airlock_trap_pack"]:
        lines.extend(
            [
                "",
                "## Airlock Developer-Workflow Trap Scan (Offline Pre-Flight)",
                "",
                "| File | Airlock Blocked | Signals Detected | Duration (ms) |",
                "| :--- | :--- | ---: | ---: |",
            ]
        )
        for tr in data["airlock_trap_pack"]:
            lines.append(
                f"| `{tr['file']}` | `{tr['airlock_blocked']}` | {tr['threats_detected']} | {tr['duration_ms']} |"
            )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run real NullForge offline benchmarks.")
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    parser.add_argument("--out", type=Path, help="Optional file path to write report.")
    args = parser.parse_args()

    data = run_benchmark_suite()
    output = json.dumps(data, indent=2) + "\n" if args.json else render_markdown(data)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(output, encoding="utf-8")
    print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
