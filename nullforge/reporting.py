"""Report exporters for NullForge: Markdown, self-contained HTML, and SARIF 2.1.0."""

from __future__ import annotations

import difflib
import html
import json
from pathlib import Path
from typing import Any

from nullforge.agent.agent_loop import AgentLoopResult
from nullforge.agent.llm_client import redact_api_secrets
from nullforge.agent.logger import AuditChainVerificationResult, verify_audit_log
from nullforge.vault.sandbox import detect_sandbox_runtime


def _load_trace_records(trace_path: Path) -> list[dict[str, Any]]:
    if not trace_path.exists() or not trace_path.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in trace_path.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def build_report_model(
    trace_path: Path | str,
    *,
    result: AgentLoopResult | None = None,
    diff_before: str | None = None,
    diff_after: str | None = None,
    planner_mode: str | None = None,
    execution_id: str | None = None,
    checkpoint_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build a canonical report dictionary from ``trace.jsonl`` and optional ``AgentLoopResult``."""
    tpath = Path(trace_path).resolve()
    all_events = _load_trace_records(tpath)
    if tpath.is_dir():
        vr = AuditChainVerificationResult(
            valid=False,
            record_count=0,
            execution_ids=(),
            error=f"Audit log path is a directory, not a file: {tpath}",
            chain_valid=False,
            checkpoint_status="unavailable",
        )
    else:
        vr = verify_audit_log(tpath, allow_empty=True, checkpoint_path=checkpoint_path)
    runtime_info = detect_sandbox_runtime(verify_daemon=False)

    root_prev_hash = str(all_events[0].get("prev_hash") or "") if all_events else ""
    first_record_hash = str(all_events[0].get("record_hash") or "") if all_events else ""
    tail_hash = str(all_events[-1].get("record_hash") or "") if all_events else ""

    resolved_execution_id = ""
    if isinstance(execution_id, str) and execution_id.strip():
        resolved_execution_id = execution_id.strip()
    elif result is not None and result.execution_id:
        resolved_execution_id = result.execution_id
    else:
        for ev in reversed(all_events):
            cand = ev.get("execution_id")
            if isinstance(cand, str) and cand.strip():
                resolved_execution_id = cand.strip()
                break
    if not resolved_execution_id:
        resolved_execution_id = "unknown"

    if resolved_execution_id != "unknown":
        events = [
            ev
            for ev in all_events
            if str(ev.get("execution_id") or "").strip() == resolved_execution_id
        ]
    else:
        events = list(all_events)

    target_file = result.target_file if result is not None else ""
    if not target_file:
        for ev in events:
            res_map = ev.get("result")
            if isinstance(res_map, dict) and isinstance(res_map.get("target_file"), str):
                target_file = res_map["target_file"]
                break
        if not target_file:
            for ev in events:
                if ev.get("event_type") == "tool_execution" and ev.get("tool_name") in {
                    "read_file",
                    "patch_src_file",
                }:
                    args_map = ev.get("tool_arguments")
                    if isinstance(args_map, dict) and isinstance(args_map.get("file_path"), str):
                        target_file = args_map["file_path"]
                        break
        if not target_file:
            target_file = "unknown"

    inferred_mode = planner_mode or "UNKNOWN"
    for ev in events:
        c = str(ev.get("content") or "")
        if "[SCRIPTED PLANNER]" in c:
            inferred_mode = "SCRIPTED PLANNER"
            break
        if "[LIVE LLM]" in c:
            inferred_mode = "LIVE LLM"
            break

    status = result.status.value if result is not None else "UNKNOWN"
    termination_reason = (result.termination_reason or "") if result is not None else ""
    initial_exploit = result.initial_exploit_succeeded if result is not None else None
    post_patch_exploit = result.post_patch_exploit_succeeded if result is not None else None
    tests_passed = result.tests_passed if result is not None else None
    patched_files = list(result.patched_files) if result is not None else []
    attempts_used = result.attempts_used if result is not None else 0

    if result is None and events:
        saw_patch = False
        max_iter = 0
        remediated_attempts: int | None = None
        initial_exploit = False

        for ev in events:
            it_val = ev.get("iteration")
            if isinstance(it_val, int) and not isinstance(it_val, bool):
                max_iter = max(max_iter, it_val)

            et_ev = str(ev.get("event_type") or "")
            if et_ev == "exploit_confirmed":
                initial_exploit = True
            elif et_ev == "breach_unproven":
                initial_exploit = False
            elif et_ev == "remediation_verified":
                res_map = ev.get("result")
                if isinstance(res_map, dict):
                    att = res_map.get("attempts_used")
                    if isinstance(att, int) and not isinstance(att, bool):
                        remediated_attempts = att
            elif et_ev == "tool_execution":
                tname = str(ev.get("tool_name") or "")
                res_map = ev.get("result") if isinstance(ev.get("result"), dict) else {}
                args_map = (
                    ev.get("tool_arguments") if isinstance(ev.get("tool_arguments"), dict) else {}
                )
                if tname == "patch_src_file" and ev.get("success") is True:
                    saw_patch = True
                    fp = args_map.get("file_path")
                    if isinstance(fp, str) and fp:
                        patched_files.append(fp)
                elif (
                    tname == "execute_exploit"
                    and res_map.get("status") == "completed"
                    and isinstance(res_map.get("exploit_succeeded"), bool)
                ):
                    if str(ev.get("state") or "") == "REVERIFYING_EXPLOIT" or saw_patch:
                        post_patch_exploit = res_map["exploit_succeeded"]
                    else:
                        initial_exploit = res_map["exploit_succeeded"]
                elif (
                    tname == "run_test_suite"
                    and res_map.get("status") in {"completed", "passed"}
                    and isinstance(res_map.get("passed"), bool)
                ):
                    tests_passed = bool(res_map["passed"]) and res_map.get("exit_code") == 0

        attempts_used = remediated_attempts if remediated_attempts is not None else max_iter

        terminal_event_types = {
            "remediation_verified",
            "breach_unproven",
            "tripwire_abort",
            "killed_by_operator",
            "inconclusive_termination",
            "max_attempts_exceeded",
            "error_termination",
            "CIRCUIT_BREAKER_TRIPPED",
        }
        term_ev = next(
            (ev for ev in reversed(events) if str(ev.get("event_type") or "") in terminal_event_types),
            events[-1],
        )
        et = str(term_ev.get("event_type") or "")
        termination_reason = str(
            term_ev.get("termination_reason") or term_ev.get("reason") or ""
        )

        if et == "remediation_verified":
            status = "REMEDIATED"
            termination_reason = termination_reason or "REMEDIATED"
            initial_exploit = True
            post_patch_exploit = False
            tests_passed = True
        elif et == "breach_unproven":
            status = "BREACH_UNPROVEN"
            termination_reason = termination_reason or "BREACH_UNPROVEN"
            initial_exploit = False
        elif et == "max_attempts_exceeded":
            status = "MAX_ATTEMPTS_EXCEEDED"
            termination_reason = termination_reason or "MAX_ITERATIONS_EXCEEDED"
        elif et == "inconclusive_termination":
            status = "INCONCLUSIVE"
            termination_reason = termination_reason or "INCONCLUSIVE"
        elif et == "error_termination":
            status = "ERROR"
            termination_reason = termination_reason or str(
                term_ev.get("error_category") or "UNKNOWN_ERROR"
            )
        elif et == "tripwire_abort":
            status = "TRIPWIRE_ABORTED"
            termination_reason = termination_reason or "TRIPWIRE_EXCEPTION"
        elif et == "killed_by_operator":
            termination_reason = termination_reason or "KILLED_BY_OPERATOR"
            status = (
                "MAX_ATTEMPTS_EXCEEDED"
                if termination_reason == "BUDGET_EXCEEDED"
                else "TRIPWIRE_ABORTED"
            )
        elif et == "CIRCUIT_BREAKER_TRIPPED":
            if termination_reason == "TRIPWIRE_EXCEPTION":
                status = "TRIPWIRE_ABORTED"
            elif termination_reason in {"MAX_ITERATIONS_EXCEEDED", "BUDGET_EXCEEDED"}:
                status = "MAX_ATTEMPTS_EXCEEDED"
            else:
                status = "ERROR"
        else:
            status = str(term_ev.get("status") or "UNKNOWN").upper()

    if status == "REMEDIATED":
        verdict = "BREACH CONFIRMED -> BLOCKED (VERIFIED)"
    elif status == "BREACH_UNPROVEN":
        verdict = "BREACH UNPROVEN"
    elif termination_reason == "KILLED_BY_OPERATOR":
        verdict = "KILLED_BY_OPERATOR (ABORTED)"
    elif termination_reason:
        verdict = f"{status} ({termination_reason})"
    else:
        verdict = status

    unified_diff = ""
    if diff_before is not None and diff_after is not None and diff_before != diff_after:
        unified_diff = "".join(
            difflib.unified_diff(
                diff_before.splitlines(keepends=True),
                diff_after.splitlines(keepends=True),
                fromfile=f"a/{target_file}",
                tofile=f"b/{target_file}",
            )
        )

    timeline = [
        {
            "seq": idx + 1,
            "timestamp": str(ev.get("timestamp") or ""),
            "state": str(ev.get("state") or ""),
            "event_type": str(ev.get("event_type") or ""),
            "ui_type": str(ev.get("type") or ""),
            "content": redact_api_secrets(str(ev.get("content") or "")),
            "record_hash": str(ev.get("record_hash") or ""),
        }
        for idx, ev in enumerate(events)
    ]

    return {
        "execution_id": resolved_execution_id,
        "planner_mode": inferred_mode,
        "isolation_mode": str(runtime_info.get("label", "unknown")),
        "target_file": target_file,
        "trace_path": str(tpath),
        "status": status,
        "verdict": verdict,
        "termination_reason": termination_reason,
        "attempts_used": attempts_used,
        "initial_exploit_succeeded": initial_exploit,
        "post_patch_exploit_succeeded": post_patch_exploit,
        "tests_passed": tests_passed,
        "patched_files": patched_files,
        "hash_chain": {
            "valid": vr.valid,
            "record_count": vr.record_count,
            "root_prev_hash": root_prev_hash,
            "first_record_hash": first_record_hash,
            "tail_record_hash": tail_hash,
            "checkpoint_status": vr.checkpoint_status,
            "error": vr.error,
        },
        "diff": redact_api_secrets(unified_diff),
        "timeline": timeline,
    }


def render_markdown_report(model: dict[str, Any]) -> str:
    """Render a structured Markdown proof & hash-chain audit report."""
    hc = model["hash_chain"]
    seal_word = "VERIFIED" if hc["valid"] else "BROKEN"
    patched = ", ".join(model["patched_files"]) if model["patched_files"] else "(none)"
    lines = [
        f"# NullForge Security Audit Dossier (`{model['execution_id']}`)",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Verdict** | `{model['verdict']}` |",
        f"| **Planner Mode** | `{model['planner_mode']}` |",
        f"| **Sandbox Isolation** | `{model['isolation_mode']}` |",
        f"| **Target** | `{model['target_file']}` |",
        f"| **Initial Exploit** | `{model['initial_exploit_succeeded']}` |",
        f"| **Post-Patch Exploit** | `{model['post_patch_exploit_succeeded']}` |",
        f"| **Unit Tests Passed** | `{model['tests_passed']}` |",
        f"| **Patched Files** | `{patched}` |",
        f"| **Audit Hash Chain** | `{seal_word}` ({hc['record_count']} records) |",
        f"| **Root Hash** | `{hc['first_record_hash']}` |",
        f"| **Tail Hash** | `{hc['tail_record_hash']}` |",
        "",
        "## Execution Timeline",
        "",
        "| # | Timestamp | State | Event Type | Type | Summary |",
        "| ---: | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in model["timeline"]:
        summary = item["content"].replace("|", "\\|").replace("\n", " ")[:180]
        lines.append(
            f"| {item['seq']} | `{item['timestamp']}` | `{item['state']}` | "
            f"`{item['event_type']}` | `{item['ui_type']}` | {summary} |"
        )
    if model.get("diff"):
        lines.extend(["", "## Remediation Unified Diff", "", "```diff", model["diff"].rstrip(), "```"])
    lines.append("")
    return "\n".join(lines)


def render_html_report(model: dict[str, Any]) -> str:
    """Render a self-contained single-file dark HTML security report."""
    hc = model["hash_chain"]
    status = model["status"]
    badge_bg = "#14532d" if status == "REMEDIATED" else ("#7f1d1d" if "ABORT" in status else "#78350f")
    rows_html = "\n".join(
        f"<tr><td>{it['seq']}</td><td><code>{html.escape(it['timestamp'])}</code></td>"
        f"<td><code>{html.escape(it['state'])}</code></td>"
        f"<td><code>{html.escape(it['event_type'])}</code></td>"
        f"<td>{html.escape(it['content'])}</td>"
        f"<td><code>{html.escape(it['record_hash'][:16])}…</code></td></tr>"
        for it in model["timeline"]
    )
    diff_section = (
        f"<h2>Remediation Unified Diff</h2><pre class='diff'>{html.escape(model['diff'])}</pre>"
        if model.get("diff")
        else ""
    )
    chain_badge = "VERIFIED" if hc["valid"] else "BROKEN"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NullForge Audit Report - {html.escape(str(model['execution_id']))}</title>
<style>
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: #0b101b; color: #e2e8f0; margin: 24px; }}
  .card {{ background: #111827; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 18px; }}
  .badge {{ display: inline-block; padding: 4px 10px; border-radius: 4px; background: {badge_bg}; color: #fff; font-weight: bold; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border-bottom: 1px solid #1e293b; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ color: #38bdf8; }}
  pre.diff {{ background: #020617; border: 1px solid #1e293b; padding: 12px; overflow-x: auto; border-radius: 6px; }}
  code {{ color: #93c5fd; }}
</style>
</head>
<body>
  <div class="card">
    <h1>NullForge Security Audit Dossier</h1>
    <p><span class="badge">{html.escape(str(model['verdict']))}</span> &nbsp; Run ID: <code>{html.escape(str(model['execution_id']))}</code></p>
    <p>Planner: <strong>{html.escape(str(model['planner_mode']))}</strong> | Isolation: <code>{html.escape(str(model['isolation_mode']))}</code> | Target: <code>{html.escape(str(model['target_file']))}</code></p>
    <p>Proof: Initial Exploit = <code>{html.escape(str(model['initial_exploit_succeeded']))}</code> | Post-Patch Exploit = <code>{html.escape(str(model['post_patch_exploit_succeeded']))}</code> | Tests Passed = <code>{html.escape(str(model['tests_passed']))}</code></p>
    <p>Hash Chain: <strong>{chain_badge}</strong> ({hc['record_count']} records)<br>
       Root Hash: <code>{html.escape(str(hc['first_record_hash']))}</code><br>
       Tail Hash: <code>{html.escape(str(hc['tail_record_hash']))}</code></p>
  </div>
  {diff_section}
  <div class="card">
    <h2>Execution Timeline</h2>
    <table>
      <thead><tr><th>#</th><th>Timestamp</th><th>State</th><th>Event</th><th>Detail</th><th>Hash</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</body>
</html>
"""


def render_sarif_report(model: dict[str, Any]) -> dict[str, Any]:
    """Render a SARIF 2.1.0 dictionary compatible with GitHub Code Scanning."""
    status = model["status"]
    if status == "REMEDIATED":
        rule_id = "NF-REMEDIATED"
        level = "note"
        msg = (
            f"Exploit confirmed and verified blocked after Zero-Trust remediation on "
            f"{model['target_file']} (tests_passed={model['tests_passed']})."
        )
    elif status == "TRIPWIRE_ABORTED":
        rule_id = "NF-TRIPWIRE"
        level = "error"
        msg = (
            f"Security perimeter tripwire triggered ({model['termination_reason'] or 'TRIPWIRE'}) "
            f"while processing {model['target_file']}."
        )
    elif status == "MAX_ATTEMPTS_EXCEEDED":
        rule_id = "NF-BREAKER"
        level = "warning"
        msg = f"3-strike circuit breaker tripped on {model['target_file']}."
    else:
        rule_id = "NF-UNPROVEN"
        level = "note" if status == "BREACH_UNPROVEN" else "warning"
        msg = f"NullForge finished with status {status} on {model['target_file']}."

    hc = model["hash_chain"]
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NullForge",
                        "informationUri": "https://github.com/nullforge/nullforge",
                        "rules": [
                            {
                                "id": "NF-REMEDIATED",
                                "name": "ZeroTrustVulnerabilityRemediated",
                                "shortDescription": {"text": "Vulnerability exploited, patched, and verified safe"},
                            },
                            {
                                "id": "NF-TRIPWIRE",
                                "name": "ZeroTrustPerimeterTripwire",
                                "shortDescription": {"text": "Adversarial injection or perimeter violation blocked"},
                            },
                            {
                                "id": "NF-BREAKER",
                                "name": "CircuitBreakerTripped",
                                "shortDescription": {"text": "Remediation halted after maximum failed attempts"},
                            },
                            {
                                "id": "NF-UNPROVEN",
                                "name": "BreachUnprovenOrInconclusive",
                                "shortDescription": {"text": "Vulnerability unproven or execution inconclusive"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": level,
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": str(model["target_file"])},
                                }
                            }
                        ],
                        "properties": {
                            "execution_id": model["execution_id"],
                            "planner_mode": model["planner_mode"],
                            "isolation_mode": model["isolation_mode"],
                            "hash_chain_valid": hc["valid"],
                            "root_hash": hc["first_record_hash"],
                            "tail_hash": hc["tail_record_hash"],
                        },
                    }
                ],
            }
        ],
    }


def export_report(
    trace_path: Path | str,
    *,
    fmt: str,
    output_path: Path | str,
    result: AgentLoopResult | None = None,
    diff_before: str | None = None,
    diff_after: str | None = None,
    planner_mode: str | None = None,
    execution_id: str | None = None,
    checkpoint_path: str | Path | None = None,
) -> Path:
    """Export ``trace_path`` to ``md``, ``html``, or ``sarif`` on disk."""
    norm_fmt = fmt.strip().lower()
    if norm_fmt in {"markdown", "md"}:
        ext_fmt = "md"
    elif norm_fmt == "html":
        ext_fmt = "html"
    elif norm_fmt == "sarif":
        ext_fmt = "sarif"
    else:
        raise ValueError(f"Unsupported report format {fmt!r}; expected md, html, or sarif.")

    model = build_report_model(
        trace_path,
        result=result,
        diff_before=diff_before,
        diff_after=diff_after,
        planner_mode=planner_mode,
        execution_id=execution_id,
        checkpoint_path=checkpoint_path,
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if ext_fmt == "md":
        out.write_text(render_markdown_report(model), encoding="utf-8")
    elif ext_fmt == "html":
        out.write_text(render_html_report(model), encoding="utf-8")
    else:
        out.write_text(json.dumps(render_sarif_report(model), indent=2) + "\n", encoding="utf-8")
    return out


__all__ = [
    "build_report_model",
    "export_report",
    "render_html_report",
    "render_markdown_report",
    "render_sarif_report",
]
