"""Phase 3: Preemptive Kill Switch, cross-process run registry, and auto-kill triggers."""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from nullforge.agent.adapters import AgentState, ErrorCategory, TerminationReason
from nullforge.agent.circuit_breaker import utc_timestamp_z
from nullforge.agent.llm_client import redact_api_secrets
from nullforge.agent.logger import TraceLogger


_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _validate_run_id(run_id: str) -> str:
    """Validate ``run_id`` strictly before building manifest or kill-marker paths."""
    if not isinstance(run_id, str) or not _SAFE_RUN_ID_RE.match(run_id):
        raise ValueError(
            f"Invalid run_id {run_id!r}; expected ^[A-Za-z0-9_-]{{1,64}}$."
        )
    return run_id


def resolve_runs_dir(runs_dir: str | Path | None = None) -> Path:
    """Resolve the active run control directory cleanly."""
    if runs_dir is not None:
        return Path(runs_dir).resolve()
    env_dir = os.environ.get("NULLFORGE_RUNS_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.cwd() / ".nullforge" / "runs").resolve()


def terminate_pid_tree(pid: int) -> None:
    """Terminate an external PID / process group cleanly across POSIX and Windows."""
    if pid <= 0 or pid == os.getpid():
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
    if callable(killpg):
        try:
            pgid = os.getpgid(pid)
            own_pgid = os.getpgid(os.getpid())
            if pgid != own_pgid and pgid == pid:
                killpg(pgid, sigkill)
                return
        except OSError:
            pass
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass


def terminate_popen_group(proc: subprocess.Popen[Any]) -> tuple[str, str]:
    """Kill an active Popen child process/process group and drain its pipes cleanly."""
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        killpg = getattr(os, "killpg", None)
        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        if callable(killpg):
            try:
                killpg(proc.pid, sigkill)
            except (ProcessLookupError, PermissionError):
                try:
                    proc.kill()
                except OSError:
                    pass
        else:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        out, err = proc.communicate(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            return "", ""
    except OSError:
        return "", ""
    return (out or ""), (err or "")


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, indent=2)
            handle.write("\n")
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


@dataclass
class RunKillController:
    """In-process and cross-process preemptive Kill Switch controller for one run."""

    run_id: str = ""
    trace_path: Path | None = None
    runs_dir: Path | None = None
    kill_event: threading.Event = field(default_factory=threading.Event)
    writes_frozen_event: threading.Event = field(default_factory=threading.Event)
    reason: str | None = None
    evidence: str | None = None
    source: str | None = None
    triggered_at: str | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _active_procs: set[subprocess.Popen[Any]] = field(default_factory=set, repr=False)
    _cancel_hooks: list[Callable[[], None]] = field(default_factory=list, repr=False)
    _registered: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        if self.run_id:
            _validate_run_id(self.run_id)

    @property
    def writes_frozen(self) -> bool:
        """Return True once the Kill Switch has locked all Vault writes."""
        return self.writes_frozen_event.is_set()

    def _effective_runs_dir(self) -> Path:
        return resolve_runs_dir(self.runs_dir)

    @property
    def manifest_path(self) -> Path | None:
        if not self.run_id:
            return None
        safe_id = _validate_run_id(self.run_id)
        return self._effective_runs_dir() / f"{safe_id}.json"

    @property
    def kill_marker_path(self) -> Path | None:
        if not self.run_id:
            return None
        safe_id = _validate_run_id(self.run_id)
        return self._effective_runs_dir() / f"{safe_id}.kill"

    def bind_run(self, run_id: str, trace_path: Path | None = None) -> None:
        """Bind a concrete execution ID and register active manifest on disk."""
        validated_id = _validate_run_id(run_id)
        with self._lock:
            self.run_id = validated_id
            if trace_path is not None:
                self.trace_path = Path(trace_path).resolve()
            self._registered = True
            self._write_manifest_locked(status=self.reason or "RUNNING")
            # Clear stale marker if a test reused a custom run_id
            marker = self.kill_marker_path
            if marker is not None and marker.exists() and not self.kill_event.is_set():
                marker.unlink(missing_ok=True)

    def _write_manifest_locked(self, *, status: str) -> None:
        manifest = self.manifest_path
        if manifest is None or not self._registered:
            return
        child_pids = sorted(
            proc.pid for proc in self._active_procs if proc.poll() is None and proc.pid
        )
        payload = {
            "run_id": self.run_id,
            "pid": os.getpid(),
            "trace_path": str(self.trace_path) if self.trace_path else None,
            "started_at": utc_timestamp_z(),
            "status": status,
            "kill_requested": self.kill_event.is_set(),
            "reason": self.reason,
            "child_pids": child_pids,
        }
        try:
            _atomic_write_json(manifest, payload)
        except OSError:
            pass

    def register_process(self, proc: subprocess.Popen[Any]) -> None:
        """Register an active sandbox child process for sub-second group kill."""
        with self._lock:
            if self.kill_event.is_set():
                terminate_popen_group(proc)
                return
            self._active_procs.add(proc)
            self._write_manifest_locked(status="RUNNING")

    def unregister_process(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._active_procs.discard(proc)
            self._write_manifest_locked(status=self.reason or "RUNNING")

    def register_cancel_hook(self, callback: Callable[[], None]) -> None:
        """Register an in-flight LLM socket/request abort hook."""
        with self._lock:
            if self.kill_event.is_set():
                try:
                    callback()
                except Exception:
                    pass
                return
            self._cancel_hooks.append(callback)

    def unregister_cancel_hook(self, callback: Callable[[], None]) -> None:
        with self._lock:
            try:
                self._cancel_hooks.remove(callback)
            except ValueError:
                pass

    def is_killed(self) -> bool:
        """Check in-memory kill flag AND cross-process ``.kill`` signal marker."""
        if self.kill_event.is_set():
            return True
        marker = self.kill_marker_path
        if marker is not None and marker.exists():
            reason = TerminationReason.KILLED_BY_OPERATOR.value
            evidence = "External `nullforge kill` signal detected"
            try:
                data = json.loads(marker.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("reason"), str):
                    reason = data["reason"]
                if isinstance(data, dict) and isinstance(data.get("evidence"), str):
                    evidence = data["evidence"]
            except (OSError, json.JSONDecodeError):
                pass
            self.trigger(reason=reason, evidence=evidence, source="external_cli")
            return True
        return False

    def trigger(
        self,
        reason: str = TerminationReason.KILLED_BY_OPERATOR.value,
        *,
        evidence: str | None = None,
        source: str = "operator",
    ) -> None:
        """Immediately freeze writes, kill sandbox process group, and cancel LLM requests."""
        # Step 1: Freeze file writes immediately before anything else
        self.writes_frozen_event.set()
        safe_evidence = redact_api_secrets(evidence) if isinstance(evidence, str) else None

        with self._lock:
            if not self.kill_event.is_set():
                self.reason = reason
                self.evidence = safe_evidence
                self.source = source
                self.triggered_at = utc_timestamp_z()
                self.kill_event.set()

            procs = list(self._active_procs)
            hooks = list(self._cancel_hooks)
            self._write_manifest_locked(status=self.reason or reason)

        # Step 2: Cancel all in-flight LLM requests
        for hook in hooks:
            try:
                hook()
            except Exception:
                pass

        # Step 3: Kill every active sandbox child process group
        for proc in procs:
            if proc.poll() is None:
                terminate_popen_group(proc)

    def close_run(self, final_status: str) -> None:
        """Mark run finished cleanly in manifest (called on exit)."""
        with self._lock:
            self._active_procs.clear()
            self._cancel_hooks.clear()
            self._write_manifest_locked(status=final_status)


@dataclass(frozen=True)
class KillCommandOutcome:
    """Result of invoking ``trigger_kill_by_run_id``."""

    found: bool
    run_id: str
    reason: str
    trace_path: str | None
    halted_in_ms: float
    hash_chain_sealed: bool
    detail: str


def list_active_runs(runs_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """List registered run manifests in ``runs_dir``."""
    base = resolve_runs_dir(runs_dir)
    if not base.exists():
        return []
    entries: list[dict[str, Any]] = []
    for item in sorted(base.glob("*.json")):
        try:
            data = json.loads(item.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("run_id"), str):
            entries.append(data)
    return entries


def _trace_has_kill_record(trace_path: Path, run_id: str) -> bool:
    if not trace_path.exists():
        return False
    try:
        for line in trace_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if (
                isinstance(obj, dict)
                and obj.get("execution_id") == run_id
                and obj.get("event_type") == "killed_by_operator"
            ):
                return True
    except (OSError, json.JSONDecodeError):
        return False
    return False


def trigger_kill_by_run_id(
    run_id: str,
    *,
    reason: str = TerminationReason.KILLED_BY_OPERATOR.value,
    runs_dir: str | Path | None = None,
) -> KillCommandOutcome:
    """Signal an active run by ID, kill sandbox child PIDs, and ensure trace seal < 1s."""
    started = time.monotonic()
    safe_run_id = _validate_run_id(run_id)
    base = resolve_runs_dir(runs_dir)
    manifest_file = base / f"{safe_run_id}.json"
    if not manifest_file.exists():
        return KillCommandOutcome(
            found=False,
            run_id=safe_run_id,
            reason=reason,
            trace_path=None,
            halted_in_ms=round((time.monotonic() - started) * 1000.0, 2),
            hash_chain_sealed=False,
            detail=f"No run manifest found for run_id={safe_run_id!r} in {base}.",
        )

    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return KillCommandOutcome(
            found=False,
            run_id=safe_run_id,
            reason=reason,
            trace_path=None,
            halted_in_ms=round((time.monotonic() - started) * 1000.0, 2),
            hash_chain_sealed=False,
            detail=f"Unable to read run manifest for run_id={safe_run_id!r}: {exc}",
        )

    if not isinstance(manifest, dict):
        return KillCommandOutcome(
            found=False,
            run_id=safe_run_id,
            reason=reason,
            trace_path=None,
            halted_in_ms=round((time.monotonic() - started) * 1000.0, 2),
            hash_chain_sealed=False,
            detail=f"Malformed run manifest for run_id={safe_run_id!r}.",
        )

    trace_raw = manifest.get("trace_path")
    trace_path = Path(trace_raw) if isinstance(trace_raw, str) and trace_raw else None
    manifest_status = manifest.get("status")
    if manifest_status != "RUNNING":
        return KillCommandOutcome(
            found=False,
            run_id=safe_run_id,
            reason=str(manifest_status or reason),
            trace_path=str(trace_path) if trace_path else None,
            halted_in_ms=round((time.monotonic() - started) * 1000.0, 2),
            hash_chain_sealed=bool(trace_path and _trace_has_kill_record(trace_path, safe_run_id)),
            detail=(
                f"Refusing to kill run {safe_run_id}: status is {manifest_status!r} "
                "(only RUNNING manifests can be signaled)."
            ),
        )

    child_pids = manifest.get("child_pids") or []
    owner_pid = manifest.get("pid")

    # 1. Drop atomic .kill marker so in-flight RunKillController wakes in <=50ms
    kill_marker = base / f"{safe_run_id}.kill"
    _atomic_write_json(
        kill_marker,
        {
            "run_id": safe_run_id,
            "reason": reason,
            "evidence": "Halted via `nullforge kill` command",
            "timestamp": utc_timestamp_z(),
        },
    )

    # 2. Terminate any active sandbox child process groups immediately
    for cpid in child_pids:
        if isinstance(cpid, int) and cpid > 0:
            terminate_pid_tree(cpid)

    # 3. Wait briefly (<0.45s) for owner process to flush its hash-chained kill record cleanly
    sealed = False
    deadline = started + 0.45
    while time.monotonic() < deadline:
        if trace_path is not None and _trace_has_kill_record(trace_path, safe_run_id):
            sealed = True
            break
        time.sleep(0.03)

    # 4. On POSIX, send SIGTERM to unresponsive remote owner PID if still separate process
    if (
        not sealed
        and os.name != "nt"
        and isinstance(owner_pid, int)
        and owner_pid > 0
        and owner_pid != os.getpid()
    ):
        try:
            os.kill(owner_pid, signal.SIGTERM)
        except OSError:
            pass
        time.sleep(0.1)
        if trace_path is not None and _trace_has_kill_record(trace_path, safe_run_id):
            sealed = True

    # 5. If owner died/unresponsive without appending to trace, seal trace hash chain directly
    if not sealed and trace_path is not None:
        logger = TraceLogger(trace_path)
        logger.log(
            state=AgentState.ABORTED,
            event_type="killed_by_operator",
            execution_id=safe_run_id,
            status="aborted",
            success=False,
            authorization="denied",
            error_category=ErrorCategory.CIRCUIT_BREAKER.value,
            circuit_breaker_state="TRIPPED",
            termination_reason=reason,
            ui_content=f"{reason}: External `nullforge kill` terminated run & sealed audit chain [BLOCKED]",
        )
        sealed = True

    manifest["status"] = reason
    manifest["kill_requested"] = True
    manifest["reason"] = reason
    _atomic_write_json(manifest_file, manifest)

    return KillCommandOutcome(
        found=True,
        run_id=safe_run_id,
        reason=reason,
        trace_path=str(trace_path) if trace_path else None,
        halted_in_ms=round((time.monotonic() - started) * 1000.0, 2),
        hash_chain_sealed=sealed,
        detail=f"Killed run {safe_run_id} ({reason}) and sealed hash chain.",
    )


__all__ = [
    "KillCommandOutcome",
    "RunKillController",
    "list_active_runs",
    "resolve_runs_dir",
    "terminate_pid_tree",
    "terminate_popen_group",
    "trigger_kill_by_run_id",
]
