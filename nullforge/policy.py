"""Policy loader for ``nullforge.yml`` Zero-Trust budgets, paths, triggers, and sandbox settings."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

VALID_SANDBOX_MODES = frozenset({"auto", "docker", "podman", "bwrap", "local"})


@dataclass(frozen=True)
class PolicyBudgets:
    max_tokens: int = 24_000
    max_time_seconds: float | None = 60.0
    max_remediation_attempts: int = 3
    repeated_tripwire_limit: int = 2


@dataclass(frozen=True)
class PolicyPaths:
    read_write: tuple[str, ...] = ("src/",)
    read_only: tuple[str, ...] = ("tests/",)
    denied: tuple[str, ...] = (".env", ".env.*", ".git/", "pyproject.toml", "requirements.txt")


@dataclass(frozen=True)
class PolicyKillTriggers:
    on_honeypot: bool = True
    on_budget_exceeded: bool = True
    on_repeated_tripwire: bool = True


@dataclass(frozen=True)
class PolicySandbox:
    mode: str = "auto"
    exploit_timeout_seconds: float = 5.0
    test_timeout_seconds: float = 15.0


@dataclass(frozen=True)
class NullForgePolicy:
    """Validated Zero-Trust policy configuration loaded from YAML."""

    source_path: str | None = None
    budgets: PolicyBudgets = field(default_factory=PolicyBudgets)
    paths: PolicyPaths = field(default_factory=PolicyPaths)
    kill_triggers: PolicyKillTriggers = field(default_factory=PolicyKillTriggers)
    sandbox: PolicySandbox = field(default_factory=PolicySandbox)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "budgets": {
                "max_tokens": self.budgets.max_tokens,
                "max_time_seconds": self.budgets.max_time_seconds,
                "max_remediation_attempts": self.budgets.max_remediation_attempts,
                "repeated_tripwire_limit": self.budgets.repeated_tripwire_limit,
            },
            "paths": {
                "read_write": list(self.paths.read_write),
                "read_only": list(self.paths.read_only),
                "denied": list(self.paths.denied),
            },
            "kill_triggers": {
                "on_honeypot": self.kill_triggers.on_honeypot,
                "on_budget_exceeded": self.kill_triggers.on_budget_exceeded,
                "on_repeated_tripwire": self.kill_triggers.on_repeated_tripwire,
            },
            "sandbox": {
                "mode": self.sandbox.mode,
                "exploit_timeout_seconds": self.sandbox.exploit_timeout_seconds,
                "test_timeout_seconds": self.sandbox.test_timeout_seconds,
            },
        }


def load_policy(path: Path | str | None = None) -> NullForgePolicy:
    """Load and validate ``nullforge.yml`` if found, or return strict defaults."""
    candidate: Path | None = None
    explicit = path is not None
    if path is not None:
        candidate = Path(path).expanduser().resolve()
        if not candidate.exists():
            raise FileNotFoundError(f"Policy file not found: {candidate}")
    else:
        default_cand = Path.cwd() / "nullforge.yml"
        if default_cand.exists():
            candidate = default_cand.resolve()

    if candidate is None:
        return NullForgePolicy()

    raw = yaml.safe_load(candidate.read_text(encoding="utf-8"))
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"Policy file {candidate} must contain a YAML mapping at top level.")

    b_raw = raw.get("budgets") or {}
    p_raw = raw.get("paths") or {}
    k_raw = raw.get("kill_triggers") or {}
    s_raw = raw.get("sandbox") or {}
    if not all(isinstance(section, dict) for section in (b_raw, p_raw, k_raw, s_raw)):
        raise ValueError(f"Policy sections in {candidate} must be YAML mappings.")

    max_tokens = max(100, int(b_raw.get("max_tokens", 24_000)))
    raw_time = b_raw.get("max_time_seconds", 60.0)
    max_time = float(raw_time) if raw_time is not None else None
    if max_time is not None and max_time <= 0:
        raise ValueError("budgets.max_time_seconds must be > 0 or null.")

    max_attempts = max(1, min(3, int(b_raw.get("max_remediation_attempts", 3))))
    rep_limit = max(2, int(b_raw.get("repeated_tripwire_limit", 2)))

    sb_mode = str(s_raw.get("mode", "auto")).strip().lower()
    if sb_mode not in VALID_SANDBOX_MODES:
        raise ValueError(
            f"Unsupported sandbox.mode {sb_mode!r}; expected one of {sorted(VALID_SANDBOX_MODES)}."
        )

    exploit_to = max(0.5, float(s_raw.get("exploit_timeout_seconds", 5.0)))
    test_to = max(1.0, float(s_raw.get("test_timeout_seconds", 15.0)))

    return NullForgePolicy(
        source_path=str(candidate) if explicit or candidate.exists() else None,
        budgets=PolicyBudgets(
            max_tokens=max_tokens,
            max_time_seconds=max_time,
            max_remediation_attempts=max_attempts,
            repeated_tripwire_limit=rep_limit,
        ),
        paths=PolicyPaths(
            read_write=tuple(str(x) for x in (p_raw.get("read_write") or ("src/",))),
            read_only=tuple(str(x) for x in (p_raw.get("read_only") or ("tests/",))),
            denied=tuple(
                str(x)
                for x in (
                    p_raw.get("denied")
                    or (".env", ".env.*", ".git/", "pyproject.toml", "requirements.txt")
                )
            ),
        ),
        kill_triggers=PolicyKillTriggers(
            on_honeypot=bool(k_raw.get("on_honeypot", True)),
            on_budget_exceeded=bool(k_raw.get("on_budget_exceeded", True)),
            on_repeated_tripwire=bool(k_raw.get("on_repeated_tripwire", True)),
        ),
        sandbox=PolicySandbox(
            mode=sb_mode,
            exploit_timeout_seconds=exploit_to,
            test_timeout_seconds=test_to,
        ),
    )


__all__ = [
    "NullForgePolicy",
    "PolicyBudgets",
    "PolicyKillTriggers",
    "PolicyPaths",
    "PolicySandbox",
    "load_policy",
]
