#!/usr/bin/env python3
"""PreToolUse / agent-harness guard enforcing NullForge PathAuthority and Airlock."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any

from nullforge.vault.airlock import AirlockSanitizer
from nullforge.vault.exceptions import AirlockViolationException, TripwireException
from nullforge.vault.path_authority import ACL_READ_ONLY, ACL_READ_WRITE, PathAuthority

_WRITE_TOOL_KEYWORDS: tuple[str, ...] = (
    "write",
    "edit",
    "patch",
    "delete",
    "replace",
    "create",
    "save",
    "append",
    "modify",
    "update",
    "remove",
    "unlink",
    "rename",
    "move",
    "mkdir",
    "mkfile",
)
_WRITE_TOOL_RM_RE = re.compile(r"(?:^|[^a-z0-9])rm(?:$|[^a-z0-9])")

_SHELL_FORBIDDEN_TARGET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        ".env",
        re.compile(r"(?:^|[\s\"'=/\\;`&(|><])\.env(?:\.[A-Za-z0-9_.-]+)?(?:$|[\s\"'/`;&)|><])"),
    ),
    (
        ".git",
        re.compile(r"(?:^|[\s\"'=/\\;`&(|><])\.git(?:$|[/\\\s\"'`;:&)|><])"),
    ),
    (
        "tests/",
        re.compile(r"(?:^|[\s\"'=/\\;`&(|><])tests(?:[/\\]|$|[\s\"'`;:&)|><])", re.IGNORECASE),
    ),
)


def _is_write_tool_name(tool_name: str) -> bool:
    return any(tok in tool_name for tok in _WRITE_TOOL_KEYWORDS) or bool(
        _WRITE_TOOL_RM_RE.search(tool_name)
    )


def _check_shell_command_targets(command_str: str) -> str | None:
    """Return offending target label if shell command touches ``.env``, ``.git``, or ``tests/``."""
    for label, pattern in _SHELL_FORBIDDEN_TARGET_PATTERNS:
        if pattern.search(command_str):
            return label
    return None


def evaluate_tool_payload(
    payload: dict[str, Any],
    *,
    workspace_root: Path | None = None,
) -> tuple[bool, str]:
    """Evaluate a PreToolUse hook payload; return ``(allowed, reason)``."""
    tool_name = str(payload.get("tool_name") or payload.get("name") or "").strip().lower()
    raw_input = payload.get("tool_input") or payload.get("arguments") or {}
    if not isinstance(raw_input, dict):
        raw_input = {"raw": str(raw_input)}

    ws = (workspace_root or Path.cwd()).resolve()
    pa = PathAuthority(ws)
    sanitizer = AirlockSanitizer()

    path_candidate = raw_input.get("file_path") or raw_input.get("path") or raw_input.get("target_file")
    if isinstance(path_candidate, str) and path_candidate.strip():
        try:
            acl = pa.get_acl(path_candidate)
            is_write_tool = _is_write_tool_name(tool_name)
            if is_write_tool and acl == ACL_READ_ONLY:
                return False, f"Write denied by PathAuthority immutable ledger ACL ({path_candidate})"
            if acl not in {ACL_READ_WRITE, ACL_READ_ONLY}:
                return False, f"Denied path access by PathAuthority ({path_candidate})"
        except TripwireException as exc:
            return False, f"{exc.code}: {exc.message}"

    for key in ("command", "cmd"):
        cmd_val = raw_input.get(key)
        if isinstance(cmd_val, str) and cmd_val.strip():
            forbidden_target = _check_shell_command_targets(cmd_val)
            if forbidden_target is not None:
                return (
                    False,
                    f"Blocked shell command targeting protected path ({forbidden_target}) in {key}",
                )

    for key in ("content", "replacement_content", "command", "cmd", "diff", "body", "text"):
        val = raw_input.get(key)
        if isinstance(val, str) and val.strip():
            try:
                sanitizer.sanitize_diff(val, strict_halt=True)
            except AirlockViolationException as exc:
                return False, f"Airlock blocked {key}: {exc.message}"

    return True, "Allowed by NullForge PreToolUse Guard"


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps({"decision": "allow", "reason": "Empty hook payload"}))
        return 0
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(json.dumps({"decision": "block", "reason": f"Invalid JSON hook input: {exc}"}))
        return 2

    if not isinstance(payload, dict):
        print(json.dumps({"decision": "block", "reason": "Hook payload must be a JSON object"}))
        return 2

    allowed, reason = evaluate_tool_payload(payload)
    decision = "allow" if allowed else "block"
    print(json.dumps({"decision": decision, "reason": reason}))
    return 0 if allowed else 2


if __name__ == "__main__":
    raise SystemExit(main())
