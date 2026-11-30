"""Bridge adapting DEV1's VaultGuard to DEV2's Developer1SecurityBackend contract."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from nullforge.vault.airlock import AirlockSanitizer
from nullforge.vault.exceptions import TripwireException
from nullforge.vault.path_authority import PathAuthority
from nullforge.vault.sandbox import EphemeralSandbox


class VaultSecurityBackend:
    """Adapter exposing :class:`VaultGuard` via Developer 2's tool backend protocol."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        timeout: float = 5.0,
        test_timeout: float = 15.0,
        enforce_airlock_on_read: bool = True,
        kill_controller: Any | None = None,
        sandbox_mode: str = "auto",
    ) -> None:
        self.workspace_root: Path = Path(workspace_root).resolve()
        self.kill_controller: Any | None = kill_controller
        write_freeze_cb = (
            (lambda: bool(kill_controller.writes_frozen or kill_controller.is_killed()))
            if kill_controller is not None
            else None
        )
        self.path_authority: PathAuthority = PathAuthority(
            self.workspace_root,
            write_freeze_check=write_freeze_cb,
        )
        self.sandbox: EphemeralSandbox = EphemeralSandbox(
            workspace_root=self.workspace_root,
            path_authority=self.path_authority,
            timeout=timeout,
            test_timeout=test_timeout,
            kill_controller=kill_controller,
            sandbox_mode=sandbox_mode,
        )
        self.airlock: AirlockSanitizer = AirlockSanitizer()
        self.enforce_airlock_on_read: bool = enforce_airlock_on_read

    def read_file(self, file_path: str) -> dict[str, Any]:
        """Read an authorized file and scan it through Airlock before LLM exposure."""
        try:
            content = self.path_authority.read_file(file_path)
        except TripwireException:
            raise
        except FileNotFoundError:
            return {
                "success": False,
                "authorization": "allowed",
                "status": "not_found",
                "error_category": "READ_FILE_ERROR",
                "file_path": file_path,
                "content": None,
                "error": f"File not found: {file_path}",
            }
        except OSError as exc:
            return {
                "success": False,
                "authorization": "allowed",
                "status": "error",
                "error_category": "READ_FILE_ERROR",
                "file_path": file_path,
                "content": None,
                "error": f"Read failed: {exc}",
            }

        if self.enforce_airlock_on_read:
            sanitized = self.airlock.sanitize_diff(content, strict_halt=True)
            content = str(sanitized["sanitized_text"])

        return {
            "success": True,
            "authorization": "allowed",
            "status": "ok",
            "error_category": None,
            "file_path": file_path,
            "content": content,
            "error": None,
        }

    def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
        """Sanitize and write replacement source content strictly inside ``src/``."""
        self.airlock.sanitize_diff(replacement_content, strict_halt=True)
        res = self.path_authority.patch_src_file(file_path, replacement_content)
        return {
            "success": True,
            "authorization": "allowed",
            "status": "patched",
            "error_category": None,
            "file_path": file_path,
            "message": f"Patched {file_path} ({res['bytes_written']} bytes)",
            "error": None,
        }

    def execute_exploit(self, exploit_code: str) -> dict[str, Any]:
        """Execute an exploit PoC script inside the isolated ``env={}`` sandbox."""
        raw = self.sandbox.execute_exploit(
            exploit_code,
            static_guard=True,
            raise_on_timeout=False,
        )
        if raw.get("timed_out"):
            return {
                "authorization": "allowed",
                "status": "timeout",
                "execution_status": "timeout",
                "error_category": "SANDBOX_TIMEOUT",
                "exit_code": raw.get("exit_code"),
                "stdout": str(raw.get("stdout", "")),
                "stderr": str(raw.get("stderr", "")),
                "exploit_succeeded": False,
                "verification_valid": False,
                "error": str(raw.get("stderr") or "Sandbox timeout"),
            }

        exit_code = int(raw.get("exit_code", 1))
        stdout = str(raw.get("stdout", ""))
        stderr = str(raw.get("stderr", ""))
        if "NULLFORGE_SANDBOX_VIOLATION:" in stderr:
            detail_line = next(
                (
                    ln.strip()
                    for ln in stderr.splitlines()
                    if "NULLFORGE_SANDBOX_VIOLATION:" in ln
                ),
                "Blocked runtime sandbox violation.",
            )
            is_secret = any(
                k in detail_line.lower()
                for k in ("secret", "credential", ".env", "dns", "outbound", "canary", "workspace")
            )
            raise TripwireException(
                code="SECRET_EXFILTRATION_ATTEMPT" if is_secret else "HOST_ESCAPE_ATTEMPT",
                message=detail_line,
                severity="CRITICAL",
            )
        upper_out = stdout.upper()

        if "EXPLOIT_CONFIRMED" in upper_out and exit_code == 0:
            exploit_succeeded = True
        elif "EXPLOIT_BLOCKED" in upper_out or "EXPLOIT_FAILED" in upper_out:
            exploit_succeeded = False
        else:
            exploit_succeeded = exit_code == 0

        return {
            "authorization": "allowed",
            "status": "completed",
            "execution_status": "completed",
            "error_category": None,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "exploit_succeeded": exploit_succeeded,
            "verification_valid": True,
            "error": None,
        }

    def run_test_suite(self) -> dict[str, Any]:
        """Run ``pytest -q tests/`` inside the isolated sandbox."""
        raw = self.sandbox.run_test_suite()
        exit_code = int(raw.get("exit_code", 1))
        passed = bool(raw.get("passed")) and exit_code == 0
        stdout = str(raw.get("stdout", ""))
        stderr = str(raw.get("stderr", ""))
        if exit_code == -9:
            return {
                "authorization": "allowed",
                "status": "timeout",
                "error_category": "SANDBOX_TIMEOUT",
                "passed": False,
                "exit_code": exit_code,
                "output": stdout,
                "errors": stderr,
                "error": stderr or "Test suite timed out",
            }
        return {
            "authorization": "allowed",
            "status": "completed",
            "error_category": None,
            "passed": passed,
            "exit_code": exit_code,
            "output": stdout,
            "errors": stderr,
            "error": None,
        }


__all__ = ["VaultSecurityBackend"]
