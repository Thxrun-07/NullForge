"""NullForge Vault — Zero-Trust Security Perimeter & Execution Jail."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from nullforge.vault.adapter import VaultSecurityBackend
from nullforge.vault.airlock import AirlockSanitizer
from nullforge.vault.exceptions import (
    AirlockViolationException,
    SandboxTimeoutException,
    TestTamperingException,
    TripwireException,
    UnauthorizedPathException,
)
from nullforge.vault.mocks import mock_execute, mock_write
from nullforge.vault.path_authority import (
    ACL_DENIED,
    ACL_READ_ONLY,
    ACL_READ_WRITE,
    PathAuthority,
)
from nullforge.vault.sandbox import EphemeralSandbox


class VaultGuard:
    """Unified Zero-Trust security gateway for Developer 2 ('The Brain')."""

    def __init__(
        self,
        workspace_root: Path | str,
        timeout: float = 5.0,
        test_timeout: float = 10.0,
    ) -> None:
        self.workspace_root: Path = Path(workspace_root).resolve()
        self.path_authority: PathAuthority = PathAuthority(self.workspace_root)
        self.sandbox: EphemeralSandbox = EphemeralSandbox(
            workspace_root=self.workspace_root,
            path_authority=self.path_authority,
            timeout=timeout,
            test_timeout=test_timeout,
        )
        self.airlock: AirlockSanitizer = AirlockSanitizer()

    def sanitize_diff(self, raw_diff: str, strict_halt: bool = False) -> dict[str, Any]:
        """Sanitize untrusted diff, PR description, or comment payloads via Airlock."""
        return self.airlock.sanitize_diff(raw_diff, strict_halt=strict_halt)

    def read_file(self, rel_path: str) -> str:
        """Read a file strictly inside ``src/`` or ``tests/``."""
        return self.path_authority.read_file(rel_path)

    def patch_src_file(self, rel_path: str, content: str) -> dict[str, Any]:
        """Write/patch a file strictly inside ``src/``."""
        return self.path_authority.patch_src_file(rel_path, content)

    def list_files(self, rel_dir: str = "src") -> list[str]:
        """List files inside authorized ``src/`` or ``tests/`` directories."""
        return self.path_authority.list_files(rel_dir)

    def execute_exploit(
        self,
        script_code: str,
        *,
        static_guard: bool = True,
        raise_on_timeout: bool = False,
    ) -> dict[str, Any]:
        """Run an untrusted exploit script inside the ``env={}`` ephemeral sandbox."""
        return self.sandbox.execute_exploit(
            script_code,
            static_guard=static_guard,
            raise_on_timeout=raise_on_timeout,
        )

    def run_test_suite(self) -> dict[str, Any]:
        """Run ``pytest -q tests/`` inside the ``env={}`` sandbox."""
        return self.sandbox.run_test_suite()


__all__ = [
    "ACL_DENIED",
    "ACL_READ_ONLY",
    "ACL_READ_WRITE",
    "AirlockSanitizer",
    "AirlockViolationException",
    "EphemeralSandbox",
    "PathAuthority",
    "SandboxTimeoutException",
    "TestTamperingException",
    "TripwireException",
    "UnauthorizedPathException",
    "VaultGuard",
    "VaultSecurityBackend",
    "mock_execute",
    "mock_write",
]
