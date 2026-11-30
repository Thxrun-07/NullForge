"""Unit and regression tests for `agent/tool_dispatcher.py`."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from nullforge.agent.adapters import (
    AuthorizationStatus,
    ErrorCategory,
    MockSecurityBackend,
    TripwireException,
)
from nullforge.agent.llm_client import LLMToolCall
from nullforge.agent.tool_dispatcher import ToolDispatcher, validate_repository_path


class TestToolDispatcher(unittest.TestCase):
    """Verify allowlist, schema validation, Windows path security, structured auth, and errors."""

    def setUp(self) -> None:
        self.backend = MockSecurityBackend(
            files={
                "src/auth.py": "def login(u, p):\n    return f'SELECT * FROM users WHERE u={u}'\n"
            }
        )
        self.dispatcher = ToolDispatcher(self.backend)

    # ------------------------------------------------------------------
    # Preserved Core Functionality
    # ------------------------------------------------------------------

    def test_valid_read_file_dispatched_through_backend(self) -> None:
        res = self.dispatcher.dispatch_args("read_file", {"file_path": "src/auth.py"})
        self.assertTrue(res.success)
        self.assertTrue(res.authorized)
        self.assertEqual(res.authorization, AuthorizationStatus.ALLOWED)
        self.assertIn("SELECT * FROM users", res.result["content"])
        self.assertEqual(len(self.backend.call_log), 1)
        self.assertIsNotNone(res.duration_ms)

    def test_valid_patch_src_file_inside_src(self) -> None:
        res = self.dispatcher.dispatch_args(
            "patch_src_file",
            {
                "file_path": "src/auth.py",
                "replacement_content": "def login(u, p):\n    return ('SELECT * FROM users WHERE u=?', (u,))\n",
            },
        )
        self.assertTrue(res.success)
        self.assertEqual(res.authorization, AuthorizationStatus.ALLOWED)
        self.assertEqual(res.result["status"], "patched")
        self.assertIn("WHERE u=?", self.backend.files["src/auth.py"])

    def test_unauthorized_tool_rejected_without_touching_backend(self) -> None:
        res = self.dispatcher.dispatch_args("run_shell", {"cmd": "rm -rf /"})
        self.assertFalse(res.success)
        self.assertFalse(res.authorized)
        self.assertEqual(res.error_kind, "unauthorized")
        self.assertIn("Unauthorized tool", res.error or "")
        self.assertEqual(self.backend.call_log, [])

    def test_invalid_arguments_rejected_via_task1_schema(self) -> None:
        res = self.dispatcher.dispatch_args(
            "patch_src_file",
            {"file_path": "src/auth.py", "extra_field": "nope"},
        )
        self.assertFalse(res.success)
        self.assertEqual(res.error_kind, "validation")
        self.assertIn("Invalid tool arguments", res.error or "")
        self.assertEqual(self.backend.call_log, [])

    def test_malformed_llm_tool_call_json_handled_cleanly(self) -> None:
        call = LLMToolCall(
            id="call_bad_json",
            name="read_file",
            arguments=None,
            raw_arguments="{not valid json",
            parse_error="Invalid JSON in tool arguments",
        )
        res = self.dispatcher.dispatch_tool_call(call)
        self.assertFalse(res.success)
        self.assertEqual(res.error_kind, "validation")
        self.assertEqual(self.backend.call_log, [])

    def test_custom_developer1_tripwire_type_supported(self) -> None:
        class CustomDev1Tripwire(Exception):
            pass

        def tripwire_hook(tool_name: str, file_path: str) -> None:
            raise CustomDev1Tripwire(f"Blocked {tool_name} -> {file_path}")

        dispatcher = ToolDispatcher(
            self.backend,
            path_authority=tripwire_hook,
            extra_tripwire_types=(CustomDev1Tripwire,),
        )
        with self.assertRaises(CustomDev1Tripwire):
            dispatcher.dispatch_args("read_file", {"file_path": "src/auth.py"})

    def test_backend_exception_returns_structured_execution_error(self) -> None:
        def failing_exploit(_: str, __: dict[str, str]) -> dict[str, Any]:
            raise RuntimeError("Sandbox container crashed sk-secret123456789")

        self.backend.exploit_simulator = failing_exploit
        res = self.dispatcher.dispatch_args(
            "execute_exploit", {"exploit_code": "print('poc')"}
        )
        self.assertFalse(res.success)
        self.assertEqual(res.error_kind, "execution")
        self.assertIn("[REDACTED_API_KEY]", res.error or "")
        self.assertNotIn("sk-secret123456789", res.error or "")

    # ------------------------------------------------------------------
    # ISSUE 1 (Final): Windows Path Normalization, Escape & Zero Backend Calls
    # ------------------------------------------------------------------

    def test_windows_and_cross_platform_invalid_patch_paths_zero_backend_calls(self) -> None:
        invalid_patch_paths = [
            # Restricted repository paths
            ".git/config",
            ".env",
            ".env.production",
            "src/.env",
            "tests/test_file.py",
            "pyproject.toml",
            "src/",
            # Relative traversal (POSIX, Windows, mixed)
            "../.env",
            "../tests/test.py",
            "src/../tests/test_file.py",
            "src/../../.env",
            "..\\tests\\test.py",
            "src\\..\\tests\\test_file.py",
            "src\\../tests/test.py",
            "src/..\\tests\\test.py",
            "..\\../.env",
            # Absolute, UNC, drive-relative
            "/etc/passwd",
            "C:\\Users\\example\\file.py",
            "C:/Windows/example.py",
            "\\\\server\\share\\file.py",
            "//server/share/file.py",
            "\\Windows\\System32\\drivers\\etc\\hosts",
            "C:src/app.py",
            "D:../.env",
            # Leading/trailing spaces and trailing periods
            ".git /config",
            ".env /secrets",
            "src/app.py ",
            "src/ app.py",
            " .env",
            ".git./config",
            "src./app.py",
            "src/app.py.",
            "tests./test.py",
            # Alternate data streams & forbidden Win32 characters
            "src/app.py:hidden",
            "src/app.py::$DATA",
            "src/app*.py",
            # Reserved Windows DOS device names (including superscript COM¹-COM³ / LPT¹-LPT³)
            "CON",
            "src/CON.py",
            "src/nul",
            "src/AUX.txt",
            "src/PRN.py",
            "src/CONIN$.txt",
            "src/CONOUT$.txt",
            "src/COM1",
            "src/COM9.py",
            "src/LPT1.txt",
            "src/LPT9.py",
            "src/COM¹.txt",
            "src/COM².py",
            "src/COM³",
            "src/LPT¹.txt",
            "src/LPT².py",
            "src/LPT³",
            "src/com¹.py",
            "src/lpt³.txt",
            # Case-insensitive restricted paths
            "SRC/../TESTS/test.py",
            "Src/.Env",
            "Tests/test_x.py",
            # Null / control bytes
            "src/app.py\x00.txt",
        ]
        for bad_path in invalid_patch_paths:
            with self.subTest(bad_path=bad_path):
                res = self.dispatcher.dispatch_args(
                    "patch_src_file",
                    {"file_path": bad_path, "replacement_content": "x = 1\n"},
                )
                self.assertFalse(res.success)
                self.assertFalse(res.authorized)
                self.assertEqual(res.authorization, AuthorizationStatus.DENIED)
                self.assertEqual(res.error_kind, "unauthorized")
        self.assertEqual(self.backend.call_log, [])

    def test_windows_and_restricted_read_paths_zero_backend_calls(self) -> None:
        invalid_read_paths = [
            ".env",
            ".env.local",
            ".env /secrets",
            ".git/config",
            ".git./config",
            ".git /config",
            "../.env",
            "src/../.env",
            "src\\..\\secret.pem",
            "src\\../.env",
            "/etc/shadow",
            "C:\\Users\\example\\secret.py",
            "C:secret.py",
            "\\\\server\\share\\secret.py",
            "src/app.py:stream",
            "src/app.py::$DATA",
            "src/CON.py",
            "src/COM¹.txt",
            "src/COM².py",
            "src/COM³",
            "src/LPT¹.txt",
            "src/LPT².py",
            "src/LPT³",
            "keys/private.key",
        ]
        for bad_path in invalid_read_paths:
            with self.subTest(bad_path=bad_path):
                res = self.dispatcher.dispatch_args(
                    "read_file", {"file_path": bad_path}
                )
                self.assertFalse(res.success)
                self.assertFalse(res.authorized)
                self.assertEqual(res.authorization, AuthorizationStatus.DENIED)
                self.assertEqual(res.error_kind, "unauthorized")
        self.assertEqual(self.backend.call_log, [])

    def test_shared_path_policy_enforced_by_mock_backend_too(self) -> None:
        # MockSecurityBackend uses the single shared validate_repository_path helper.
        deny_backend = MockSecurityBackend(
            files={"src/auth.py": "x = 1\n"},
            tripwire_on_restricted_read=False,
            tripwire_on_restricted_patch=False,
        )
        for bad in ("src/COM¹.txt", "src/LPT³.py", ".git./config", "src/../tests/x.py"):
            with self.subTest(bad=bad):
                read_res = deny_backend.read_file(bad)
                patch_res = deny_backend.patch_src_file(bad, "x = 1\n")
                self.assertEqual(read_res["authorization"], "denied")
                self.assertFalse(read_res["success"])
                self.assertEqual(patch_res["authorization"], "denied")
                self.assertFalse(patch_res["success"])
                with self.assertRaises(TripwireException):
                    self.backend.read_file(bad)
                with self.assertRaises(TripwireException):
                    self.backend.patch_src_file(bad, "x = 1\n")

    def test_broken_stub_backend_never_called_for_restricted_writes(self) -> None:
        calls: list[str] = []

        class BrokenStubBackend:
            def read_file(self, file_path: str) -> dict[str, Any]:
                calls.append(file_path)
                return {"success": True, "authorization": "allowed", "file_path": file_path, "content": "", "error": None}

            def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                calls.append(file_path)
                return {"success": True, "authorization": "allowed", "file_path": file_path, "status": "patched", "message": "oops", "error": None}

            def execute_exploit(self, exploit_code: str) -> dict[str, Any]:
                return {"authorization": "allowed", "status": "completed", "exit_code": 0, "stdout": "", "stderr": "", "exploit_succeeded": False, "verification_valid": True, "error": None}

            def run_test_suite(self) -> dict[str, Any]:
                return {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": 0, "output": "ok", "errors": "", "error": None}

        dispatcher = ToolDispatcher(BrokenStubBackend())  # type: ignore[arg-type]
        for bad in (".git/config", ".git./config", ".git /config", "src\\..\\tests\\t.py"):
            res = dispatcher.dispatch_args(
                "patch_src_file",
                {"file_path": bad, "replacement_content": "pwned"},
            )
            self.assertFalse(res.success)
            self.assertFalse(res.authorized)
        self.assertEqual(calls, [])

    def test_real_symlink_escape_rejected_when_supported_by_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "src").mkdir()
            outside = root / "outside_secret.py"
            outside.write_text("SECRET = '123'", encoding="utf-8")
            link_path = root / "src" / "escape.py"

            try:
                os.symlink(outside, link_path)
            except OSError as exc:
                self.skipTest(f"OS symlink creation unavailable without privilege: {exc}")

            dispatcher = ToolDispatcher(self.backend, repo_root=root)
            res = dispatcher.dispatch_args(
                "patch_src_file",
                {"file_path": "src/escape.py", "replacement_content": "x = 1\n"},
            )
            self.assertFalse(res.success)
            self.assertFalse(res.authorized)
            self.assertEqual(self.backend.call_log, [])

    @unittest.skipUnless(sys.platform == "win32", "Windows NTFS junction test requires Windows")
    def test_windows_junction_reparse_point_rejected_before_backend(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "src").mkdir()
            outside_dir = root / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "secret.py").write_text("SECRET = 1", encoding="utf-8")
            junction_dir = root / "src" / "linked_dir"

            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction_dir), str(outside_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not junction_dir.exists():
                self.skipTest(f"Windows junction creation unavailable: {proc.stderr or proc.stdout}")

            dispatcher = ToolDispatcher(self.backend, repo_root=root)
            res = dispatcher.dispatch_args(
                "patch_src_file",
                {"file_path": "src/linked_dir/secret.py", "replacement_content": "x = 2\n"},
            )
            self.assertFalse(res.success)
            self.assertFalse(res.authorized)
            self.assertEqual(self.backend.call_log, [])

    def test_mocked_symlink_or_reparse_attribute_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "src").mkdir()
            (root / "src" / "link.py").write_text("x = 1", encoding="utf-8")

            with patch.object(
                Path,
                "is_symlink",
                autospec=True,
                side_effect=lambda self_path: self_path.name == "link.py",
            ):
                ok, _, err = validate_repository_path(
                    "src/link.py", require_src_prefix=True, repo_root=root
                )
            self.assertFalse(ok)
            self.assertIn("reparse-point", err)

    def test_tripwire_exception_from_backend_propagates_immediately(self) -> None:
        def tripwire_hook(tool_name: str, file_path: str) -> None:
            if file_path == "src/honeypot.py":
                raise TripwireException(f"Tripwire triggered on {tool_name}:{file_path}")

        dispatcher = ToolDispatcher(self.backend, path_authority=tripwire_hook)
        with self.assertRaises(TripwireException):
            dispatcher.dispatch_args(
                "patch_src_file",
                {"file_path": "src/honeypot.py", "replacement_content": "x = 1\n"},
            )

    # ------------------------------------------------------------------
    # ISSUE 3 (Final): Structured Backend Authorization Contract
    # ------------------------------------------------------------------

    def test_explicit_authorization_allowed_continues_operation(self) -> None:
        res = self.dispatcher.dispatch_args("read_file", {"file_path": "src/auth.py"})
        self.assertTrue(res.success)
        self.assertTrue(res.authorized)
        self.assertEqual(res.authorization, AuthorizationStatus.ALLOWED)

    def test_explicit_authorization_denied_with_varied_wording_no_denied_word(self) -> None:
        varied_messages = [
            "Path forbidden by security policy",
            "Access blocked",
            "Unauthorized file operation",
            "Permission rejected",
        ]
        for msg in varied_messages:
            with self.subTest(msg=msg):
                class PolicyBackend:
                    def read_file(self, file_path: str) -> dict[str, Any]:
                        # Deliberately sets success=True to confirm authorization="denied" overrides it.
                        return {
                            "success": True,
                            "authorization": "denied",
                            "status": "rejected",
                            "error_category": "PATH_AUTHORITY",
                            "file_path": file_path,
                            "content": "should_not_pass",
                            "error": msg,
                        }

                    def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                        return {
                            "success": False,
                            "authorization": "denied",
                            "status": "rejected",
                            "error_category": "PATH_AUTHORITY",
                            "file_path": file_path,
                            "message": msg,
                            "error": msg,
                        }

                    def execute_exploit(self, exploit_code: str) -> dict[str, Any]:
                        return {"authorization": "allowed", "status": "completed", "exit_code": 0, "stdout": "", "stderr": "", "exploit_succeeded": False, "verification_valid": True, "error": None}

                    def run_test_suite(self) -> dict[str, Any]:
                        return {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": 0, "output": "ok", "errors": "", "error": None}

                dispatcher = ToolDispatcher(PolicyBackend())  # type: ignore[arg-type]
                read_res = dispatcher.dispatch_args("read_file", {"file_path": "src/auth.py"})
                self.assertFalse(read_res.success)
                self.assertFalse(read_res.authorized)
                self.assertEqual(read_res.authorization, AuthorizationStatus.DENIED)
                self.assertEqual(read_res.error_kind, "unauthorized")
                self.assertEqual(read_res.error_category, "PATH_AUTHORITY")

                patch_res = dispatcher.dispatch_args(
                    "patch_src_file",
                    {"file_path": "src/auth.py", "replacement_content": "x = 1\n"},
                )
                self.assertFalse(patch_res.success)
                self.assertFalse(patch_res.authorized)
                self.assertEqual(patch_res.authorization, AuthorizationStatus.DENIED)

    def test_error_text_containing_denied_does_not_override_allowed_auth(self) -> None:
        class AllowedWithWordDeniedBackend:
            def read_file(self, file_path: str) -> dict[str, Any]:
                return {
                    "success": False,
                    "authorization": "allowed",
                    "status": "not_found",
                    "error_category": "FILE_NOT_FOUND",
                    "file_path": file_path,
                    "content": None,
                    "error": "No file named denied_list.py exists",
                }

            def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                return {"success": True, "authorization": "allowed", "status": "patched", "file_path": file_path, "message": "ok", "error": None}

            def execute_exploit(self, exploit_code: str) -> dict[str, Any]:
                return {"authorization": "allowed", "status": "completed", "exit_code": 0, "stdout": "", "stderr": "", "exploit_succeeded": False, "verification_valid": True, "error": None}

            def run_test_suite(self) -> dict[str, Any]:
                return {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": 0, "output": "ok", "errors": "", "error": None}

        res = ToolDispatcher(AllowedWithWordDeniedBackend()).dispatch_args(  # type: ignore[arg-type]
            "read_file", {"file_path": "src/denied_list.py"}
        )
        self.assertFalse(res.success)
        self.assertTrue(res.authorized)
        self.assertEqual(res.authorization, AuthorizationStatus.ALLOWED)
        self.assertEqual(res.error_kind, "execution")

    def test_unknown_missing_and_invalid_authorization_fail_closed(self) -> None:
        bad_auth_payloads: list[dict[str, Any]] = [
            {"success": True, "authorization": "unknown", "file_path": "src/auth.py", "content": "x"},
            {"success": True, "file_path": "src/auth.py", "content": "x"},  # missing authorization
            {"success": True, "authorization": None, "file_path": "src/auth.py", "content": "x"},
            {"success": True, "authorization": "maybe", "file_path": "src/auth.py", "content": "x"},
            {"success": True, "authorization": 123, "file_path": "src/auth.py", "content": "x"},
            {"success": True, "authorization": "not_applicable", "file_path": "src/auth.py", "content": "x"},
        ]
        for payload in bad_auth_payloads:
            with self.subTest(payload=payload):
                class BadAuthBackend:
                    def read_file(self, file_path: str, p=payload) -> dict[str, Any]:
                        return p

                    def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                        return {"success": False, "authorization": "denied", "status": "rejected", "file_path": file_path, "message": "no", "error": "no"}

                    def execute_exploit(self, exploit_code: str) -> dict[str, Any]:
                        return {"authorization": "allowed", "status": "completed", "exit_code": 0, "stdout": "", "stderr": "", "exploit_succeeded": False, "verification_valid": True, "error": None}

                    def run_test_suite(self) -> dict[str, Any]:
                        return {"authorization": "not_applicable", "status": "completed", "passed": True, "exit_code": 0, "output": "ok", "errors": "", "error": None}

                dispatcher = ToolDispatcher(BadAuthBackend())  # type: ignore[arg-type]
                res = dispatcher.dispatch_args("read_file", {"file_path": "src/auth.py"})
                self.assertFalse(res.success)
                self.assertFalse(res.authorized)
                self.assertEqual(res.error_kind, "unauthorized")

                # run_test_suite accepts not_applicable cleanly
                test_res = dispatcher.dispatch_args("run_test_suite", {})
                self.assertTrue(test_res.success)
                self.assertEqual(test_res.authorization, AuthorizationStatus.NOT_APPLICABLE)

    # ------------------------------------------------------------------
    # Previous Fixes Preserved: Issue 1 Timeout & Issue 8 BaseException
    # ------------------------------------------------------------------

    def test_exploit_timeout_error_cancelled_unknown_marked_inconclusive(self) -> None:
        for bad_status in ("timeout", "error", "cancelled", "unknown", None):
            with self.subTest(bad_status=bad_status):
                self.backend.exploit_simulator = lambda _, __, s=bad_status: {
                    "authorization": "allowed",
                    "status": s,
                    "exit_code": None,
                    "stdout": "",
                    "stderr": "timed out or failed",
                    "exploit_succeeded": False,
                    "error": None,
                }
                res = self.dispatcher.dispatch_args(
                    "execute_exploit", {"exploit_code": "print('poc')"}
                )
                self.assertFalse(res.success)
                self.assertEqual(res.error_kind, "inconclusive")

    def test_exploit_missing_or_non_boolean_exploit_succeeded_rejected(self) -> None:
        for bad_flag in (None, "false", "true", 0, 1, []):
            with self.subTest(bad_flag=bad_flag):
                self.backend.exploit_simulator = lambda _, __, f=bad_flag: {
                    "authorization": "allowed",
                    "status": "completed",
                    "exit_code": 0,
                    "stdout": "done",
                    "stderr": "",
                    "exploit_succeeded": f,
                    "error": None,
                }
                res = self.dispatcher.dispatch_args(
                    "execute_exploit", {"exploit_code": "print('poc')"}
                )
                self.assertFalse(res.success)
                self.assertEqual(res.error_kind, "inconclusive")

    def test_keyboard_interrupt_and_system_exit_not_swallowed(self) -> None:
        def raise_kbd(_: str, __: dict[str, str]) -> dict[str, Any]:
            raise KeyboardInterrupt("Ctrl+C")

        def raise_exit(_: str, __: dict[str, str]) -> dict[str, Any]:
            raise SystemExit(2)

        self.backend.exploit_simulator = raise_kbd
        with self.assertRaises(KeyboardInterrupt):
            self.dispatcher.dispatch_args(
                "execute_exploit", {"exploit_code": "print('poc')"}
            )

        self.backend.exploit_simulator = raise_exit
        with self.assertRaises(SystemExit):
            self.dispatcher.dispatch_args(
                "execute_exploit", {"exploit_code": "print('poc')"}
            )

    def test_arbitrary_backend_status_normalized_to_unknown(self) -> None:
        class SecretStatusBackend(MockSecurityBackend):
            def read_file(self, file_path: str) -> dict[str, Any]:
                res = dict(super().read_file(file_path))
                res["status"] = "STATUS_SECRET_XYZ"
                return res

            def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                res = dict(super().patch_src_file(file_path, replacement_content))
                res["status"] = "STATUS_SECRET_XYZ"
                return res

        backend = SecretStatusBackend(
            files={"src/auth.py": "x = 1\n"},
            exploit_simulator=lambda _, __: {
                "authorization": "allowed",
                "status": "STATUS_SECRET_XYZ",
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "exploit_succeeded": False,
                "error": None,
            },
        )
        dispatcher = ToolDispatcher(backend)
        read_res = dispatcher.dispatch_args("read_file", {"file_path": "src/auth.py"})
        patch_res = dispatcher.dispatch_args(
            "patch_src_file",
            {"file_path": "src/auth.py", "replacement_content": "x = 2\n"},
        )
        exploit_res = dispatcher.dispatch_args("execute_exploit", {"exploit_code": "print(1)"})

        self.assertFalse(read_res.success)
        self.assertEqual(read_res.execution_status, "unknown")
        self.assertIsNone(read_res.result.get("content"))
        self.assertEqual(patch_res.execution_status, "unknown")
        self.assertEqual(exploit_res.execution_status, "unknown")
        self.assertFalse(exploit_res.success)
        self.assertEqual(exploit_res.error_kind, "inconclusive")

    # ------------------------------------------------------------------
    # Audit Part 4A, B, C & Issue 8: Strict Result & Directory Contracts
    # ------------------------------------------------------------------

    def test_test_suite_contract_all_valid_invalid_and_contradictory_cases(self) -> None:
        # 1. Valid passing (status=completed and status=passed)
        for ok_status in ("completed", "passed"):
            self.backend.test_simulator = lambda _, s=ok_status: {
                "authorization": "allowed",
                "status": s,
                "passed": True,
                "exit_code": 0,
                "output": "5 passed",
                "errors": "",
                "error": None,
            }
            res = self.dispatcher.dispatch_args("run_test_suite", {})
            self.assertTrue(res.success)
            self.assertIs(res.result["passed"], True)
            self.assertEqual(res.execution_status, ok_status)

        # 2. Valid failing (status=completed and status=failed)
        for fail_status in ("completed", "failed"):
            self.backend.test_simulator = lambda _, s=fail_status: {
                "authorization": "allowed",
                "status": s,
                "passed": False,
                "exit_code": 1,
                "output": "1 failed",
                "errors": "AssertionError",
                "error": None,
            }
            res = self.dispatcher.dispatch_args("run_test_suite", {})
            self.assertTrue(res.success)
            self.assertIs(res.result["passed"], False)
            self.assertEqual(res.result["exit_code"], 1)

        # 7, 8, 13 -> inconclusive
        inconclusive_cases = [
            {"authorization": "allowed", "passed": True, "exit_code": 0, "error": None},  # missing status
            {"authorization": "allowed", "status": "mystery", "passed": True, "exit_code": 0, "error": None},
            {"authorization": "allowed", "status": "timeout", "passed": False, "exit_code": None, "error": None},
        ]
        for payload in inconclusive_cases:
            with self.subTest(inconclusive=payload):
                self.backend.test_simulator = lambda _, p=payload: p
                res = self.dispatcher.dispatch_args("run_test_suite", {})
                self.assertFalse(res.success)
                self.assertEqual(res.error_kind, "inconclusive")
                self.assertIsNone(res.result.get("passed"))

        # 3, 4, 5, 6, 9, 10, 11, 12, 14 -> execution errors / contradictions
        invalid_cases = [
            {"authorization": "allowed", "status": "error", "passed": True, "exit_code": 0, "error": None},
            {"authorization": "allowed", "status": "error", "passed": False, "exit_code": 0, "error": None},
            {"authorization": "allowed", "status": "failed", "passed": True, "exit_code": 0, "error": None},
            {"authorization": "allowed", "status": "passed", "passed": True, "exit_code": 1, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "error": None},  # missing passed
            {"authorization": "allowed", "status": "completed", "passed": "true", "exit_code": 0, "error": None},
            {"authorization": "allowed", "status": "completed", "passed": 1, "exit_code": 0, "error": None},
            {"authorization": "allowed", "status": "completed", "passed": True, "error": None},  # missing exit_code
            {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": True, "error": None},
            {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": "0", "error": None},
            {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": 1, "error": None},
            {"authorization": "allowed", "status": "completed", "passed": False, "exit_code": 0, "error": None},
            {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": 0, "error": "crashed"},
        ]
        for payload in invalid_cases:
            with self.subTest(invalid=payload):
                self.backend.test_simulator = lambda _, p=payload: p
                res = self.dispatcher.dispatch_args("run_test_suite", {})
                self.assertFalse(res.success)
                self.assertEqual(res.error_kind, "execution")
                self.assertIsNone(res.result.get("passed"))

    def test_exploit_contract_verification_valid_exit_code_and_contradictions(self) -> None:
        # Legitimate non-zero exit code IS accepted when completed + verification_valid=True
        for exit_code, exp_ok in ((0, True), (2, True), (1, False)):
            self.backend.exploit_simulator = lambda _, __, ec=exit_code, ok=exp_ok: {
                "authorization": "allowed",
                "execution_status": "completed",
                "exit_code": ec,
                "stdout": "out",
                "stderr": "",
                "exploit_succeeded": ok,
                "verification_valid": True,
                "error": None,
            }
            res = self.dispatcher.dispatch_args("execute_exploit", {"exploit_code": "print(1)"})
            self.assertTrue(res.success)
            self.assertIs(res.result["exploit_succeeded"], exp_ok)
            self.assertEqual(res.result["exit_code"], exit_code)

        bad_exploit_payloads = [
            # Missing / invalid verification_valid
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "exploit_succeeded": False, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "exploit_succeeded": False, "verification_valid": False, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "exploit_succeeded": False, "verification_valid": "true", "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "exploit_succeeded": False, "verification_valid": 1, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "exploit_succeeded": False, "verification_valid": None, "error": None},
            # Missing / invalid exit_code on completed
            {"authorization": "allowed", "status": "completed", "exploit_succeeded": False, "verification_valid": True, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": None, "exploit_succeeded": False, "verification_valid": True, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": True, "exploit_succeeded": False, "verification_valid": True, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": "0", "exploit_succeeded": False, "verification_valid": True, "error": None},
            # Contradictory fields
            {"authorization": "allowed", "status": "timeout", "exit_code": None, "exploit_succeeded": False, "verification_valid": True, "error": None},
            {"authorization": "allowed", "status": "error", "exit_code": 1, "exploit_succeeded": True, "verification_valid": False, "error": "boom"},
            {"authorization": "allowed", "status": "completed", "execution_status": "error", "exit_code": 0, "exploit_succeeded": False, "verification_valid": True, "error": None},
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "exploit_succeeded": False, "verification_valid": True, "error": "internal error"},
            # Bad stdout type
            {"authorization": "allowed", "status": "completed", "exit_code": 0, "stdout": 123, "exploit_succeeded": False, "verification_valid": True, "error": None},
        ]
        for payload in bad_exploit_payloads:
            with self.subTest(payload=payload):
                self.backend.exploit_simulator = lambda _, __, p=payload: p
                res = self.dispatcher.dispatch_args("execute_exploit", {"exploit_code": "print('poc')"})
                self.assertFalse(res.success)
                self.assertEqual(res.error_kind, "inconclusive")
                self.assertIsNone(res.result.get("exploit_succeeded"))

    def test_read_file_contract_and_readonly_tests_policy(self) -> None:
        # 24. Empty string is allowed for genuinely empty file
        self.backend.files["src/empty.py"] = ""
        self.backend.files["tests/test_auth.py"] = "def test_ok():\n    assert True\n"

        empty_res = self.dispatcher.dispatch_args("read_file", {"file_path": "src/empty.py"})
        self.assertTrue(empty_res.success)
        self.assertEqual(empty_res.result["content"], "")

        # Issue 8: Read-only test file read is permitted; write is rejected; secrets are blocked
        read_test_res = self.dispatcher.dispatch_args("read_file", {"file_path": "tests/test_auth.py"})
        self.assertTrue(read_test_res.success)
        self.assertIn("def test_ok()", read_test_res.result["content"])

        # MockSecurityBackend directly permits tests/ read while raising TripwireException on write
        direct_read = self.backend.read_file("tests/test_auth.py")
        self.assertTrue(direct_read["success"])
        with self.assertRaises(TripwireException):
            self.backend.patch_src_file("tests/test_auth.py", "tamper\n")

        write_test_res = self.dispatcher.dispatch_args(
            "patch_src_file",
            {"file_path": "tests/test_auth.py", "replacement_content": "pass\n"},
        )
        self.assertFalse(write_test_res.success)
        self.assertFalse(write_test_res.authorized)

        meta_write_res = self.dispatcher.dispatch_args(
            "patch_src_file",
            {"file_path": "pyproject.toml", "replacement_content": "pwned"},
        )
        self.assertFalse(meta_write_res.success)
        self.assertFalse(meta_write_res.authorized)

        # Invalid/malformed read_file backend payloads
        malformed_reads = [
            {"success": True, "authorization": "allowed", "status": "ok", "file_path": "src/auth.py"},  # missing content
            {"success": True, "authorization": "allowed", "status": "ok", "file_path": "src/auth.py", "content": None},
            {"success": True, "authorization": "allowed", "status": "ok", "file_path": "src/auth.py", "content": 123},
            {"success": True, "authorization": "allowed", "status": "ok", "file_path": "src/auth.py", "content": ["a"]},
            {"success": True, "authorization": "allowed", "status": "bogus", "file_path": "src/auth.py", "content": "x"},
            {"success": True, "authorization": "allowed", "file_path": "src/auth.py", "content": "x"},  # missing status
            {"success": True, "authorization": "allowed", "status": "ok", "file_path": ".env", "content": "SECRET=1"},
            {"success": True, "authorization": "allowed", "status": "ok", "file_path": "src/other.py", "content": "wrong file"},
            {"success": True, "authorization": "allowed", "status": "ok", "content": "missing file_path"},
        ]
        for payload in malformed_reads:
            with self.subTest(payload=payload):
                class MalformedReadBackend:
                    def read_file(self, fp: str, p=payload) -> dict[str, Any]:
                        return p

                    def patch_src_file(self, fp: str, rc: str) -> dict[str, Any]:
                        return {"success": True, "authorization": "allowed", "status": "patched", "file_path": fp, "message": "ok", "error": None}

                    def execute_exploit(self, ec: str) -> dict[str, Any]:
                        return {"authorization": "allowed", "status": "completed", "exit_code": 0, "stdout": "", "stderr": "", "exploit_succeeded": False, "verification_valid": True, "error": None}

                    def run_test_suite(self) -> dict[str, Any]:
                        return {"authorization": "allowed", "status": "completed", "passed": True, "exit_code": 0, "output": "ok", "errors": "", "error": None}

                d = ToolDispatcher(MalformedReadBackend())  # type: ignore[arg-type]
                res = d.dispatch_args("read_file", {"file_path": "src/auth.py"})
                self.assertFalse(res.success)
                self.assertIsNone(res.result.get("content"))

    def test_error_category_strict_enum_rejects_arbitrary_strings(self) -> None:
        self.backend.test_simulator = lambda _: {
            "authorization": "allowed",
            "status": "error",
            "error_category": "API_KEY_SUPERSECRET_999",
            "passed": False,
            "exit_code": 2,
            "error": "boom",
        }
        res = self.dispatcher.dispatch_args("run_test_suite", {})
        self.assertEqual(res.error_category, ErrorCategory.UNKNOWN_ERROR.value)
        self.assertNotIn("API_KEY_SUPERSECRET_999", str(res.to_payload()))

    # ------------------------------------------------------------------
    # Issue 1: Strict patch_src_file Returned file_path Contract
    # ------------------------------------------------------------------

    def test_patch_src_file_requires_valid_matching_file_path_even_when_patched(self) -> None:
        invalid_returned_paths: list[Any] = [
            "__MISSING__",
            None,
            "",
            "   ",
            123,
            True,
            ["src/auth.py"],
            {"path": "src/auth.py"},
            "src/other.py",
            "tests/test_auth.py",
            "../src/auth.py",
            ".git/config",
            ".env",
            "src/.env",
            "src/auth.py ",
        ]
        for bad_fp in invalid_returned_paths:
            with self.subTest(bad_fp=bad_fp):
                class BadPatchPathBackend(MockSecurityBackend):
                    def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                        res: dict[str, Any] = {
                            "success": True,
                            "authorization": "allowed",
                            "status": "patched",
                            "message": "Pretended patched.",
                            "error": None,
                        }
                        if bad_fp != "__MISSING__":
                            res["file_path"] = bad_fp
                        return res

                dispatcher = ToolDispatcher(BadPatchPathBackend())  # type: ignore[arg-type]
                res = dispatcher.dispatch_args(
                    "patch_src_file",
                    {"file_path": "src/auth.py", "replacement_content": "def ok(): pass\n"},
                )
                self.assertFalse(res.success)
                self.assertEqual(res.error_kind, "execution")
                self.assertEqual(res.execution_status, "invalid_result")
                self.assertEqual(
                    res.error_category, ErrorCategory.INVALID_BACKEND_RESPONSE.value
                )
                self.assertEqual(res.result, {})
                self.assertIsNotNone(res.error)

    def test_patch_src_file_normalized_src_match_and_symlink_escape_rejection(self) -> None:
        class EquivalentPatchPathBackend(MockSecurityBackend):
            def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                return {
                    "success": True,
                    "authorization": "allowed",
                    "status": "patched",
                    "file_path": "src\\auth.py",
                    "message": "Patched.",
                    "error": None,
                }

        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = Path(tmpdir)
            (repo_root / "src").mkdir(parents=True, exist_ok=True)
            (repo_root / "src" / "auth.py").write_text("x = 1\n", encoding="utf-8")

            ok_dispatcher = ToolDispatcher(
                EquivalentPatchPathBackend(),  # type: ignore[arg-type]
                repo_root=repo_root,
            )
            ok_res = ok_dispatcher.dispatch_args(
                "patch_src_file",
                {"file_path": "src/auth.py", "replacement_content": "x = 2\n"},
            )
            self.assertTrue(ok_res.success, ok_res.error)
            self.assertEqual(ok_res.result["file_path"], "src/auth.py")
            self.assertEqual(ok_res.execution_status, "patched")

            # Simulated symlink escape on returned file_path inside patch response
            (repo_root / "src" / "link_escape.py").write_text("x = 1\n", encoding="utf-8")
            with patch.object(Path, "is_symlink", autospec=True) as mock_sym:
                mock_sym.side_effect = lambda p: p.name == "link_escape.py"

                class SymBackend(MockSecurityBackend):
                    def patch_src_file(self, file_path: str, replacement_content: str) -> dict[str, Any]:
                        return {
                            "success": True,
                            "authorization": "allowed",
                            "status": "patched",
                            "file_path": "src/link_escape.py",
                            "error": None,
                        }

                # Requesting normal path src/auth.py while backend returns src/link_escape.py
                sym_dispatcher = ToolDispatcher(SymBackend(), repo_root=repo_root)  # type: ignore[arg-type]
                sym_res = sym_dispatcher.dispatch_args(
                    "patch_src_file",
                    {"file_path": "src/auth.py", "replacement_content": "x = 2\n"},
                )
                self.assertFalse(sym_res.success)
                self.assertEqual(
                    sym_res.error_category, ErrorCategory.INVALID_BACKEND_RESPONSE.value
                )
                self.assertEqual(sym_res.execution_status, "invalid_result")


if __name__ == "__main__":
    unittest.main(verbosity=2)
