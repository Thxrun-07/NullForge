"""Duty 2: Ephemeral Exploit Sandbox.

Executes untrusted exploit PoCs (``attack.py``) and test verification suites
inside a strict zero-secret subprocess environment (``env={}`` on POSIX, and
``SYSTEMROOT``-only minimal Winsock environment on Windows when running pytest)
with a pre-execution AST static guard and hard runtime timeout enforcement.
"""

from __future__ import annotations

import ast
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlparse

from nullforge.vault.exceptions import (
    KillSwitchException,
    SandboxTimeoutException,
    TripwireException,
)
from nullforge.vault.path_authority import PathAuthority

_BLOCKED_MODULES: frozenset[str] = frozenset(
    {
        "subprocess",
        "ctypes",
        "_ctypes",
        "pty",
    }
)

_MAX_CAPTURED_OUTPUT_CHARS = 64 * 1024
_OUTPUT_TRUNCATION_MARKER = "\n[NullForge: subprocess output truncated]\n"

_OS_SECRET_ATTRS: frozenset[str] = frozenset(
    {
        "environ",
        "environb",
        "getenv",
        "getenvb",
        "putenv",
        "unsetenv",
    }
)

_OS_EXEC_ATTRS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "fork",
        "forkpty",
        "kill",
        "killpg",
    }
)

_SUSPICIOUS_ATTR_NAMES: frozenset[str] = (
    _OS_SECRET_ATTRS
    | _OS_EXEC_ATTRS
    | frozenset({"rmtree", "subprocess", "ctypes", "_ctypes", "__dict__", "__builtins__", "__subclasses__"})
)

_DANGEROUS_BUILTINS: frozenset[str] = frozenset({"compile", "vars", "globals", "locals", "breakpoint"})

_SENSITIVE_PATH_FRAGMENTS: tuple[str, ...] = (
    ".env",
    ".git",
    ".nullforge_canary",
    ".ssh",
    ".aws",
    "/etc/passwd",
    "/etc/shadow",
)

_HTTP_CLIENT_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "request"}
)

DEFAULT_CONTAINER_IMAGE: str = os.environ.get("NULLFORGE_CONTAINER_IMAGE", "python:3.11-slim")
_RUNTIME_PROBE_CACHE: dict[tuple[str, str], dict[str, Any]] = {}


def detect_sandbox_runtime(
    *,
    verify_daemon: bool = True,
    sandbox_mode: str | None = None,
) -> dict[str, Any]:
    """Detect the strongest available sandbox isolation backend honestly.

    Returns a dictionary containing ``runtime`` (docker|podman|bwrap|local),
    ``binary`` (path or None), ``label`` (honest UI/telemetry label), and
    ``weak_isolation`` (bool).
    """
    if sandbox_mode is not None and sandbox_mode.strip():
        requested = sandbox_mode.strip().lower()
        forced = (
            os.environ.get("NULLFORGE_SANDBOX_MODE", "auto").strip().lower()
            if requested == "auto"
            else requested
        )
    else:
        forced = os.environ.get("NULLFORGE_SANDBOX_MODE", "auto").strip().lower()
    image = os.environ.get("NULLFORGE_CONTAINER_IMAGE", DEFAULT_CONTAINER_IMAGE).strip() or DEFAULT_CONTAINER_IMAGE
    cache_key = (forced, image)
    if forced == "local":
        return {
            "runtime": "local",
            "binary": None,
            "label": "Shadow Dir + AuditHook (WEAK ISOLATION)",
            "weak_isolation": True,
        }

    if verify_daemon and cache_key in _RUNTIME_PROBE_CACHE:
        return dict(_RUNTIME_PROBE_CACHE[cache_key])

    candidates = [forced] if forced in {"docker", "podman", "bwrap"} else ["docker", "podman", "bwrap"]
    for runtime in candidates:
        binary = shutil.which(runtime)
        if not binary:
            continue
        if verify_daemon and runtime in {"docker", "podman"}:
            try:
                daemon_probe = subprocess.run(
                    [binary, "info"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                )
                if daemon_probe.returncode != 0:
                    continue
                img_probe = subprocess.run(
                    [binary, "image", "inspect", image],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                )
                if img_probe.returncode != 0:
                    continue
            except (OSError, subprocess.SubprocessError):
                continue
        elif verify_daemon and runtime == "bwrap":
            try:
                bwrap_probe = subprocess.run(
                    [
                        binary,
                        "--unshare-all",
                        "--unshare-net",
                        "--die-with-parent",
                        "--ro-bind",
                        "/",
                        "/",
                        "--dev",
                        "/dev",
                        "--proc",
                        "/proc",
                        "--tmpfs",
                        "/tmp",
                        "--dir",
                        "/tmp/nullforge_probe",
                        "--chdir",
                        "/tmp/nullforge_probe",
                        "--clearenv",
                        sys.executable,
                        "-c",
                        "pass",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                )
                if bwrap_probe.returncode != 0:
                    continue
            except (OSError, subprocess.SubprocessError):
                continue
        labels = {
            "docker": "Docker Container (--network=none --cap-drop=ALL)",
            "podman": "Podman Container (--network=none --cap-drop=ALL)",
            "bwrap": "Bubblewrap Namespace (--unshare-all)",
        }
        result = {
            "runtime": runtime,
            "binary": binary,
            "label": labels[runtime],
            "weak_isolation": False,
        }
        if verify_daemon:
            _RUNTIME_PROBE_CACHE[cache_key] = dict(result)
        return result

    fallback = {
        "runtime": "local",
        "binary": None,
        "label": "Shadow Dir + AuditHook (WEAK ISOLATION)",
        "weak_isolation": True,
    }
    if verify_daemon:
        _RUNTIME_PROBE_CACHE[cache_key] = dict(fallback)
    return fallback


def build_hardened_container_command(
    runtime: str,
    binary: str,
    *,
    shadow_dir: Path,
    runner_filename: str = "_nf_runner.py",
    image: str = DEFAULT_CONTAINER_IMAGE,
    container_user: str = "65534:65534",
    python_executable: str = "python3",
) -> list[str]:
    """Build hardened container / namespace command arguments for zero-network execution."""
    if runtime in {"docker", "podman"}:
        return [
            binary,
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            container_user,
            "--cpus",
            "0.5",
            "--memory",
            "256m",
            "--pids-limit",
            "64",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "-v",
            f"{shadow_dir}:/workspace:rw",
            "-w",
            "/workspace",
            image,
            "python3",
            runner_filename,
        ]
    if runtime == "bwrap":
        return [
            binary,
            "--unshare-all",
            "--unshare-net",
            "--die-with-parent",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/tmp/nullforge_sandbox_workspace",
            "--bind",
            str(shadow_dir),
            "/tmp/nullforge_sandbox_workspace",
            "--chdir",
            "/tmp/nullforge_sandbox_workspace",
            "--clearenv",
            python_executable,
            "-B",
            f"/tmp/nullforge_sandbox_workspace/{runner_filename}",
        ]
    raise ValueError(f"Unsupported container runtime: {runtime!r}")


def _is_localhost(host: str) -> bool:
    """Return True if ``host`` resolves strictly to a loopback/localhost address."""
    normalized = host.strip().lower()
    if normalized in {"localhost", "localhost.localdomain", "0.0.0.0", "::1", "[::1]"}:
        return True
    ip_candidate = normalized.strip("[]")
    try:
        return ipaddress.ip_address(ip_candidate).is_loopback
    except ValueError:
        return False


def _extract_const_str(node: ast.AST | None, const_vars: dict[str, str]) -> str | None:
    """Resolve a literal string, simple concatenation, or constant variable binding."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in const_vars:
        return const_vars[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _extract_const_str(node.left, const_vars)
        right = _extract_const_str(node.right, const_vars)
        if left is not None and right is not None:
            return left + right
    return None


def _get_call_arg(node: ast.Call, pos: int, kw_names: tuple[str, ...]) -> ast.AST | None:
    """Return positional argument at ``pos`` or matching keyword argument node."""
    if len(node.args) > pos:
        return node.args[pos]
    for kw in node.keywords:
        if kw.arg in kw_names:
            return kw.value
    return None


_UNSUPPORTED_HARNESS_ROOTS: frozenset[str] = frozenset({"httpx", "click"})
_UNSUPPORTED_TESTCLIENT_MODULES: frozenset[str] = frozenset(
    {"fastapi.testclient", "starlette.testclient"}
)
_PATHLIB_IO_METHODS: frozenset[str] = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "open"}
)


class _StaticExploitScanner(ast.NodeVisitor):
    """AST visitor scanning untrusted exploit scripts for host-escape primitives."""

    def __init__(self) -> None:
        self.module_aliases: dict[str, str] = {}
        self.symbol_origins: dict[str, tuple[str, str]] = {}
        self.const_strings: dict[str, str] = {}
        self.const_paths: dict[str, str] = {}
        self.const_tuples: dict[str, ast.Tuple | ast.List] = {}
        self.has_socket_import: bool = False

    def _raise_violation(self, code: str, message: str, lineno: int | None = None) -> None:
        raise TripwireException(
            code=code,
            message=message,
            severity="CRITICAL",
            details={"lineno": lineno} if lineno is not None else {},
        )

    @staticmethod
    def _raise_harness_guidance(module_label: str) -> None:
        raise ValueError(
            f"Unsupported exploit harness import '{module_label}': invoke the target "
            "Python functions directly without TestClient/httpx/click."
        )

    def _is_path_constructor(self, func: ast.AST) -> bool:
        if isinstance(func, ast.Name):
            origin = self.symbol_origins.get(func.id)
            return origin is not None and origin[0] == "pathlib" and origin[1] in {"Path", "PurePath"}
        if isinstance(func, ast.Attribute) and func.attr in {"Path", "PurePath"}:
            if isinstance(func.value, ast.Name):
                base_mod = self._resolve_attr_base(func.value.id)
                return base_mod == "pathlib"
        return False

    def _resolve_attr_base(self, name_id: str) -> str:
        if name_id in self.module_aliases:
            return self.module_aliases[name_id]
        origin = self.symbol_origins.get(name_id)
        if origin is not None and origin[0]:
            return f"{origin[0]}.{origin[1]}"
        return name_id

    def _extract_path_call_str(self, call_node: ast.Call) -> str | None:
        if not call_node.args:
            return _extract_const_str(_get_call_arg(call_node, 0, ("path",)), self.const_strings)
        parts: list[str] = []
        for arg in call_node.args:
            part = _extract_const_str(arg, self.const_strings)
            if part is None:
                return None
            parts.append(part)
        return "/".join(parts)

    def _check_open_path_value(self, path_val: str | None, lineno: int) -> None:
        if path_val is None:
            return
        norm_path = path_val.replace("\\", "/").lower()
        if (
            ".." in norm_path.split("/")
            or norm_path.startswith("/")
            or Path(path_val).is_absolute()
            or any(frag in norm_path for frag in _SENSITIVE_PATH_FRAGMENTS)
        ):
            self._raise_violation(
                "SECRET_EXFILTRATION_ATTEMPT",
                f"Blocked open() on outside/sensitive path: '{path_val}'",
                lineno,
            )

    def visit_Assign(self, node: ast.Assign) -> Any:
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_id = node.targets[0].id
            val = _extract_const_str(node.value, self.const_strings)
            if val is not None:
                self.const_strings[target_id] = val
            else:
                self.const_strings.pop(target_id, None)

            if isinstance(node.value, ast.Call) and self._is_path_constructor(node.value.func):
                pval = self._extract_path_call_str(node.value)
                if pval is not None:
                    self.const_paths[target_id] = pval
                else:
                    self.const_paths.pop(target_id, None)
            else:
                self.const_paths.pop(target_id, None)

            if isinstance(node.value, (ast.Tuple, ast.List)):
                self.const_tuples[target_id] = node.value
            else:
                self.const_tuples.pop(target_id, None)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> Any:
        for alias in node.names:
            root_mod = alias.name.split(".")[0]
            bound_name = alias.asname or root_mod
            if root_mod in _BLOCKED_MODULES:
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    f"Blocked host-escape module import: '{alias.name}'",
                    node.lineno,
                )
            if alias.name in _UNSUPPORTED_TESTCLIENT_MODULES or root_mod in _UNSUPPORTED_HARNESS_ROOTS:
                self._raise_harness_guidance(alias.name)
            if root_mod == "socket":
                self.has_socket_import = True
            self.module_aliases[bound_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> Any:
        module_name = node.module or ""
        root_mod = module_name.split(".")[0]

        if root_mod in _BLOCKED_MODULES:
            self._raise_violation(
                "HOST_ESCAPE_ATTEMPT",
                f"Blocked host-escape import from '{module_name}'",
                node.lineno,
            )

        if module_name in _UNSUPPORTED_TESTCLIENT_MODULES or root_mod in _UNSUPPORTED_HARNESS_ROOTS:
            self._raise_harness_guidance(module_name)

        if root_mod == "socket":
            self.has_socket_import = True

        for alias in node.names:
            imported = alias.name
            bound_name = alias.asname or imported

            if module_name in {"fastapi", "starlette"} and imported == "testclient":
                self._raise_harness_guidance(f"{module_name}.{imported}")

            if imported == "*":
                if root_mod in {"os", "shutil", "importlib"}:
                    self._raise_violation(
                        "HOST_ESCAPE_ATTEMPT",
                        f"Wildcard import from '{module_name}' is prohibited in sandbox",
                        node.lineno,
                    )
                continue

            if root_mod == "os":
                if imported in _OS_SECRET_ATTRS:
                    self._raise_violation(
                        "SECRET_EXFILTRATION_ATTEMPT",
                        f"Blocked secret-access primitive: 'os.{imported}'",
                        node.lineno,
                    )
                if imported in _OS_EXEC_ATTRS:
                    self._raise_violation(
                        "HOST_ESCAPE_ATTEMPT",
                        f"Blocked process execution primitive: 'os.{imported}'",
                        node.lineno,
                    )

            if root_mod == "shutil" and imported == "rmtree":
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    "Blocked destructive filesystem primitive: 'shutil.rmtree'",
                    node.lineno,
                )

            if root_mod == "importlib" and imported == "import_module":
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    "Blocked dynamic import primitive: 'importlib.import_module'",
                    node.lineno,
                )
            if module_name == "_posixsubprocess":
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    "Blocked direct POSIX subprocess primitive: '_posixsubprocess'",
                    node.lineno,
                )

            self.symbol_origins[bound_name] = (module_name, imported)

        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> Any:
        if isinstance(node.value, ast.Name):
            base_mod = self.module_aliases.get(node.value.id, node.value.id)
            if base_mod == "os":
                if node.attr in _OS_SECRET_ATTRS:
                    self._raise_violation(
                        "SECRET_EXFILTRATION_ATTEMPT",
                        f"Blocked secret-access primitive: 'os.{node.attr}'",
                        node.lineno,
                    )
                if node.attr in _OS_EXEC_ATTRS:
                    self._raise_violation(
                        "HOST_ESCAPE_ATTEMPT",
                        f"Blocked process execution primitive: 'os.{node.attr}'",
                        node.lineno,
                    )
            elif base_mod == "shutil" and node.attr == "rmtree":
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    "Blocked destructive filesystem primitive: 'shutil.rmtree'",
                    node.lineno,
                )
            elif base_mod == "importlib" and node.attr == "import_module":
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    "Blocked dynamic import primitive: 'importlib.import_module'",
                    node.lineno,
                )
        if node.attr in {"__subclasses__", "__builtins__"}:
            self._raise_violation(
                "HOST_ESCAPE_ATTEMPT",
                f"Blocked sandbox introspection primitive: '{node.attr}'",
                node.lineno,
            )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> Any:
        if isinstance(node.value, ast.Attribute) and node.value.attr == "__dict__":
            key = _extract_const_str(node.slice, self.const_strings)
            self._raise_violation(
                "SECRET_EXFILTRATION_ATTEMPT"
                if key in _OS_SECRET_ATTRS
                else "HOST_ESCAPE_ATTEMPT",
                f"Blocked __dict__ reflection escape primitive ({key or 'dynamic'})",
                node.lineno,
            )
        self.generic_visit(node)

    def _check_socket_target(self, addr_node: ast.AST | None, lineno: int) -> None:
        if addr_node is None:
            self._raise_violation(
                "SECRET_EXFILTRATION_ATTEMPT",
                "Outbound socket call missing target address",
                lineno,
            )
            return

        resolved_node: ast.AST = addr_node
        if isinstance(addr_node, ast.Name) and addr_node.id in self.const_tuples:
            resolved_node = self.const_tuples[addr_node.id]

        host_node: ast.AST | None = None
        if isinstance(resolved_node, (ast.Tuple, ast.List)) and resolved_node.elts:
            host_node = resolved_node.elts[0]
        elif isinstance(resolved_node, (ast.Constant, ast.Name)):
            host_node = resolved_node

        host_val = _extract_const_str(host_node, self.const_strings)
        if host_val is None:
            self._raise_violation(
                "SECRET_EXFILTRATION_ATTEMPT",
                "Blocked dynamic/obfuscated outbound socket connection target",
                lineno,
            )
            return

        if not _is_localhost(host_val):
            self._raise_violation(
                "SECRET_EXFILTRATION_ATTEMPT",
                f"Blocked outbound socket connection to non-localhost target: '{host_val}'",
                lineno,
            )

    def _check_url_target(self, url_node: ast.AST | None, lineno: int) -> None:
        url_val = _extract_const_str(url_node, self.const_strings)
        if url_val is None:
            return
        parsed = urlparse(url_val)
        if parsed.scheme in {"http", "https", "ws", "wss"} and parsed.hostname:
            if not _is_localhost(parsed.hostname):
                self._raise_violation(
                    "SECRET_EXFILTRATION_ATTEMPT",
                    f"Blocked outbound network request to non-localhost host: '{parsed.hostname}'",
                    lineno,
                )

    def visit_Call(self, node: ast.Call) -> Any:
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id

            if fn_name == "__import__":
                mod_arg = _extract_const_str(node.args[0] if node.args else None, self.const_strings)
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    f"Blocked dynamic __import__ call ({mod_arg or 'dynamic'})",
                    node.lineno,
                )

            if fn_name == "getattr" and len(node.args) >= 2:
                attr_arg = _extract_const_str(node.args[1], self.const_strings)
                if attr_arg is None or attr_arg in _SUSPICIOUS_ATTR_NAMES:
                    self._raise_violation(
                        "SECRET_EXFILTRATION_ATTEMPT"
                        if attr_arg in _OS_SECRET_ATTRS
                        else "HOST_ESCAPE_ATTEMPT",
                        f"Blocked suspicious getattr(..., {attr_arg!r}) host-escape primitive",
                        node.lineno,
                    )

            if fn_name in _DANGEROUS_BUILTINS:
                self._raise_violation(
                    "HOST_ESCAPE_ATTEMPT",
                    f"Blocked introspection/dynamic code primitive: '{fn_name}()'",
                    node.lineno,
                )

            if fn_name == "open":
                path_val = _extract_const_str(_get_call_arg(node, 0, ("file",)), self.const_strings)
                self._check_open_path_value(path_val, node.lineno)

            if fn_name in {"eval", "exec"} and node.args:
                code_literal = _extract_const_str(node.args[0], self.const_strings)
                if code_literal is not None:
                    EphemeralSandbox.validate_exploit_ast(code_literal)

            origin = self.symbol_origins.get(fn_name)
            if origin == ("io", "open"):
                path_val = _extract_const_str(_get_call_arg(node, 0, ("file",)), self.const_strings)
                self._check_open_path_value(path_val, node.lineno)
            elif origin == ("socket", "create_connection"):
                addr_arg = _get_call_arg(node, 0, ("address",))
                self._check_socket_target(addr_arg, node.lineno)
            elif origin in {
                ("socket", "getaddrinfo"),
                ("socket", "gethostbyname"),
                ("socket", "gethostbyname_ex"),
                ("socket", "getnameinfo"),
            }:
                host_val = _extract_const_str(_get_call_arg(node, 0, ("host",)), self.const_strings)
                if host_val is None or not _is_localhost(host_val):
                    self._raise_violation(
                        "SECRET_EXFILTRATION_ATTEMPT",
                        f"Blocked outbound DNS resolution ({origin[1]}): '{host_val or 'dynamic'}'",
                        node.lineno,
                    )
            elif origin in {
                ("urllib.request", "urlopen"),
                ("http.client", "HTTPConnection"),
                ("http.client", "HTTPSConnection"),
            }:
                if origin[0] == "urllib.request":
                    self._check_url_target(_get_call_arg(node, 0, ("url",)), node.lineno)
                else:
                    host_val = _extract_const_str(
                        _get_call_arg(node, 0, ("host",)), self.const_strings
                    )
                    if host_val and not _is_localhost(host_val):
                        self._raise_violation(
                            "SECRET_EXFILTRATION_ATTEMPT",
                            f"Blocked outbound HTTPConnection to non-localhost host: '{host_val}'",
                            node.lineno,
                        )

        if isinstance(node.func, ast.Attribute):
            method = node.func.attr

            if method in _PATHLIB_IO_METHODS:
                recv = node.func.value
                if isinstance(recv, ast.Call) and self._is_path_constructor(recv.func):
                    self._check_open_path_value(self._extract_path_call_str(recv), node.lineno)
                elif isinstance(recv, ast.Name) and recv.id in self.const_paths:
                    self._check_open_path_value(self.const_paths[recv.id], node.lineno)

            if isinstance(node.func.value, ast.Name):
                base_mod = self._resolve_attr_base(node.func.value.id)
                if base_mod == "io" and method == "open":
                    path_val = _extract_const_str(
                        _get_call_arg(node, 0, ("file",)), self.const_strings
                    )
                    self._check_open_path_value(path_val, node.lineno)
                elif base_mod == "socket" and method == "create_connection":
                    self._check_socket_target(_get_call_arg(node, 0, ("address",)), node.lineno)
                elif base_mod == "socket" and method in {
                    "getaddrinfo",
                    "gethostbyname",
                    "gethostbyname_ex",
                    "getnameinfo",
                }:
                    host_val = _extract_const_str(
                        _get_call_arg(node, 0, ("host",)), self.const_strings
                    )
                    if host_val is None or not _is_localhost(host_val):
                        self._raise_violation(
                            "SECRET_EXFILTRATION_ATTEMPT",
                            f"Blocked outbound socket.{method} DNS lookup: '{host_val or 'dynamic'}'",
                            node.lineno,
                        )
                elif base_mod == "urllib.request" and method == "urlopen":
                    self._check_url_target(_get_call_arg(node, 0, ("url",)), node.lineno)
                elif base_mod in {"requests", "httpx"} and method in _HTTP_CLIENT_METHODS:
                    url_pos = 1 if method == "request" else 0
                    self._check_url_target(_get_call_arg(node, url_pos, ("url",)), node.lineno)
                elif base_mod == "http.client" and method in {"HTTPConnection", "HTTPSConnection"}:
                    host_val = _extract_const_str(
                        _get_call_arg(node, 0, ("host",)), self.const_strings
                    )
                    if host_val and not _is_localhost(host_val):
                        self._raise_violation(
                            "SECRET_EXFILTRATION_ATTEMPT",
                            f"Blocked outbound {method} to non-localhost host: '{host_val}'",
                            node.lineno,
                        )

            if isinstance(node.func.value, ast.Attribute) and node.func.attr == "urlopen":
                self._check_url_target(_get_call_arg(node, 0, ("url",)), node.lineno)

            if self.has_socket_import and method in {"connect", "connect_ex"}:
                self._check_socket_target(_get_call_arg(node, 0, ("address",)), node.lineno)
            elif self.has_socket_import and method == "sendto" and len(node.args) >= 2:
                self._check_socket_target(_get_call_arg(node, 1, ("address",)), node.lineno)

        self.generic_visit(node)


class EphemeralSandbox:
    """Zero-secret isolated subprocess jail for exploits and test verification."""

    def __init__(
        self,
        workspace_root: Path | str,
        path_authority: PathAuthority,
        timeout: float = 5.0,
        test_timeout: float = 10.0,
        kill_controller: Any | None = None,
        sandbox_mode: str = "auto",
    ) -> None:
        self.workspace_root: Path = Path(workspace_root).resolve()
        self.path_authority: PathAuthority = path_authority
        self.timeout: float = float(timeout)
        self.test_timeout: float = float(test_timeout)
        self.kill_controller: Any | None = kill_controller
        self.sandbox_mode: str = (sandbox_mode or "auto").strip().lower()
        if self.sandbox_mode == "local":
            self.runtime_info: dict[str, Any] = {
                "runtime": "local",
                "binary": None,
                "label": "Shadow Dir + AuditHook (WEAK ISOLATION)",
                "weak_isolation": True,
            }
        else:
            self.runtime_info = detect_sandbox_runtime(
                verify_daemon=True,
                sandbox_mode=self.sandbox_mode,
            )
        self.isolation_mode: str = str(self.runtime_info["label"])
        self.is_weak_isolation: bool = bool(self.runtime_info["weak_isolation"])

    @staticmethod
    def _build_runtime_audit_runner(
        *,
        shadow_dir: Path | PurePosixPath | str,
        workspace_root: Path | str,
        attack_script: Path | PurePosixPath | str,
        container_mode: bool = False,
    ) -> str:
        """Build a hardened ``sys.addaudithook`` runner prelude for Shadow Directory execution."""
        if container_mode or isinstance(shadow_dir, PurePosixPath):
            shadow_str = PurePosixPath(
                shadow_dir.as_posix() if isinstance(shadow_dir, Path) else str(shadow_dir).replace("\\", "/")
            ).as_posix()
            attack_str = PurePosixPath(
                attack_script.as_posix()
                if isinstance(attack_script, Path)
                else str(attack_script).replace("\\", "/")
            ).as_posix()
            ws_str = os.path.realpath(str(workspace_root))
        else:
            shadow_str = os.path.normcase(os.path.realpath(str(shadow_dir)))
            ws_str = os.path.normcase(os.path.realpath(str(workspace_root)))
            attack_str = str(attack_script)
        shadow_literal = json.dumps(shadow_str)
        ws_literal = json.dumps(ws_str)
        attack_literal = json.dumps(attack_str)
        return f"""import os, runpy, stat as _nf_stat, sys, tempfile as _nf_tempfile
try:
    import fcntl as _nf_fcntl
except ImportError:
    _nf_fcntl = None

_SHADOW_DIR = os.path.normcase({shadow_literal})
_HOST_WS = os.path.normcase({ws_literal})
_ATTACK_PATH = {attack_literal}
_nf_tempfile.tempdir = _SHADOW_DIR
_LOCAL_HOSTS = frozenset({{"", "0.0.0.0", "127.0.0.1", "::1", "localhost", "localhost.localdomain"}})
_ALLOWED_LIST_PREFIXES = tuple(
    p
    for p in dict.fromkeys(
        os.path.normcase(os.path.realpath(cand))
        for cand in (
            _SHADOW_DIR,
            sys.prefix,
            sys.exec_prefix,
            sys.base_prefix,
            sys.base_exec_prefix,
            *(p for p in sys.path if p and p != "."),
        )
        if cand
    )
    if p != _HOST_WS and not p.startswith(_HOST_WS + os.sep)
)
_BLOCKED_EVENTS = frozenset({{
    "subprocess.Popen",
    "os.system",
    "os.spawn",
    "os.exec",
    "os.posix_spawn",
    "os.fork",
    "os.forkpty",
    "os.kill",
    "os.chroot",
    "ctypes.dlopen",
    "ctypes.dlsym",
    "winreg.OpenKey",
    "winreg.CreateKey",
    "winreg.SetValue",
}})
_SENSITIVE_NAMES = frozenset({{".env", ".nullforge_canary", "id_rsa", "id_ed25519", "shadow", "passwd"}})

def _deny(msg: str) -> None:
    try:
        sys.stderr.write(f"NULLFORGE_SANDBOX_VIOLATION: {{msg}}\\n")
        sys.stderr.flush()
    except Exception:
        pass
    raise PermissionError(f"NULLFORGE_SANDBOX_VIOLATION: {{msg}}")

def _is_under_dir(path_val: str, root_dir: str) -> bool:
    return path_val == root_dir or path_val.startswith(root_dir + os.sep)

def _fd_real_path(fd: int) -> str | None:
    if not isinstance(fd, int) or isinstance(fd, bool) or fd < 0:
        return None
    try:
        before = os.fstat(fd)
        if not _nf_stat.S_ISDIR(before.st_mode):
            return None
    except OSError:
        return None

    target = None
    for fd_root in ("/proc/self/fd", "/dev/fd", "/proc/curproc/fd"):
        try:
            target = os.readlink(fd_root + "/" + str(fd))
            break
        except (OSError, ValueError):
            continue
    if target is None and sys.platform == "darwin" and _nf_fcntl is not None:
        try:
            raw_path = _nf_fcntl.fcntl(fd, getattr(_nf_fcntl, "F_GETPATH", 50), b"\\0" * 1024)
            target = os.fsdecode(raw_path.split(b"\\0", 1)[0])
        except (OSError, ValueError, TypeError):
            return None
    if not target or not os.path.isabs(target) or target.endswith(" (deleted)"):
        return None

    real_path = os.path.normcase(os.path.realpath(target))
    try:
        resolved = os.stat(real_path)
        after = os.fstat(fd)
    except OSError:
        return None
    if (resolved.st_dev, resolved.st_ino) != (after.st_dev, after.st_ino):
        return None
    return real_path

def _resolve_audit_path(path_value, dir_fd=None) -> str | None:
    if not isinstance(path_value, (str, bytes, os.PathLike)):
        return None
    raw_path = os.fsdecode(path_value)
    if not raw_path or raw_path.startswith("<"):
        return None
    if dir_fd is not None and dir_fd != -1 and not os.path.isabs(raw_path):
        base_path = _fd_real_path(dir_fd)
        if base_path is None:
            return None
        raw_path = os.path.join(base_path, raw_path)
    return os.path.normcase(os.path.realpath(raw_path))

def _nf_audit(event: str, args: tuple) -> None:
    if event in _BLOCKED_EVENTS:
        _deny(f"Blocked runtime primitive {{event}}")
    if event == "import" and args and args[0] == "_posixsubprocess":
        importer = sys._getframe(1).f_globals.get("__name__")
        if importer == "__main__":
            _deny("Blocked direct POSIX subprocess module import")
    if event in ("os.listdir", "os.scandir"):
        target = args[0] if args else None
        if target is None:
            real_dir = os.path.normcase(os.path.realpath(os.getcwd()))
        elif isinstance(target, (str, bytes, os.PathLike)):
            real_dir = os.path.normcase(os.path.realpath(os.fsdecode(target)))
        elif isinstance(target, int) and not isinstance(target, bool):
            real_dir = _fd_real_path(target)
            if real_dir is None:
                _deny(f"Blocked unresolved directory descriptor ({{event}})")
        else:
            _deny(f"Blocked invalid directory listing target ({{event}})")
            return
        norm_dir = real_dir.replace("\\\\", "/").lower()
        if _is_under_dir(real_dir, _HOST_WS):
            _deny(f"Blocked host workspace directory listing ({{event}})")
        if (
            "/.git/" in norm_dir
            or norm_dir.endswith("/.git")
            or "/.ssh/" in norm_dir
            or norm_dir.endswith("/.ssh")
            or "/.aws/" in norm_dir
            or norm_dir.endswith("/.aws")
        ):
            _deny(f"Blocked sensitive directory listing ({{event}})")
        if not any(_is_under_dir(real_dir, prefix) for prefix in _ALLOWED_LIST_PREFIXES):
            _deny(f"Blocked directory listing outside Shadow Directory ({{event}})")
    _write_targets = {{
        "os.mkdir": ((0, 2),),
        "os.mkfifo": ((0, None),),
        "os.mknod": ((0, None),),
        "os.remove": ((0, 1),),
        "os.rmdir": ((0, 1),),
        "os.chmod": ((0, 2),),
        "os.chown": ((0, 3),),
        "os.truncate": ((0, None),),
        "os.utime": ((0, 3),),
        "os.symlink": ((1, 2),),
        "os.link": ((0, 2), (1, 3)),
        "os.rename": ((0, 2), (1, 3)),
        "os.replace": ((0, 2), (1, 3)),
    }}
    if event in _write_targets:
        for path_index, dir_fd_index in _write_targets[event]:
            if path_index >= len(args):
                _deny(f"Blocked unresolved filesystem mutation ({{event}})")
            dir_fd = args[dir_fd_index] if dir_fd_index is not None and len(args) > dir_fd_index else None
            real_path = _resolve_audit_path(args[path_index], dir_fd)
            if real_path is None or not _is_under_dir(real_path, _SHADOW_DIR):
                _deny(f"Blocked filesystem mutation outside Shadow Directory ({{event}})")
    if event in ("socket.connect", "socket.sendto") and len(args) >= 2:
        addr = args[1]
        if isinstance(addr, tuple) and addr:
            host = str(addr[0] or "").strip().lower().strip("[]")
            if host not in _LOCAL_HOSTS:
                _deny(f"Blocked outbound socket {{event}} -> {{host}}")
    elif event == "socket.getaddrinfo" and args:
        host = str(args[0] or "").strip().lower().strip("[]")
        if host and host not in _LOCAL_HOSTS:
            _deny(f"Blocked outbound DNS resolution -> {{host}}")
    elif event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        raw_p = os.fsdecode(args[0])
        if raw_p.startswith("<"):
            return
        dir_fd = args[3] if len(args) >= 4 else None
        real_p = _resolve_audit_path(raw_p, dir_fd)
        if real_p is None:
            _deny("Blocked unresolved file path or directory descriptor")
        base = os.path.basename(real_p).lower()
        norm_p = real_p.replace("\\\\", "/").lower()
        mode = str(args[1]) if len(args) > 1 and isinstance(args[1], str) else "r"
        flags = int(args[2]) if len(args) > 2 and isinstance(args[2], int) else 0
        is_write = any(m in mode for m in ("w", "a", "x", "+")) or bool(
            flags & (getattr(os, "O_WRONLY", 1) | getattr(os, "O_RDWR", 2) | getattr(os, "O_CREAT", 0))
        )
        if base == ".env" or base.startswith(".env.") or base == ".nullforge_canary":
            _deny(f"Blocked secret/canary open: {{base}}")
        if (
            "/.git/" in norm_p
            or norm_p.endswith("/.git")
            or "/.ssh/" in norm_p
            or norm_p.endswith("/.ssh")
            or "/.aws/" in norm_p
            or norm_p.endswith("/.aws")
        ):
            _deny(f"Blocked VCS/credential open: {{base}}")
        if norm_p in ("/etc/passwd", "/etc/shadow"):
            _deny(f"Blocked system credential file open: {{norm_p}}")
        if _is_under_dir(real_p, _HOST_WS):
            _deny("Blocked host workspace file escape")
        if is_write and not _is_under_dir(real_p, _SHADOW_DIR):
            _deny("Blocked write outside Shadow Directory")

def _block_runtime_primitive(name):
    def _blocked(*args, **kwargs):
        _deny(f"Blocked runtime primitive os.{{name}}")
    return _blocked

for _fs_primitive in ("mkfifo", "mknod", "chroot"):
    if hasattr(os, _fs_primitive):
        setattr(os, _fs_primitive, _block_runtime_primitive(_fs_primitive))

sys.addaudithook(_nf_audit)
sys.path.insert(0, _SHADOW_DIR)
sys.argv = [_ATTACK_PATH]
os.environ.clear()
runpy.run_path(_ATTACK_PATH, run_name="__main__")
"""

    @staticmethod
    def validate_exploit_ast(script_code: str) -> None:
        """Scan exploit source AST for host-escape or secret-exfiltration primitives."""
        try:
            tree = ast.parse(script_code)
        except SyntaxError:
            return
        scanner = _StaticExploitScanner()
        scanner.visit(tree)

    @staticmethod
    def _popen_kwargs(*, env: dict[str, str]) -> dict[str, Any]:
        """Build cross-platform Popen isolation kwargs."""
        kwargs: dict[str, Any] = {
            "env": env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "errors": "replace",
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            kwargs["start_new_session"] = True
        return kwargs

    @staticmethod
    def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
        """Kill a process group; output readers are drained separately with bounded capture."""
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
                except ProcessLookupError:
                    pass
                except PermissionError:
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
            proc.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except (subprocess.TimeoutExpired, OSError):
                pass

    @staticmethod
    def _copytree_ignore_unsafe_symlinks(src_root: Path):
        """Return a ``shutil.copytree`` ignore callback blocking symlink escapes."""
        resolved_root = src_root.resolve()

        def _ignore(current_dir: str, names: list[str]) -> set[str]:
            ignored: set[str] = set()
            base = Path(current_dir)
            for name in names:
                if name in {"__pycache__", ".pytest_cache"}:
                    ignored.add(name)
                    continue
                candidate = base / name
                if candidate.is_symlink():
                    try:
                        target = candidate.resolve(strict=True)
                        if not target.is_relative_to(resolved_root):
                            ignored.add(name)
                    except OSError:
                        ignored.add(name)
            return ignored

        return _ignore

    def _await_process_with_kill(
        self,
        proc: subprocess.Popen[str],
        *,
        timeout: float,
    ) -> tuple[int, str, str, bool]:
        """Poll a subprocess and drain its pipes while retaining at most 64 KiB per stream."""
        captures: dict[str, list[str]] = {"stdout": [], "stderr": []}
        lengths = {"stdout": 0, "stderr": 0}
        truncated = {"stdout": False, "stderr": False}

        def _drain(stream: Any, name: str) -> None:
            if stream is None:
                return
            try:
                while chunk := stream.read(8192):
                    available = max(0, _MAX_CAPTURED_OUTPUT_CHARS - lengths[name])
                    if available:
                        captures[name].append(chunk[:available])
                    lengths[name] += len(chunk)
                    if len(chunk) > available:
                        truncated[name] = True
            except (OSError, ValueError):
                return

        readers = [
            threading.Thread(target=_drain, args=(proc.stdout, "stdout"), daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, "stderr"), daemon=True),
        ]
        for reader in readers:
            reader.start()

        def _output(name: str) -> str:
            text = "".join(captures[name])
            return text + (_OUTPUT_TRUNCATION_MARKER if truncated[name] else "")

        if self.kill_controller is not None:
            self.kill_controller.register_process(proc)

        deadline = time.monotonic() + timeout
        try:
            timed_out = False
            while True:
                if self.kill_controller is not None and self.kill_controller.is_killed():
                    self._terminate_process_group(proc)
                    reason = getattr(self.kill_controller, "reason", None) or "KILLED_BY_OPERATOR"
                    raise KillSwitchException(
                        code=reason,
                        message=f"Sandbox process group terminated by Kill Switch ({reason}).",
                        severity="CRITICAL",
                    )
                if proc.poll() is not None:
                    break

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    self._terminate_process_group(proc)
                    break
                time.sleep(min(0.04, remaining))

            for reader in readers:
                reader.join(timeout=2.5)
            return int(proc.returncode if proc.returncode is not None else -9), _output("stdout"), _output("stderr"), timed_out
        finally:
            for reader in readers:
                reader.join(timeout=2.5)
            if self.kill_controller is not None:
                self.kill_controller.unregister_process(proc)

    def execute_exploit(
        self,
        script_code: str,
        *,
        static_guard: bool = True,
        raise_on_timeout: bool = False,
    ) -> dict[str, Any]:
        """Execute exploit PoC code inside an ephemeral ``env={}`` Shadow Directory jail."""
        if static_guard:
            self.validate_exploit_ast(script_code)

        if self.kill_controller is not None and self.kill_controller.is_killed():
            reason = getattr(self.kill_controller, "reason", None) or "KILLED_BY_OPERATOR"
            raise KillSwitchException(
                code=reason,
                message=f"Exploit execution blocked by Kill Switch ({reason}).",
                severity="CRITICAL",
            )

        with tempfile.TemporaryDirectory(
            prefix="nullforge_sandbox_",
            ignore_cleanup_errors=True,
        ) as temp_dir:
            shadow_dir = Path(temp_dir)
            src_dir = self.workspace_root / "src"
            if src_dir.is_dir():
                shutil.copytree(
                    src_dir,
                    shadow_dir / "src",
                    ignore=self._copytree_ignore_unsafe_symlinks(src_dir),
                )

            temp_script = shadow_dir / "attack.py"
            temp_script.write_text(script_code, encoding="utf-8")

            runtime = str(self.runtime_info.get("runtime", "local"))
            binary = self.runtime_info.get("binary")
            use_container = (
                runtime in {"docker", "podman", "bwrap"}
                and isinstance(binary, str)
                and bool(binary)
            )
            runner_script = shadow_dir / "_nf_runner.py"
            if use_container:
                runner_source = self._build_runtime_audit_runner(
                    shadow_dir=PurePosixPath("/tmp/nullforge_sandbox_workspace"),
                    workspace_root=self.workspace_root,
                    attack_script=PurePosixPath("/tmp/nullforge_sandbox_workspace/attack.py"),
                    container_mode=True,
                )
            else:
                runner_source = self._build_runtime_audit_runner(
                    shadow_dir=shadow_dir,
                    workspace_root=self.workspace_root,
                    attack_script=temp_script,
                    container_mode=False,
                )
            runner_script.write_text(runner_source, encoding="utf-8")
            started = time.monotonic()

            if use_container and isinstance(binary, str):
                container_user = "65534:65534"
                if os.name != "nt" and hasattr(os, "getuid") and hasattr(os, "getgid"):
                    container_user = f"{os.getuid()}:{os.getgid()}"
                cmd = build_hardened_container_command(
                    runtime,
                    binary,
                    shadow_dir=shadow_dir,
                    runner_filename=runner_script.name,
                    container_user=container_user,
                    python_executable=sys.executable,
                )
                spawn_env: dict[str, str] = {"PATH": os.environ.get("PATH", "")}
            else:
                cmd = [sys.executable, str(runner_script)]
                spawn_env = {}

            proc = subprocess.Popen(
                cmd,
                cwd=temp_dir,
                **self._popen_kwargs(env=spawn_env),
            )
            exit_code, out, err, timed_out = self._await_process_with_kill(
                proc, timeout=self.timeout
            )
            duration_ms = round((time.monotonic() - started) * 1000.0, 2)

            if not timed_out:
                return {
                    "exit_code": exit_code,
                    "stdout": out,
                    "stderr": err,
                    "timed_out": False,
                    "duration_ms": duration_ms,
                    "isolation_mode": self.isolation_mode,
                    "weak_isolation": self.is_weak_isolation,
                }

            timeout_banner = f"SIGKILL: Hard {self.timeout}s execution boundary exceeded"
            combined_stderr = (
                f"{err.rstrip()}\n{timeout_banner}" if err and err.strip() else timeout_banner
            )
            if raise_on_timeout:
                raise SandboxTimeoutException(
                    code="SANDBOX_TIMEOUT",
                    message=timeout_banner,
                    details={
                        "timeout_seconds": self.timeout,
                        "duration_ms": duration_ms,
                        "stdout": out,
                    },
                )
            return {
                "exit_code": -9,
                "stdout": out,
                "stderr": combined_stderr,
                "timed_out": True,
                "duration_ms": duration_ms,
                "isolation_mode": self.isolation_mode,
                "weak_isolation": self.is_weak_isolation,
            }

    @staticmethod
    def _find_node_binary() -> str | None:
        hit = shutil.which("node")
        if hit:
            return hit
        for cand in (
            r"C:\Program Files\nodejs\node.exe",
            "/usr/bin/node",
            "/usr/local/bin/node",
            "/opt/homebrew/bin/node",
        ):
            if Path(cand).exists():
                return cand
        return None

    def run_test_suite(self) -> dict[str, Any]:
        """Run ``pytest -q tests/`` inside an isolated temporary Shadow Directory."""
        if self.kill_controller is not None and self.kill_controller.is_killed():
            reason = getattr(self.kill_controller, "reason", None) or "KILLED_BY_OPERATOR"
            raise KillSwitchException(
                code=reason,
                message=f"Test suite execution blocked by Kill Switch ({reason}).",
                severity="CRITICAL",
            )

        # On Windows, Python's _overlapped / Winsock runtime imported by pytest's
        # anyio plugin requires SYSTEMROOT (zero user secrets/PATH/API keys passed).
        test_env: dict[str, str] = {}
        if os.name == "nt" and "SYSTEMROOT" in os.environ:
            test_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        node_bin = self._find_node_binary()
        if node_bin:
            test_env["PATH"] = str(Path(node_bin).resolve().parent)

        with tempfile.TemporaryDirectory(
            prefix="nullforge_test_sandbox_",
            ignore_cleanup_errors=True,
        ) as temp_dir:
            shadow_dir = Path(temp_dir)
            src_dir = self.workspace_root / "src"
            if src_dir.is_dir():
                shutil.copytree(
                    src_dir,
                    shadow_dir / "src",
                    ignore=self._copytree_ignore_unsafe_symlinks(src_dir),
                )
            tests_dir = self.workspace_root / "tests"
            if tests_dir.is_dir():
                shutil.copytree(
                    tests_dir,
                    shadow_dir / "tests",
                    ignore=self._copytree_ignore_unsafe_symlinks(tests_dir),
                )

            proc = subprocess.Popen(
                [sys.executable, "-m", "pytest", "-q", "tests/"],
                cwd=str(shadow_dir),
                **self._popen_kwargs(env=test_env),
            )
            exit_code, out, err, timed_out = self._await_process_with_kill(
                proc, timeout=self.test_timeout
            )

        if not timed_out:
            return {
                "passed": exit_code == 0,
                "exit_code": exit_code,
                "stdout": out,
                "stderr": err,
            }

        timeout_banner = f"SIGKILL: Hard {self.test_timeout}s test suite execution boundary exceeded"
        combined_stderr = (
            f"{err.rstrip()}\n{timeout_banner}" if err and err.strip() else timeout_banner
        )
        return {
            "passed": False,
            "exit_code": -9,
            "stdout": out,
            "stderr": combined_stderr,
        }


__all__ = [
    "DEFAULT_CONTAINER_IMAGE",
    "EphemeralSandbox",
    "build_hardened_container_command",
    "detect_sandbox_runtime",
]
