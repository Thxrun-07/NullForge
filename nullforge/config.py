"""Dynamic runtime configuration, provider presets, and trusted-host `.env` management.

Note: `.env` is loaded strictly inside the trusted NullForge host runtime to configure
LLM endpoints and policies. Zero-Trust sandboxes (`EphemeralSandbox`) and `PathAuthority`
continue running with stripped `env={}` and strict `.env` read denials.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from nullforge.policy import NullForgePolicy, load_policy

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLACEHOLDER_VALUES: frozenset[str] = frozenset({"undefined", "null", "none"})
_KNOWN_API_KEY_PREFIXES: tuple[str, ...] = ("sk-", "gsk_", "AIza", "sk-or-")
_MAX_API_KEY_LENGTH = 512


@dataclass(frozen=True)
class ProviderPreset:
    """OpenAI-compatible LLM provider defaults."""

    name: str
    display_name: str
    base_url: str
    default_model: str
    api_key_env_var: str
    requires_api_key: bool = True
    allow_local_http: bool = False


PROVIDER_PRESETS: dict[str, ProviderPreset] = {
    "openai": ProviderPreset(
        name="openai",
        display_name="OpenAI",
        base_url="https://api.openai.com/v1/chat/completions",
        default_model="gpt-4o-mini",
        api_key_env_var="OPENAI_API_KEY",
    ),
    "gemini": ProviderPreset(
        name="gemini",
        display_name="Google Gemini (OpenAI-compat)",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        default_model="gemini-2.5-flash",
        api_key_env_var="GEMINI_API_KEY",
    ),
    "groq": ProviderPreset(
        name="groq",
        display_name="Groq",
        base_url="https://api.groq.com/openai/v1/chat/completions",
        default_model="llama-3.3-70b-versatile",
        api_key_env_var="GROQ_API_KEY",
    ),
    "openrouter": ProviderPreset(
        name="openrouter",
        display_name="OpenRouter",
        base_url="https://openrouter.ai/api/v1/chat/completions",
        default_model="openai/gpt-4o-mini",
        api_key_env_var="OPENROUTER_API_KEY",
    ),
    "ollama": ProviderPreset(
        name="ollama",
        display_name="Ollama (Local Loopback)",
        base_url="http://127.0.0.1:11434/v1/chat/completions",
        default_model="qwen2.5-coder:7b",
        api_key_env_var="OPENAI_API_KEY",
        requires_api_key=False,
        allow_local_http=True,
    ),
    "custom": ProviderPreset(
        name="custom",
        display_name="Custom OpenAI-Compatible Endpoint",
        base_url="https://api.openai.com/v1/chat/completions",
        default_model="gpt-4o-mini",
        api_key_env_var="OPENAI_API_KEY",
        requires_api_key=True,
        allow_local_http=False,
    ),
}

DEFAULT_LLM_PROVIDER: str = "openai"
DEFAULT_LLM_MODEL: str = PROVIDER_PRESETS[DEFAULT_LLM_PROVIDER].default_model
DEFAULT_LLM_BASE_URL: str = PROVIDER_PRESETS[DEFAULT_LLM_PROVIDER].base_url
DEFAULT_TOKEN_BUDGET: int = 24_000
DEFAULT_TIME_BUDGET_SECONDS: float = 60.0
DEFAULT_MAX_REMEDIATION_ATTEMPTS: int = 3
DEFAULT_REPEATED_TRIPWIRE_LIMIT: int = 2
DEFAULT_EXPLOIT_TIMEOUT_SECONDS: float = 5.0
DEFAULT_TEST_TIMEOUT_SECONDS: float = 15.0


def _strip_wrapping_quotes(raw_value: str) -> str:
    val = raw_value.strip()
    if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
        inner = val[1:-1]
        if val[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\n", "\n")
        return inner
    return val


def clean_placeholder_value(val: str | None) -> str:
    """Return ``""`` for None, whitespace, or placeholder strings like ``undefined``."""
    if not isinstance(val, str):
        return ""
    text = val.strip()
    if not text or text.lower() in _PLACEHOLDER_VALUES:
        return ""
    return text


def _strip_matching_quotes(val: str) -> str:
    text = val.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1].strip()
    return text


def _looks_like_api_key_rhs(raw_rhs: str) -> bool:
    rhs = _strip_matching_quotes(raw_rhs)
    if rhs.lower().startswith("bearer "):
        rhs = _strip_matching_quotes(rhs[7:])
    if not rhs or rhs.startswith("=") or not rhs.strip("="):
        return False
    return len(rhs) >= 4


def sanitize_and_validate_api_key(raw: str, *, allow_empty: bool = False) -> str:
    """Normalize and validate an API key pasted from shells, `.env` files, or headers."""
    if raw is None:
        raw_text = ""
    elif isinstance(raw, str):
        raw_text = raw
    else:
        raise ValueError("API key must be a string.")

    k = _strip_matching_quotes(raw_text)
    if k.lower().startswith("bearer "):
        k = _strip_matching_quotes(k[7:])
    if "=" in k:
        lhs, rhs = k.split("=", 1)
        lhs_clean = lhs.strip()
        if _ENV_KEY_RE.match(lhs_clean) and _looks_like_api_key_rhs(rhs):
            k = _strip_matching_quotes(rhs)
            if k.lower().startswith("bearer "):
                k = _strip_matching_quotes(k[7:])

    if not k:
        if allow_empty:
            return ""
        raise ValueError("API key must not be empty.")

    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in k):
        raise ValueError("API key must not contain whitespace or control characters.")
    if not k.isascii():
        raise ValueError("API key must contain only ASCII characters.")
    if len(k) > _MAX_API_KEY_LENGTH:
        raise ValueError(f"API key exceeds maximum length ({_MAX_API_KEY_LENGTH} chars).")
    if len(k) >= 16 and len(k) % 2 == 0:
        half = len(k) // 2
        if k[:half] == k[half:]:
            raise ValueError("API key appears to be duplicated (identical repeated halves).")
    for prefix in _KNOWN_API_KEY_PREFIXES:
        if k.count(prefix) >= 2:
            raise ValueError(f"API key appears to contain multiple {prefix!r} tokens.")
    return k


def format_masked_key_preview(key: str) -> str:
    """Return a non-sensitive masked preview preserving ``[MASKED] configured``."""
    if len(key) >= 12:
        return f"[MASKED] configured ({key[:4]}...{key[-4:]}, {len(key)} chars)"
    return f"[MASKED] configured ({len(key)} chars)"


def resolve_env_file_path(env_file: Path | str | None = None) -> Path | None:
    """Resolve explicit or default `.env` path if present on disk."""
    if env_file is not None:
        return Path(env_file).expanduser().resolve()
    env_override = os.environ.get("NULLFORGE_ENV_FILE", "").strip()
    if env_override:
        return Path(env_override).expanduser().resolve()
    cwd_env = Path.cwd() / ".env"
    if cwd_env.is_file():
        return cwd_env.resolve()
    return None


def parse_env_text(raw_text: str) -> dict[str, str]:
    """Parse `.env` key-value lines safely without shell expansion."""
    parsed: dict[str, str] = {}
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key, raw_val = stripped.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.match(key):
            continue
        parsed[key] = _strip_wrapping_quotes(raw_val)
    return parsed


def load_env_file(
    env_file: Path | str | None = None,
    *,
    override: bool = False,
) -> Path | None:
    """Load variables from `.env` into `os.environ` without leaking into sandboxes."""
    resolved = resolve_env_file_path(env_file)
    if resolved is None or not resolved.is_file():
        return None
    values = parse_env_text(resolved.read_text(encoding="utf-8", errors="replace"))
    for key, value in values.items():
        if override:
            os.environ[key] = value
        elif key not in os.environ or not os.environ[key].strip():
            os.environ[key] = value
    return resolved


def write_env_file(
    updates: dict[str, str],
    env_file: Path | str | None = None,
) -> Path:
    """Atomically create or update `.env` with restrictive POSIX permissions."""
    target = (
        Path(env_file).expanduser().resolve()
        if env_file is not None
        else (Path.cwd() / ".env").resolve()
    )
    existing: dict[str, str] = {}
    if target.is_file():
        existing = parse_env_text(target.read_text(encoding="utf-8", errors="replace"))
    for key, val in updates.items():
        if not _ENV_KEY_RE.match(key):
            raise ValueError(f"Invalid environment variable name: {key!r}")
        if val == "":
            existing.pop(key, None)
        else:
            existing[key] = val

    lines = [
        "# NullForge local environment configuration (do not commit)",
    ]
    for key in sorted(existing):
        safe_val = existing[key].replace("\n", "\\n")
        if any(ch.isspace() or ch in {"#", '"', "'"} for ch in safe_val):
            escaped = safe_val.replace('"', '\\"')
            lines.append(f'{key}="{escaped}"')
        else:
            lines.append(f"{key}={safe_val}")
    content = "\n".join(lines) + "\n"

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".nullforge_env_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


@dataclass(frozen=True)
class RuntimeSettings:
    """Resolved dynamic configuration across CLI flags, `.env`/env vars, and `nullforge.yml`."""

    provider: str
    model: str
    base_url: str
    api_key_env_var: str
    api_key: str | None
    requires_api_key: bool
    allow_local_http: bool
    offline_forced: bool
    live_llm_ready: bool
    planner_mode: str
    step_delay: float
    sandbox_mode: str
    token_budget: int
    time_budget_seconds: float | None
    max_remediation_attempts: int
    repeated_tripwire_limit: int
    exploit_timeout_seconds: float
    test_timeout_seconds: float
    env_file: str | None
    policy_path: str | None

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize settings safely with ZERO secret values."""
        return {
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "api_key_env_var": self.api_key_env_var,
            "api_key_configured": bool(self.api_key),
            "requires_api_key": self.requires_api_key,
            "allow_local_http": self.allow_local_http,
            "offline_forced": self.offline_forced,
            "live_llm_ready": self.live_llm_ready,
            "planner_mode": self.planner_mode,
            "step_delay": self.step_delay,
            "sandbox_mode": self.sandbox_mode,
            "token_budget": self.token_budget,
            "time_budget_seconds": self.time_budget_seconds,
            "max_remediation_attempts": self.max_remediation_attempts,
            "repeated_tripwire_limit": self.repeated_tripwire_limit,
            "exploit_timeout_seconds": self.exploit_timeout_seconds,
            "test_timeout_seconds": self.test_timeout_seconds,
            "env_file": self.env_file,
            "policy_path": self.policy_path,
        }


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float | None) -> float | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def resolve_runtime_settings(
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key_env_var: str | None = None,
    api_key_override: str | None = None,
    offline: bool = False,
    step_delay: float | None = None,
    policy: NullForgePolicy | None = None,
    policy_path: Path | str | None = None,
    env_file: Path | str | None = None,
    load_dotenv: bool = True,
) -> RuntimeSettings:
    """Resolve unified NullForge settings across CLI flags, `.env`, env vars, and policy YAML."""
    loaded_env = (
        load_env_file(env_file, override=(env_file is not None))
        if load_dotenv
        else resolve_env_file_path(env_file)
    )
    active_policy = policy if policy is not None else load_policy(policy_path)

    env_provider = clean_placeholder_value(os.environ.get("NULLFORGE_PROVIDER")).lower()
    cli_provider = clean_placeholder_value(provider).lower()
    raw_provider = (
        cli_provider
        or env_provider
        or DEFAULT_LLM_PROVIDER
    )
    preset = PROVIDER_PRESETS.get(raw_provider, PROVIDER_PRESETS["custom"])
    effective_provider = raw_provider if raw_provider in PROVIDER_PRESETS else "custom"
    switched_provider = bool(
        cli_provider and env_provider and effective_provider != env_provider
    )

    effective_base_url = (
        clean_placeholder_value(base_url)
        or ("" if switched_provider else clean_placeholder_value(os.environ.get("NULLFORGE_BASE_URL")))
        or preset.base_url
    )
    effective_model = (
        clean_placeholder_value(model)
        or ("" if switched_provider else clean_placeholder_value(os.environ.get("NULLFORGE_MODEL")))
        or preset.default_model
    )
    effective_key_env = (
        clean_placeholder_value(api_key_env_var)
        or ("" if switched_provider else clean_placeholder_value(os.environ.get("NULLFORGE_API_KEY_ENV")))
        or preset.api_key_env_var
    )

    resolved_key: str | None = None
    if api_key_override and api_key_override.strip():
        cleaned_override = _strip_wrapping_quotes(api_key_override).strip()
        if cleaned_override:
            resolved_key = cleaned_override
    else:
        for cand_env in (effective_key_env, "NULLFORGE_API_KEY"):
            val = _strip_wrapping_quotes(os.environ.get(cand_env, "")).strip()
            if val:
                resolved_key = val
                effective_key_env = cand_env
                break

    allow_local_http = preset.allow_local_http or effective_base_url.startswith("http://")
    requires_api_key = preset.requires_api_key
    offline_forced = bool(offline or os.environ.get("NULLFORGE_OFFLINE", "").strip() == "1")
    live_ready = not offline_forced and (bool(resolved_key) or not requires_api_key)
    planner_mode = f"LIVE LLM ({effective_model})" if live_ready else "SCRIPTED PLANNER"

    if step_delay is not None:
        effective_delay = max(0.0, float(step_delay))
    else:
        parsed_delay = _env_float("NULLFORGE_STEP_DELAY", 0.0)
        effective_delay = max(0.0, float(parsed_delay or 0.0))

    sandbox_mode = (
        os.environ.get("NULLFORGE_SANDBOX_MODE", "").strip().lower()
        or active_policy.sandbox.mode
    )
    token_budget = max(100, _env_int("NULLFORGE_TOKEN_BUDGET", active_policy.budgets.max_tokens))
    time_budget = _env_float("NULLFORGE_TIME_BUDGET_SECONDS", active_policy.budgets.max_time_seconds)
    if time_budget is not None and time_budget <= 0:
        time_budget = None
    max_attempts = max(
        1,
        min(3, _env_int("NULLFORGE_MAX_ATTEMPTS", active_policy.budgets.max_remediation_attempts)),
    )
    rep_limit = max(
        2,
        _env_int("NULLFORGE_REPEATED_TRIPWIRE_LIMIT", active_policy.budgets.repeated_tripwire_limit),
    )

    return RuntimeSettings(
        provider=effective_provider,
        model=effective_model,
        base_url=effective_base_url,
        api_key_env_var=effective_key_env,
        api_key=resolved_key,
        requires_api_key=requires_api_key,
        allow_local_http=allow_local_http,
        offline_forced=offline_forced,
        live_llm_ready=live_ready,
        planner_mode=planner_mode,
        step_delay=effective_delay,
        sandbox_mode=sandbox_mode,
        token_budget=token_budget,
        time_budget_seconds=time_budget,
        max_remediation_attempts=max_attempts,
        repeated_tripwire_limit=rep_limit,
        exploit_timeout_seconds=active_policy.sandbox.exploit_timeout_seconds,
        test_timeout_seconds=active_policy.sandbox.test_timeout_seconds,
        env_file=str(loaded_env) if loaded_env else None,
        policy_path=active_policy.source_path,
    )


__all__ = [
    "DEFAULT_EXPLOIT_TIMEOUT_SECONDS",
    "DEFAULT_LLM_BASE_URL",
    "DEFAULT_LLM_MODEL",
    "DEFAULT_LLM_PROVIDER",
    "DEFAULT_MAX_REMEDIATION_ATTEMPTS",
    "DEFAULT_REPEATED_TRIPWIRE_LIMIT",
    "DEFAULT_TEST_TIMEOUT_SECONDS",
    "DEFAULT_TIME_BUDGET_SECONDS",
    "DEFAULT_TOKEN_BUDGET",
    "PROVIDER_PRESETS",
    "ProviderPreset",
    "RuntimeSettings",
    "clean_placeholder_value",
    "format_masked_key_preview",
    "load_env_file",
    "parse_env_text",
    "resolve_env_file_path",
    "resolve_runtime_settings",
    "sanitize_and_validate_api_key",
    "write_env_file",
]
