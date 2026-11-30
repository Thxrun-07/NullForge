"""Provider-agnostic LLM communication layer for NullForge."""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from nullforge.agent.tools import SUPPORTED_RUNTIME_LLM_PROVIDERS
from nullforge.config import DEFAULT_LLM_BASE_URL, DEFAULT_LLM_MODEL

SupportedRuntimeProvider = Literal["openai"]
_STDLIB_URLOPEN = urllib.request.urlopen
_SAFE_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
MAX_LLM_TIMEOUT_SECONDS = 600.0
MAX_LLM_TOKENS_LIMIT = 1_000_000
MAX_LLM_RETRIES_LIMIT = 5


class LLMClientError(RuntimeError):
    """Raised when the LLM provider request fails or returns unusable data."""


class LLMRateLimitError(LLMClientError):
    """Raised when the LLM provider returns HTTP 429 or quota exhaustion."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 429,
        retry_after: float | None = None,
        provider_message: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after
        self.provider_message = provider_message


class UnsupportedProviderError(ValueError):
    """Raised when an unimplemented or unsupported runtime LLM provider is requested."""


_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{12,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_CREDENTIAL]"),
    (
        re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._+/=-]{8,}"),
        r"\1 [REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)"
            r"(\s*[=:]\s*)([^\s\"',;]+|\"[^\"]*\"|'[^']*')"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    (
        re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1\2:[REDACTED_PASSWORD]@",
    ),
)


def redact_api_secrets(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Defense-in-depth scrubbing of common credentials from log/error strings."""
    masked = text
    for secret in extra_secrets:
        if isinstance(secret, str) and len(secret) >= 4:
            masked = masked.replace(secret, "[REDACTED_API_KEY]")
    for pattern, replacement in _REDACTION_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def _is_loopback_hostname(hostname: str) -> bool:
    """Return True strictly for localhost or loopback IP addresses."""
    lowered = hostname.strip().lower().rstrip(".")
    if lowered == "localhost":
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def validate_llm_endpoint_url(
    base_url: Any,
    *,
    allow_local_http_dev: bool = False,
    allowed_hosts: tuple[str, ...] | None = None,
) -> str:
    """Validate LLM endpoint URL with strict HTTPS, no credentials, and host controls."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty URL string.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in base_url):
        raise ValueError("base_url must not contain whitespace or control characters.")

    parsed = urllib.parse.urlsplit(base_url)
    scheme = parsed.scheme.lower()
    if scheme not in {"https", "http"}:
        raise ValueError(
            f"Unsupported LLM base_url scheme {parsed.scheme!r}; only 'https' is permitted "
            "(or 'http' strictly on loopback when allow_local_http_dev=True)."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("base_url must not contain embedded userinfo credentials.")
    if parsed.fragment:
        raise ValueError("base_url must not contain a URL fragment.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("base_url must specify a valid hostname.")
    norm_host = hostname.lower().rstrip(".")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"base_url contains an invalid port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("base_url port must be between 1 and 65535.")

    if scheme == "http":
        if not allow_local_http_dev:
            raise ValueError(
                "Insecure 'http://' base_url is rejected; HTTPS is required "
                "(set allow_local_http_dev=True strictly for local loopback development)."
            )
        if not _is_loopback_hostname(norm_host):
            raise ValueError(
                f"Plaintext 'http://' base_url with allow_local_http_dev=True is allowed ONLY "
                f"for loopback hosts (localhost / 127.0.0.1 / ::1); got {hostname!r}."
            )

    if allowed_hosts is not None:
        normalized_allowlist = {h.strip().lower().rstrip(".") for h in allowed_hosts}
        if norm_host not in normalized_allowlist:
            raise ValueError(
                f"LLM endpoint host {hostname!r} is not in configured allowed_hosts."
            )

    return base_url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing Authorization header forwarding."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "HTTP redirects are blocked for LLM endpoints to prevent credential leakage.",
            headers,
            fp,
        )


def validate_runtime_provider(provider_format: str) -> SupportedRuntimeProvider:
    """Ensure `provider_format` has a genuine runtime client implementation."""
    if provider_format not in SUPPORTED_RUNTIME_LLM_PROVIDERS:
        supported = ", ".join(sorted(SUPPORTED_RUNTIME_LLM_PROVIDERS))
        raise UnsupportedProviderError(
            f"Unsupported runtime LLM provider {provider_format!r}. "
            f"Supported runtime providers: {supported}. "
            "Note: schema serialization utilities in nullforge/agent/tools.py do not "
            "implement runtime API clients for other providers."
        )
    return "openai"


@dataclass(frozen=True)
class LLMToolCall:
    """Normalized tool call requested by an LLM."""

    id: str
    name: str
    arguments: dict[str, Any] | None
    raw_arguments: str | None = None
    parse_error: str | None = None


@dataclass(frozen=True)
class LLMResponse:
    """Normalized response returned by an `LLMClient`."""

    content: str | None = None
    tool_calls: tuple[LLMToolCall, ...] = ()
    stop_reason: str = "stop"
    error: str | None = None
    tokens_used: int | None = None


@runtime_checkable
class LLMClient(Protocol):
    """Interface implemented by all NullForge LLM clients (real or mocked)."""

    provider_format: SupportedRuntimeProvider

    def generate(
        self,
        messages: Sequence[dict[str, Any]],
        tools: Sequence[dict[str, Any]],
    ) -> LLMResponse: ...


@dataclass(frozen=True)
class LLMConfig:
    """Secure configuration for OpenAI-compatible Chat Completions endpoints."""

    model: str = DEFAULT_LLM_MODEL
    provider_format: SupportedRuntimeProvider = "openai"
    api_key_env_var: str = "OPENAI_API_KEY"
    base_url: str = DEFAULT_LLM_BASE_URL
    temperature: float = 0.0
    max_tokens: int = 2048
    timeout_seconds: float = 30.0
    connect_timeout_seconds: float | None = None
    read_timeout_seconds: float | None = None
    max_retries: int = 0
    parallel_tool_calls: bool = False
    allow_local_http_dev: bool = False
    allowed_hosts: tuple[str, ...] | None = None
    require_api_key: bool = True
    api_key_override: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        validate_runtime_provider(self.provider_format)

        if (
            not isinstance(self.model, str)
            or not self.model.strip()
            or len(self.model) > 128
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in self.model)
        ):
            raise ValueError("model must be a valid non-empty identifier (<= 128 chars).")

        if not isinstance(self.api_key_env_var, str) or not _SAFE_ENV_VAR_RE.match(
            self.api_key_env_var
        ):
            raise ValueError(
                "api_key_env_var must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$."
            )

        if not isinstance(self.allow_local_http_dev, bool):
            raise ValueError("allow_local_http_dev must be a bool.")
        if not isinstance(self.parallel_tool_calls, bool):
            raise ValueError("parallel_tool_calls must be a bool.")

        if self.allowed_hosts is not None:
            if isinstance(self.allowed_hosts, (str, bytes)) or not isinstance(
                self.allowed_hosts, Sequence
            ):
                raise ValueError("allowed_hosts must be a sequence of hostnames or None.")
            cleaned_hosts: list[str] = []
            for host in self.allowed_hosts:
                if (
                    not isinstance(host, str)
                    or not host.strip()
                    or "*" in host
                    or any(ch.isspace() or ch in "/:@" for ch in host)
                ):
                    raise ValueError(f"Invalid hostname in allowed_hosts: {host!r}.")
                cleaned_hosts.append(host.strip().lower().rstrip("."))
            if not cleaned_hosts:
                raise ValueError("allowed_hosts must not be empty when specified.")
            object.__setattr__(self, "allowed_hosts", tuple(cleaned_hosts))

        validate_llm_endpoint_url(
            self.base_url,
            allow_local_http_dev=self.allow_local_http_dev,
            allowed_hosts=self.allowed_hosts,
        )

        if (
            isinstance(self.temperature, bool)
            or not isinstance(self.temperature, (int, float))
            or not math.isfinite(self.temperature)
            or not (0.0 <= float(self.temperature) <= 2.0)
        ):
            raise ValueError("temperature must be a finite number between 0.0 and 2.0.")

        if isinstance(self.max_tokens, bool) or not isinstance(self.max_tokens, int) or not (
            1 <= self.max_tokens <= MAX_LLM_TOKENS_LIMIT
        ):
            raise ValueError(
                f"max_tokens must be an integer between 1 and {MAX_LLM_TOKENS_LIMIT}."
            )

        for label, timeout_val in (
            ("timeout_seconds", self.timeout_seconds),
            ("connect_timeout_seconds", self.connect_timeout_seconds),
            ("read_timeout_seconds", self.read_timeout_seconds),
        ):
            if label != "timeout_seconds" and timeout_val is None:
                continue
            if (
                isinstance(timeout_val, bool)
                or not isinstance(timeout_val, (int, float))
                or not math.isfinite(timeout_val)
                or not (0.0 < float(timeout_val) <= MAX_LLM_TIMEOUT_SECONDS)
            ):
                raise ValueError(
                    f"{label} must be a finite number in (0, {MAX_LLM_TIMEOUT_SECONDS}]."
                )

        if isinstance(self.max_retries, bool) or not isinstance(self.max_retries, int) or not (
            0 <= self.max_retries <= MAX_LLM_RETRIES_LIMIT
        ):
            raise ValueError(
                f"max_retries must be an integer between 0 and {MAX_LLM_RETRIES_LIMIT}."
            )

    def load_api_key(self) -> str:
        """Read the API key from explicit override or configured environment variable."""
        if isinstance(self.api_key_override, str) and self.api_key_override.strip():
            return self.api_key_override.strip()
        value = os.environ.get(self.api_key_env_var, "").strip()
        if not value:
            if not self.require_api_key and self.allow_local_http_dev:
                return "local-dev-token"
            raise LLMClientError(
                f"Missing API key: environment variable {self.api_key_env_var!r} "
                "is not set or is empty."
            )
        return value

    def sanitized_base_url(self) -> str:
        """Return `base_url` with any query string stripped for safe logging/repr."""
        parsed = urllib.parse.urlsplit(self.base_url)
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))

    def __repr__(self) -> str:
        return (
            f"LLMConfig(model={self.model!r}, provider_format={self.provider_format!r}, "
            f"api_key_env_var={self.api_key_env_var!r}, base_url={self.sanitized_base_url()!r}, "
            f"parallel_tool_calls={self.parallel_tool_calls!r})"
        )


def parse_tool_arguments_json(
    raw_args: Any,
) -> tuple[dict[str, Any] | None, str | None]:
    """Parse raw LLM tool arguments into a dict without raising on malformed JSON."""
    if isinstance(raw_args, dict):
        return raw_args, None
    if raw_args is None or raw_args == "":
        return {}, None
    if not isinstance(raw_args, str):
        return (
            None,
            f"Expected JSON string or object for tool arguments, got {type(raw_args).__name__}",
        )
    try:
        parsed = json.loads(raw_args)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON in tool arguments: {exc.msg}"
    if not isinstance(parsed, dict):
        return (
            None,
            f"Tool arguments JSON must decode to an object, got {type(parsed).__name__}",
        )
    return parsed, None


class OpenAICompatibleLLMClient:
    """Zero-dependency HTTP client for OpenAI-compatible Chat Completions APIs."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        http_opener: Callable[..., Any] | None = None,
        kill_controller: Any | None = None,
    ) -> None:
        validate_runtime_provider(config.provider_format)
        validate_llm_endpoint_url(
            config.base_url,
            allow_local_http_dev=config.allow_local_http_dev,
            allowed_hosts=config.allowed_hosts,
        )
        self.config = config
        self.provider_format: SupportedRuntimeProvider = config.provider_format
        self._http_opener = http_opener
        self._kill_controller = kill_controller
        self._ssl_context = ssl.create_default_context()

    def build_request_body(
        self,
        messages: Sequence[dict[str, Any]],
        tools: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        """Build the OpenAI Chat Completions JSON request payload."""
        body: dict[str, Any] = {
            "model": self.config.model,
            "messages": list(messages),
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        if tools:
            body["tools"] = list(tools)
            body["tool_choice"] = "auto"
            body["parallel_tool_calls"] = self.config.parallel_tool_calls
        return body

    def _effective_connect_timeout(self) -> float:
        if self.config.connect_timeout_seconds is not None:
            return min(
                float(self.config.timeout_seconds),
                float(self.config.connect_timeout_seconds),
            )
        return float(self.config.timeout_seconds)

    def _effective_read_timeout(self) -> float:
        if self.config.read_timeout_seconds is not None:
            return min(
                float(self.config.timeout_seconds),
                float(self.config.read_timeout_seconds),
            )
        return float(self.config.timeout_seconds)

    def _open_request(self, request: urllib.request.Request, timeout: float) -> Any:
        if self._http_opener is not None:
            return self._http_opener(request, timeout=timeout)
        if urllib.request.urlopen is not _STDLIB_URLOPEN:
            return urllib.request.urlopen(request, timeout=timeout)

        conns_list = getattr(self, "_inflight_conns", None)

        class _TrackedHTTPConnection(http.client.HTTPConnection):
            def connect(self) -> None:
                if conns_list is not None:
                    conns_list.append(self)
                super().connect()
                if conns_list is not None and self not in conns_list:
                    conns_list.append(self)

        class _TrackedHTTPSConnection(http.client.HTTPSConnection):
            def connect(self) -> None:
                if conns_list is not None:
                    conns_list.append(self)
                super().connect()
                if conns_list is not None and self not in conns_list:
                    conns_list.append(self)

        class _TrackedHTTPHandler(urllib.request.HTTPHandler):
            def http_open(self, req: urllib.request.Request) -> Any:  # type: ignore[override]
                return self.do_open(_TrackedHTTPConnection, req)

        class _TrackedHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req: urllib.request.Request) -> Any:  # type: ignore[override]
                return self.do_open(
                    _TrackedHTTPSConnection, req, context=self._context
                )

        opener = urllib.request.build_opener(
            _TrackedHTTPSHandler(context=self._ssl_context),
            _TrackedHTTPHandler(),
            _NoRedirectHandler(),
        )
        return opener.open(request, timeout=timeout)

    def _verify_response_origin(self, response: Any) -> None:
        status = getattr(response, "status", None)
        if isinstance(status, int) and status in _REDIRECT_STATUS_CODES:
            raise LLMClientError(
                "HTTP redirects are blocked for LLM endpoints to prevent credential leakage."
            )
        geturl = getattr(response, "geturl", None)
        if callable(geturl):
            final_url = geturl()
            if isinstance(final_url, str) and final_url:
                req_parsed = urllib.parse.urlsplit(self.config.base_url)
                res_parsed = urllib.parse.urlsplit(final_url)
                if (
                    res_parsed.scheme.lower() != req_parsed.scheme.lower()
                    or (res_parsed.hostname or "").lower().rstrip(".")
                    != (req_parsed.hostname or "").lower().rstrip(".")
                ):
                    raise LLMClientError(
                        "HTTP redirect or unexpected cross-origin response blocked for LLM endpoint."
                    )

    def _apply_read_timeout(self, response: Any, read_timeout: float) -> None:
        fp = getattr(response, "fp", None)
        raw = getattr(fp, "raw", None)
        sock = getattr(raw, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            sock.settimeout(read_timeout)

    def generate(
        self,
        messages: Sequence[dict[str, Any]],
        tools: Sequence[dict[str, Any]],
    ) -> LLMResponse:
        """Call an OpenAI-compatible Chat Completions endpoint securely."""
        validate_llm_endpoint_url(
            self.config.base_url,
            allow_local_http_dev=self.config.allow_local_http_dev,
            allowed_hosts=self.config.allowed_hosts,
        )
        api_key = self.config.load_api_key()
        body = self.build_request_body(messages, tools)
        payload_bytes = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self.config.base_url,
            data=payload_bytes,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            method="POST",
        )

        connect_timeout = self._effective_connect_timeout()
        read_timeout = self._effective_read_timeout()
        max_attempts = 1 + self.config.max_retries
        raw_response: str | None = None

        for attempt in range(1, max_attempts + 1):
            if self._kill_controller is not None and self._kill_controller.is_killed():
                raise LLMClientError("LLM request canceled by Kill Switch.")
            active_resp: Any = None
            active_conns: list[Any] = []
            self._inflight_conns = active_conns

            def _abort_socket(sock: Any) -> bool:
                if sock is None:
                    return False
                if hasattr(sock, "shutdown"):
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                real_close = getattr(sock, "_real_close", None)
                try:
                    if callable(real_close):
                        real_close()
                    elif hasattr(sock, "close"):
                        sock.close()
                except OSError:
                    pass
                return True

            def _cancel_inflight() -> None:
                aborted_any_socket = False
                for conn in list(active_conns):
                    try:
                        aborted_any_socket = _abort_socket(getattr(conn, "sock", None)) or aborted_any_socket
                    except Exception:
                        pass
                resp_obj = active_resp
                if resp_obj is None:
                    return
                try:
                    fp = getattr(resp_obj, "fp", None)
                    raw = getattr(fp, "raw", None)
                    sock = getattr(raw, "_sock", None)
                    if sock is None and fp is not None:
                        inner_fp = getattr(fp, "fp", None)
                        inner_raw = getattr(inner_fp, "raw", None)
                        sock = getattr(inner_raw, "_sock", None)
                    aborted_any_socket = _abort_socket(sock) or aborted_any_socket
                except Exception:
                    pass
                if not aborted_any_socket:
                    try:
                        close_fn = getattr(resp_obj, "close", None)
                        if callable(close_fn):
                            close_fn()
                    except Exception:
                        pass

            if self._kill_controller is not None:
                self._kill_controller.register_cancel_hook(_cancel_inflight)
            try:
                with self._open_request(request, timeout=connect_timeout) as response:
                    active_resp = response
                    if self._kill_controller is not None and self._kill_controller.is_killed():
                        raise LLMClientError("LLM request canceled by Kill Switch.")
                    self._verify_response_origin(response)
                    self._apply_read_timeout(response, read_timeout)
                    raw_response = response.read().decode("utf-8")
                break
            except LLMClientError as exc:
                raise LLMClientError(
                    redact_api_secrets(str(exc), extra_secrets=(api_key,))
                ) from None
            except urllib.error.HTTPError as exc:
                err_body = ""
                try:
                    if getattr(exc, "fp", None) is not None:
                        err_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    err_body = ""

                if exc.code == 429:
                    retry_after = self._parse_retry_after(getattr(exc, "headers", None))
                    provider_msg = self._extract_error_message(err_body)
                    if (
                        attempt < max_attempts
                        and (retry_after is None or retry_after <= 2.5)
                        and not (self._kill_controller is not None and self._kill_controller.is_killed())
                    ):
                        wait_s = min(max(retry_after or 0.75, 0.2), 2.5)
                        deadline = time.monotonic() + wait_s
                        while time.monotonic() < deadline:
                            if self._kill_controller is not None and self._kill_controller.is_killed():
                                raise LLMClientError("LLM request canceled by Kill Switch.") from None
                            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
                        continue

                    retry_hint = f" (retry after {retry_after:.1f}s)" if retry_after is not None else ""
                    raw_detail = (
                        f"API rate limit reached (HTTP 429){retry_hint}: "
                        f"{provider_msg or exc.reason or 'Too Many Requests'}"
                    ).strip()
                    redacted_detail = redact_api_secrets(raw_detail, extra_secrets=(api_key,))
                    raise LLMRateLimitError(
                        redacted_detail,
                        status_code=429,
                        retry_after=retry_after,
                        provider_message=redact_api_secrets(provider_msg, extra_secrets=(api_key,))
                        if provider_msg
                        else None,
                    ) from None

                is_transient_5xx = exc.code in {502, 503, 504}
                if (
                    is_transient_5xx
                    and attempt < max_attempts
                    and not (self._kill_controller is not None and self._kill_controller.is_killed())
                ):
                    continue
                detail = f"LLM HTTP {exc.code} error: {exc.reason or ''} {err_body[:500]}".strip()
                raise LLMClientError(
                    redact_api_secrets(detail, extra_secrets=(api_key,))
                ) from None
            except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
                if self._kill_controller is not None and self._kill_controller.is_killed():
                    raise LLMClientError("LLM request canceled by Kill Switch.") from None
                reason = getattr(exc, "reason", exc)
                if isinstance(reason, ssl.SSLError):
                    raise LLMClientError(
                        redact_api_secrets(
                            f"LLM TLS verification error: {reason}",
                            extra_secrets=(api_key,),
                        )
                    ) from None
                if attempt < max_attempts:
                    continue
                raise LLMClientError(
                    redact_api_secrets(
                        f"LLM network error: {reason}",
                        extra_secrets=(api_key,),
                    )
                ) from None
            except Exception as exc:
                if self._kill_controller is not None and self._kill_controller.is_killed():
                    raise LLMClientError("LLM request canceled by Kill Switch.") from None
                raise exc
            finally:
                self._inflight_conns = None
                if self._kill_controller is not None:
                    self._kill_controller.unregister_cancel_hook(_cancel_inflight)

        if raw_response is None:
            raise LLMClientError("LLM request did not return a response payload.")

        return self._parse_openai_chat_response(raw_response, extra_secrets=(api_key,))

    @staticmethod
    def _parse_retry_after(headers: Any) -> float | None:
        if headers is None:
            return None
        getter = getattr(headers, "get", None)
        raw = getter("Retry-After") if callable(getter) else None
        if not isinstance(raw, str) or not raw.strip():
            return None
        try:
            val = float(raw.strip())
            return val if math.isfinite(val) and val >= 0 else None
        except ValueError:
            return None

    @staticmethod
    def _extract_error_message(err_body: str) -> str:
        trimmed = err_body.strip()
        if not trimmed:
            return ""
        try:
            parsed = json.loads(trimmed)
        except json.JSONDecodeError:
            return trimmed[:300]
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            parsed = parsed[0]
        if isinstance(parsed, dict):
            err_obj = parsed.get("error")
            if isinstance(err_obj, dict) and isinstance(err_obj.get("message"), str):
                return err_obj["message"][:300]
            if isinstance(parsed.get("message"), str):
                return parsed["message"][:300]
        return trimmed[:300]

    @staticmethod
    def _parse_openai_chat_response(
        raw_response: str,
        *,
        extra_secrets: Sequence[str] = (),
    ) -> LLMResponse:
        """Convert raw OpenAI Chat Completions JSON into `LLMResponse`."""
        try:
            data = json.loads(raw_response)
            choice = data["choices"][0]
            message = choice["message"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
            raise LLMClientError(
                redact_api_secrets(
                    f"Malformed response payload from LLM provider: {exc}",
                    extra_secrets=extra_secrets,
                )
            ) from None

        parsed_calls: list[LLMToolCall] = []
        for idx, tc in enumerate(message.get("tool_calls") or []):
            if not isinstance(tc, dict):
                parsed_calls.append(
                    LLMToolCall(
                        id="",
                        name="",
                        arguments=None,
                        parse_error=f"Malformed tool call entry at index {idx}.",
                    )
                )
                continue
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments")
            parsed_args, parse_err = parse_tool_arguments_json(raw_args)
            raw_id = tc.get("id")
            call_id = raw_id if isinstance(raw_id, str) else ""
            parsed_calls.append(
                LLMToolCall(
                    id=call_id,
                    name=str(fn.get("name") or ""),
                    arguments=parsed_args,
                    raw_arguments=raw_args if isinstance(raw_args, str) else None,
                    parse_error=parse_err,
                )
            )

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        raw_total = usage.get("total_tokens")
        tokens_used = (
            raw_total
            if isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total >= 0
            else None
        )

        return LLMResponse(
            content=message.get("content"),
            tool_calls=tuple(parsed_calls),
            stop_reason=str(choice.get("finish_reason") or "stop"),
            tokens_used=tokens_used,
        )


@dataclass
class MockLLMClient:
    """Deterministic scripted LLM client for offline development and testing."""

    scripted_turns: Iterable[LLMResponse | Exception]
    provider_format: SupportedRuntimeProvider = "openai"
    recorded_requests: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        validate_runtime_provider(self.provider_format)
        self._turns = list(self.scripted_turns)
        self._index = 0

    def generate(
        self,
        messages: Sequence[dict[str, Any]],
        tools: Sequence[dict[str, Any]],
    ) -> LLMResponse:
        """Return the next scripted LLM turn and record the request snapshot."""
        self.recorded_requests.append(
            {
                "messages": list(messages),
                "tools": list(tools),
            }
        )
        if self._index >= len(self._turns):
            raise LLMClientError("MockLLMClient ran out of scripted turns.")

        item = self._turns[self._index]
        self._index += 1
        if isinstance(item, Exception):
            raise item
        return item
