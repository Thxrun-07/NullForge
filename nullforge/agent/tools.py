"""NullForge Tool Schema Definitions and Developer 1 Adapter Contracts.

Scope (Task 1 - Developer 2):
    Defines the JSON Schemas, LLM function-calling representations, structural
    validators, and external execution adapter interfaces for the four tools
    available to the NullForge AI remediation agent:
        1. read_file
        2. patch_src_file
        3. execute_exploit
        4. run_test_suite
"""

from __future__ import annotations

import copy
import importlib.util
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypedDict, runtime_checkable

ALLOWED_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read_file",
        "patch_src_file",
        "execute_exploit",
        "run_test_suite",
    }
)

_TOOL_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
_VALID_SCHEMA_TYPES = frozenset(
    {"string", "integer", "number", "boolean", "array", "object"}
)


class ToolSchemaError(ValueError):
    """Raised when a tool definition or JSON Schema is structurally invalid."""


class ToolArgumentError(ValueError):
    """Raised when tool call arguments fail JSON Schema structural checks."""


class ToolBackendNotConfiguredError(RuntimeError):
    """Raised when invoking a tool whose Developer 1 adapter is not wired."""


@dataclass(frozen=True)
class ToolDefinition:
    """Declarative specification for a single LLM-callable tool."""

    name: str
    description: str
    parameters_schema: dict[str, Any]

    def to_openai_tool(self) -> dict[str, Any]:
        """Serialize in OpenAI Chat Completions / LiteLLM tool-calling format."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": copy.deepcopy(self.parameters_schema),
            },
        }

    def to_openai_responses_tool(self) -> dict[str, Any]:
        """Serialize schema in OpenAI Responses API format."""
        return {
            "type": "function",
            "name": self.name,
            "description": self.description,
            "parameters": copy.deepcopy(self.parameters_schema),
        }

    def to_anthropic_tool(self) -> dict[str, Any]:
        """Serialize schema in Anthropic Messages API format."""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": copy.deepcopy(self.parameters_schema),
        }

    def to_gemini_tool(self) -> dict[str, Any]:
        """Serialize schema in Google GenAI JSON-Schema format."""
        return {
            "name": self.name,
            "description": self.description,
            "parameters_json_schema": copy.deepcopy(self.parameters_schema),
        }

    def to_dict(self) -> dict[str, Any]:
        """Return a plain dictionary representation of the tool definition."""
        return {
            "name": self.name,
            "description": self.description,
            "parameters": copy.deepcopy(self.parameters_schema),
        }


READ_FILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "file_path": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Relative path from the project root to an authorized "
                "source-code file (for example, 'src/app.py'). Path traversal "
                "('..'), absolute paths, and restricted files such as '.env' "
                "or '.git/*' are prohibited."
            ),
        },
    },
    "required": ["file_path"],
    "additionalProperties": False,
}

READ_FILE_TOOL = ToolDefinition(
    name="read_file",
    description=(
        "Read the contents of an authorized source-code file in the target "
        "repository to inspect for vulnerabilities or verify context. "
        "Unauthorized files (such as secrets, .env, .git internals, or files "
        "outside the allowed project scope) will be rejected by the security layer."
    ),
    parameters_schema=READ_FILE_SCHEMA,
)


PATCH_SRC_FILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "file_path": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Relative path to the target source file inside 'src/' "
                "(for example, 'src/auth.py'). Modifications to 'tests/', "
                "'.env', '.git', or any path outside 'src/' are strictly "
                "forbidden."
            ),
        },
        "replacement_content": {
            "type": "string",
            "description": (
                "Complete updated source-code content to write to the target "
                "file inside 'src/' to remediate the identified vulnerability."
            ),
        },
    },
    "required": ["file_path", "replacement_content"],
    "additionalProperties": False,
}

PATCH_SRC_FILE_TOOL = ToolDefinition(
    name="patch_src_file",
    description=(
        "Modify a vulnerable source-code file by providing its path inside "
        "'src/' and the complete replacement content. Only files under 'src/' "
        "may be modified; attempts to touch 'tests/', '.env', '.git', or any "
        "other restricted path will be blocked by Developer 1's security guard."
    ),
    parameters_schema=PATCH_SRC_FILE_SCHEMA,
)


EXECUTE_EXPLOIT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "exploit_code": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Complete Python source code for the proof-of-concept exploit "
                "script ('attack.py'). Developer 1's isolated sandbox writes "
                "and executes this script inside a restricted environment and "
                "returns status, stdout, stderr, and whether the exploit "
                "succeeded. Arbitrary host shell commands are never permitted."
            ),
        },
    },
    "required": ["exploit_code"],
    "additionalProperties": False,
}

EXECUTE_EXPLOIT_TOOL = ToolDefinition(
    name="execute_exploit",
    description=(
        "Run an AI-generated Python exploit script (attack.py) inside "
        "Developer 1's isolated sandbox to verify whether a vulnerability is "
        "exploitable before or after patching. Returns execution status, "
        "stdout, stderr, and an exploit_succeeded flag. Does not run arbitrary "
        "commands on the host machine."
    ),
    parameters_schema=EXECUTE_EXPLOIT_SCHEMA,
)


RUN_TEST_SUITE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {},
    "required": [],
    "additionalProperties": False,
}

RUN_TEST_SUITE_TOOL = ToolDefinition(
    name="run_test_suite",
    description=(
        "Execute the project's existing read-only unit test suite in isolation "
        "to verify that functional behavior remains intact after a patch. "
        "Takes no arguments and never allows modifying the test suite. "
        "Returns pass/fail status, test output, and error details."
    ),
    parameters_schema=RUN_TEST_SUITE_SCHEMA,
)


NULLFORGE_TOOLS: tuple[ToolDefinition, ...] = (
    READ_FILE_TOOL,
    PATCH_SRC_FILE_TOOL,
    EXECUTE_EXPLOIT_TOOL,
    RUN_TEST_SUITE_TOOL,
)

TOOL_DEFINITIONS_BY_NAME: dict[str, ToolDefinition] = {
    tool.name: tool for tool in NULLFORGE_TOOLS
}

LLMProviderFormat = Literal["openai", "openai_responses", "anthropic", "gemini"]
SUPPORTED_RUNTIME_LLM_PROVIDERS: frozenset[str] = frozenset({"openai"})


def get_tool_definition(tool_name: str) -> ToolDefinition:
    """Return the ToolDefinition for a valid NullForge tool name."""
    if tool_name not in TOOL_DEFINITIONS_BY_NAME:
        allowed = ", ".join(sorted(ALLOWED_TOOL_NAMES))
        raise KeyError(
            f"Unknown NullForge tool {tool_name!r}. Allowed tools: {allowed}"
        )
    return TOOL_DEFINITIONS_BY_NAME[tool_name]


def get_llm_tools(provider: LLMProviderFormat = "openai") -> list[dict[str, Any]]:
    """Serialize all four tool schemas for a target provider schema format."""
    exporters = {
        "openai": lambda t: t.to_openai_tool(),
        "openai_responses": lambda t: t.to_openai_responses_tool(),
        "anthropic": lambda t: t.to_anthropic_tool(),
        "gemini": lambda t: t.to_gemini_tool(),
    }
    if provider not in exporters:
        supported = ", ".join(sorted(exporters))
        raise ValueError(
            f"Unsupported provider format {provider!r}. Supported: {supported}"
        )
    export_fn = exporters[provider]
    return [export_fn(tool) for tool in NULLFORGE_TOOLS]


def _validate_property_schema(
    tool_name: str, prop_name: str, prop_schema: Any
) -> None:
    """Validate a single JSON Schema property object."""
    if not isinstance(prop_schema, dict):
        raise ToolSchemaError(
            f"{tool_name}: property {prop_name!r} schema must be a dict"
        )

    prop_type = prop_schema.get("type")
    if prop_type not in _VALID_SCHEMA_TYPES:
        raise ToolSchemaError(
            f"{tool_name}: property {prop_name!r} has invalid type {prop_type!r}"
        )

    desc = prop_schema.get("description")
    if not isinstance(desc, str) or not desc.strip():
        raise ToolSchemaError(
            f"{tool_name}: property {prop_name!r} must have a non-empty description"
        )

    if prop_type == "string":
        min_len = prop_schema.get("minLength")
        max_len = prop_schema.get("maxLength")
        if min_len is not None and (
            isinstance(min_len, bool) or not isinstance(min_len, int) or min_len < 0
        ):
            raise ToolSchemaError(
                f"{tool_name}: property {prop_name!r} minLength must be int >= 0"
            )
        if max_len is not None and (
            isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0
        ):
            raise ToolSchemaError(
                f"{tool_name}: property {prop_name!r} maxLength must be int >= 0"
            )
        if min_len is not None and max_len is not None and min_len > max_len:
            raise ToolSchemaError(
                f"{tool_name}: property {prop_name!r} has minLength > maxLength"
            )


def _check_with_jsonschema_if_installed(tool_name: str, schema: dict[str, Any]) -> None:
    """Run jsonschema Draft 2020-12 / Draft-07 meta-validation if installed."""
    if importlib.util.find_spec("jsonschema") is None:
        return

    import jsonschema

    try:
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.Draft7Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise ToolSchemaError(
            f"{tool_name}: invalid JSON Schema: {exc.message}"
        ) from exc


def validate_tool_schema(tool: ToolDefinition) -> None:
    """Validate the structural integrity and JSON Schema rules of a tool."""
    if not isinstance(tool.name, str) or not _TOOL_NAME_PATTERN.match(tool.name):
        raise ToolSchemaError(
            f"Invalid tool name {tool.name!r}; expected lowercase snake_case."
        )
    if not isinstance(tool.description, str) or not tool.description.strip():
        raise ToolSchemaError(
            f"{tool.name}: tool description must be a non-empty string."
        )

    schema = tool.parameters_schema
    if not isinstance(schema, dict):
        raise ToolSchemaError(f"{tool.name}: parameters_schema must be a dict.")
    if schema.get("type") != "object":
        raise ToolSchemaError(f"{tool.name}: root schema 'type' must be 'object'.")
    if schema.get("additionalProperties") is not False:
        raise ToolSchemaError(
            f"{tool.name}: root schema must set 'additionalProperties' to False."
        )

    properties = schema.get("properties")
    if not isinstance(properties, dict):
        raise ToolSchemaError(f"{tool.name}: 'properties' must be a dict.")

    required = schema.get("required")
    if not isinstance(required, list) or not all(
        isinstance(item, str) for item in required
    ):
        raise ToolSchemaError(f"{tool.name}: 'required' must be a list of strings.")
    if len(set(required)) != len(required):
        raise ToolSchemaError(f"{tool.name}: 'required' contains duplicates.")

    missing_defs = [field for field in required if field not in properties]
    if missing_defs:
        raise ToolSchemaError(
            f"{tool.name}: required fields missing from properties: {missing_defs}"
        )

    for prop_name, prop_schema in properties.items():
        _validate_property_schema(tool.name, prop_name, prop_schema)

    _check_with_jsonschema_if_installed(tool.name, schema)


def validate_all_tool_schemas(
    tools: tuple[ToolDefinition, ...] | list[ToolDefinition] = NULLFORGE_TOOLS,
) -> list[str]:
    """Validate that NullForge exposes the exact 4 valid tools."""
    names = [tool.name for tool in tools]
    if len(names) != len(ALLOWED_TOOL_NAMES):
        raise ToolSchemaError(
            f"Expected exactly {len(ALLOWED_TOOL_NAMES)} tools, found {len(names)}."
        )
    if len(set(names)) != len(names):
        raise ToolSchemaError(f"Duplicate tool definitions found: {names}")
    if set(names) != ALLOWED_TOOL_NAMES:
        raise ToolSchemaError(
            f"Tool set mismatch. Expected {sorted(ALLOWED_TOOL_NAMES)}, "
            f"got {sorted(names)}"
        )

    for tool in tools:
        validate_tool_schema(tool)

    return names


def _check_json_value_type(expected_type: str, value: Any) -> bool:
    """Check Python runtime value against a JSON Schema primitive type."""
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def validate_tool_arguments(
    tool_name: str, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Structurally validate raw LLM tool-call arguments against a schema."""
    if tool_name not in TOOL_DEFINITIONS_BY_NAME:
        allowed = ", ".join(sorted(ALLOWED_TOOL_NAMES))
        raise ToolArgumentError(
            f"Unknown tool {tool_name!r}. Allowed tools: {allowed}"
        )

    if not isinstance(arguments, Mapping):
        raise ToolArgumentError(
            f"{tool_name}: arguments must be a JSON object/mapping."
        )

    schema = TOOL_DEFINITIONS_BY_NAME[tool_name].parameters_schema
    properties: dict[str, Any] = schema["properties"]
    required: list[str] = schema["required"]
    args_dict = dict(arguments)

    if schema.get("additionalProperties") is False:
        extra_keys = sorted(set(args_dict) - set(properties))
        if extra_keys:
            raise ToolArgumentError(
                f"{tool_name}: unexpected argument(s) {extra_keys}; "
                "additionalProperties is false."
            )

    missing_keys = [key for key in required if key not in args_dict]
    if missing_keys:
        raise ToolArgumentError(
            f"{tool_name}: missing required argument(s): {missing_keys}"
        )

    for key, value in args_dict.items():
        prop_schema = properties[key]
        expected_type = prop_schema["type"]
        if not _check_json_value_type(expected_type, value):
            raise ToolArgumentError(
                f"{tool_name}: argument {key!r} must be of type {expected_type}."
            )
        if expected_type == "string":
            min_len = prop_schema.get("minLength")
            if min_len is not None and len(value) < min_len:
                raise ToolArgumentError(
                    f"{tool_name}: argument {key!r} must have length >= {min_len}."
                )
            max_len = prop_schema.get("maxLength")
            if max_len is not None and len(value) > max_len:
                raise ToolArgumentError(
                    f"{tool_name}: argument {key!r} must have length <= {max_len}."
                )

    return args_dict


class ReadFileResult(TypedDict):
    """Output contract for Developer 1's `read_file` implementation."""

    success: bool
    file_path: str
    content: str | None
    error: str | None


class PatchSrcFileResult(TypedDict):
    """Output contract for Developer 1's `patch_src_file` implementation."""

    success: bool
    file_path: str
    status: Literal["patched", "rejected", "error"]
    message: str
    error: str | None


class ExecuteExploitResult(TypedDict, total=False):
    """Output contract for Developer 1's `execute_exploit` sandbox API."""

    status: Literal["completed", "timeout", "error", "rejected", "cancelled"]
    execution_status: Literal["completed", "timeout", "error", "rejected", "cancelled"]
    exit_code: int | None
    stdout: str
    stderr: str
    exploit_succeeded: bool
    verification_valid: bool
    error: str | None


class RunTestSuiteResult(TypedDict, total=False):
    """Output contract for Developer 1's `run_test_suite` runner."""

    status: Literal["completed", "passed", "failed", "timeout", "error"]
    passed: bool
    exit_code: int | None
    output: str
    errors: str
    error: str | None


class ReadFileFn(Protocol):
    def __call__(self, file_path: str) -> ReadFileResult: ...


class PatchSrcFileFn(Protocol):
    def __call__(
        self, file_path: str, replacement_content: str
    ) -> PatchSrcFileResult: ...


class ExecuteExploitFn(Protocol):
    def __call__(self, exploit_code: str) -> ExecuteExploitResult: ...


class RunTestSuiteFn(Protocol):
    def __call__(self) -> RunTestSuiteResult: ...


@runtime_checkable
class Developer1SecurityBackend(Protocol):
    """Unified backend interface for Developer 1's security/sandbox layer."""

    def read_file(self, file_path: str) -> ReadFileResult: ...

    def patch_src_file(
        self, file_path: str, replacement_content: str
    ) -> PatchSrcFileResult: ...

    def execute_exploit(self, exploit_code: str) -> ExecuteExploitResult: ...

    def run_test_suite(self) -> RunTestSuiteResult: ...


class ToolAdapterBridge:
    """Thin adapter connecting validated tool schemas to Developer 1 handlers."""

    def __init__(
        self,
        *,
        read_file: ReadFileFn | None = None,
        patch_src_file: PatchSrcFileFn | None = None,
        execute_exploit: ExecuteExploitFn | None = None,
        run_test_suite: RunTestSuiteFn | None = None,
    ) -> None:
        self._handlers: dict[str, Any] = {
            "read_file": read_file,
            "patch_src_file": patch_src_file,
            "execute_exploit": execute_exploit,
            "run_test_suite": run_test_suite,
        }

    @classmethod
    def from_backend(
        cls, backend: Developer1SecurityBackend
    ) -> ToolAdapterBridge:
        """Construct an adapter bridge from a Developer 1 backend object."""
        return cls(
            read_file=backend.read_file,
            patch_src_file=backend.patch_src_file,
            execute_exploit=backend.execute_exploit,
            run_test_suite=backend.run_test_suite,
        )

    def dispatch(
        self, tool_name: str, arguments: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Validate arguments structurally and forward to Developer 1's handler."""
        validated = validate_tool_arguments(tool_name, arguments)
        handler = self._handlers.get(tool_name)
        if handler is None:
            raise ToolBackendNotConfiguredError(
                f"No Developer 1 adapter configured for tool {tool_name!r}. "
                "Connect Developer 1's filesystem/sandbox backend before dispatching."
            )
        return dict(handler(**validated))
