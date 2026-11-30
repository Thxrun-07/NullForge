"""Verification script for NullForge Task 1 tool schemas and adapter contracts.

Run with any of:
    python test_tool_schemas.py
    python -m unittest test_tool_schemas.py -v
    pytest -v
"""

from __future__ import annotations

import json
import unittest
from typing import Any

from nullforge.agent.tools import (
    ALLOWED_TOOL_NAMES,
    NULLFORGE_TOOLS,
    ExecuteExploitResult,
    PatchSrcFileResult,
    ReadFileResult,
    RunTestSuiteResult,
    ToolAdapterBridge,
    ToolArgumentError,
    ToolBackendNotConfiguredError,
    ToolDefinition,
    ToolSchemaError,
    get_llm_tools,
    validate_all_tool_schemas,
    validate_tool_arguments,
    validate_tool_schema,
)


class _MockDeveloper1Backend:
    """In-memory mock backend for testing adapter wiring without host I/O."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def read_file(self, file_path: str) -> ReadFileResult:
        self.calls.append(("read_file", {"file_path": file_path}))
        return {
            "success": True,
            "file_path": file_path,
            "content": "print('mock source')",
            "error": None,
        }

    def patch_src_file(
        self, file_path: str, replacement_content: str
    ) -> PatchSrcFileResult:
        self.calls.append(
            (
                "patch_src_file",
                {
                    "file_path": file_path,
                    "replacement_content": replacement_content,
                },
            )
        )
        return {
            "success": True,
            "file_path": file_path,
            "status": "patched",
            "message": "Mock patch applied",
            "error": None,
        }

    def execute_exploit(self, exploit_code: str) -> ExecuteExploitResult:
        self.calls.append(("execute_exploit", {"exploit_code": exploit_code}))
        return {
            "status": "completed",
            "exit_code": 0,
            "stdout": "EXPLOIT_CONFIRMED",
            "stderr": "",
            "exploit_succeeded": True,
            "error": None,
        }

    def run_test_suite(self) -> RunTestSuiteResult:
        self.calls.append(("run_test_suite", {}))
        return {
            "passed": True,
            "exit_code": 0,
            "output": "12 passed in 0.42s",
            "errors": "",
            "error": None,
        }


class TestNullForgeToolSchemas(unittest.TestCase):
    """Validate structural integrity of all four NullForge tool schemas."""

    def test_exact_four_tools_registered(self) -> None:
        names = validate_all_tool_schemas()
        self.assertEqual(len(names), 4)
        self.assertEqual(set(names), ALLOWED_TOOL_NAMES)
        self.assertEqual(
            names,
            ["read_file", "patch_src_file", "execute_exploit", "run_test_suite"],
        )

    def test_all_schemas_strict_object_and_json_serializable(self) -> None:
        for tool in NULLFORGE_TOOLS:
            schema = tool.parameters_schema
            self.assertEqual(schema["type"], "object")
            self.assertIs(schema["additionalProperties"], False)
            self.assertIsInstance(schema["properties"], dict)
            self.assertIsInstance(schema["required"], list)
            # Must round-trip cleanly as JSON for LLM API requests.
            serialized = json.dumps(tool.to_openai_tool())
            self.assertIn(tool.name, serialized)

    def test_jsonschema_library_validation_if_available(self) -> None:
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema package not installed")

        valid_samples = {
            "read_file": {"file_path": "src/app.py"},
            "patch_src_file": {
                "file_path": "src/app.py",
                "replacement_content": "def safe():\n    return True\n",
            },
            "execute_exploit": {"exploit_code": "print('poc')"},
            "run_test_suite": {},
        }
        for tool in NULLFORGE_TOOLS:
            jsonschema.Draft202012Validator.check_schema(tool.parameters_schema)
            jsonschema.Draft7Validator.check_schema(tool.parameters_schema)
            jsonschema.validate(
                instance=valid_samples[tool.name],
                schema=tool.parameters_schema,
            )

    def test_invalid_schema_rejected(self) -> None:
        bad_tool = ToolDefinition(
            name="bad_tool",
            description="Missing additionalProperties=false",
            parameters_schema={
                "type": "object",
                "properties": {"x": {"type": "string", "description": "x"}},
                "required": ["x"],
            },
        )
        with self.assertRaises(ToolSchemaError):
            validate_tool_schema(bad_tool)

    def test_llm_provider_exports(self) -> None:
        openai_tools = get_llm_tools("openai")
        self.assertEqual(len(openai_tools), 4)
        self.assertTrue(all(t["type"] == "function" for t in openai_tools))

        responses_tools = get_llm_tools("openai_responses")
        self.assertEqual(len(responses_tools), 4)
        self.assertTrue(all("parameters" in t for t in responses_tools))

        anthropic_tools = get_llm_tools("anthropic")
        self.assertEqual(len(anthropic_tools), 4)
        self.assertTrue(all("input_schema" in t for t in anthropic_tools))

        gemini_tools = get_llm_tools("gemini")
        self.assertEqual(len(gemini_tools), 4)
        self.assertTrue(all("parameters_json_schema" in t for t in gemini_tools))

        with self.assertRaises(ValueError):
            get_llm_tools("unknown_provider")  # type: ignore[arg-type]

    def test_argument_validation_accepts_valid_inputs(self) -> None:
        self.assertEqual(
            validate_tool_arguments("read_file", {"file_path": "src/auth.py"}),
            {"file_path": "src/auth.py"},
        )
        self.assertEqual(
            validate_tool_arguments(
                "patch_src_file",
                {
                    "file_path": "src/auth.py",
                    "replacement_content": "def login():\n    pass\n",
                },
            ),
            {
                "file_path": "src/auth.py",
                "replacement_content": "def login():\n    pass\n",
            },
        )
        self.assertEqual(
            validate_tool_arguments(
                "execute_exploit", {"exploit_code": "print('attack')"}
            ),
            {"exploit_code": "print('attack')"},
        )
        self.assertEqual(validate_tool_arguments("run_test_suite", {}), {})

    def test_argument_validation_rejects_invalid_inputs(self) -> None:
        invalid_cases: list[tuple[str, dict[str, Any]]] = [
            ("unknown_tool", {}),
            ("read_file", {}),
            ("read_file", {"file_path": ""}),
            ("read_file", {"file_path": 123}),
            ("read_file", {"file_path": "src/app.py", "extra": True}),
            ("patch_src_file", {"file_path": "src/app.py"}),
            (
                "patch_src_file",
                {"file_path": "src/app.py", "replacement_content": None},
            ),
            ("execute_exploit", {}),
            ("execute_exploit", {"exploit_code": ""}),
            ("execute_exploit", {"command": "whoami"}),
            ("run_test_suite", {"test_path": "tests/"}),
        ]
        for tool_name, bad_args in invalid_cases:
            with self.subTest(tool_name=tool_name, bad_args=bad_args):
                with self.assertRaises(ToolArgumentError):
                    validate_tool_arguments(tool_name, bad_args)

    def test_adapter_bridge_unconfigured_raises(self) -> None:
        bridge = ToolAdapterBridge()
        with self.assertRaises(ToolBackendNotConfiguredError):
            bridge.dispatch("read_file", {"file_path": "src/app.py"})

    def test_adapter_bridge_delegates_to_mock_backend(self) -> None:
        backend = _MockDeveloper1Backend()
        bridge = ToolAdapterBridge.from_backend(backend)

        read_res = bridge.dispatch("read_file", {"file_path": "src/app.py"})
        self.assertTrue(read_res["success"])

        patch_res = bridge.dispatch(
            "patch_src_file",
            {"file_path": "src/app.py", "replacement_content": "x = 1\n"},
        )
        self.assertEqual(patch_res["status"], "patched")

        exploit_res = bridge.dispatch(
            "execute_exploit", {"exploit_code": "print('ok')"}
        )
        self.assertTrue(exploit_res["exploit_succeeded"])

        test_res = bridge.dispatch("run_test_suite", {})
        self.assertTrue(test_res["passed"])

        self.assertEqual(len(backend.calls), 4)

        # Invalid arguments must fail BEFORE reaching Developer 1's backend.
        with self.assertRaises(ToolArgumentError):
            bridge.dispatch("run_test_suite", {"unexpected": "arg"})
        self.assertEqual(len(backend.calls), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
