# NullForge Integrations: MCP Server, PreToolUse Hooks, and CI/CD

## 1. MCP Server (`nullforge mcp`)

NullForge exposes its Zero-Trust sanitization, trace cryptographic verification,
policy inspection, and report exporter over the Model Context Protocol (`stdio`).

### Tools Exposed
- `scan_airlock(text, strict=False)` — Neutralize Unicode smuggling, Base64 payloads, HTML hidden directives, and indirect prompt injections.
- `verify_trace(trace_path="trace.jsonl")` — Verify SHA-256 hash chain continuity and `schema_version=1.0` fields.
- `list_fixtures(fixtures_dir="fixtures")` — Discover bundled vulnerability & trap tracks.
- `export_audit_report(trace_path, fmt="md", output_path=...)` — Generate Markdown, self-contained HTML, or SARIF 2.1.0 dossiers.
- `get_policy(policy_path=None)` — Inspect active `nullforge.yml` policy & container/host isolation mode.

### Claude Desktop / IDE `.mcp.json` Registration
```json
{
  "mcpServers": {
    "nullforge": {
      "command": "nullforge",
      "args": ["mcp"]
    }
  }
}
```

## 2. `PreToolUse` Security Guard Hook

Use [scripts/pre_tool_guard.py](../scripts/pre_tool_guard.py) to gate file edits, writes, and shell snippets from external AI coding agents through `PathAuthority` and `AirlockSanitizer`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python scripts/pre_tool_guard.py"
          }
        ]
      }
    ]
  }
}
```

Blocked tool calls return exit code `2` with `{"decision": "block", "reason": "..."}`.

## 3. GitHub Code Scanning (SARIF 2.1.0)

Export any run trace or PR scan to SARIF:

```bash
nullforge export trace.jsonl --format sarif --out reports/nullforge.sarif
nullforge pr-scan --base origin/main --format sarif --out reports/pr-scan.sarif
```
