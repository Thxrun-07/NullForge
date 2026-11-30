# NullForge

**Zero-trust security triage and remediation experiments — from your terminal.**

NullForge scans inputs before they reach an agent, confines exploit checks to a temporary workspace, bounds remediation attempts, and records runs in a verifiable SHA-256 hash-chained trace. Bundled fixtures let you explore the workflow without an API key; live LLM analysis is optional.

> **Important:** the no-key mode is a deterministic *scripted demo*, not an LLM. It only covers the bundled scenarios and does not provide general-purpose analysis of arbitrary projects.

## Quick start

Requirements: Python 3.11 or later. Docker, Podman, or Bubblewrap are optional; without a supported runtime, NullForge reports that it is using weaker local isolation.

From the repository root, create and activate a virtual environment.

**Windows PowerShell**
```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
```

**macOS / Linux**
```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

Install the package, run the environment check, and launch the offline SQL injection demo:

```bash
python -m pip install --upgrade pip setuptools
python -m pip install -r requirements.txt
python -m pip install --no-build-isolation --no-deps -e .

python -m nullforge doctor
python -m nullforge demo --fixture vuln_sqli --offline
```

The demo uses the interactive terminal UI in a TTY. For plain output or scripts, add `--plain` or `--json`:

```bash
python -m nullforge demo --fixture vuln_sqli --offline --plain
```

A successful run reports `REMEDIATED`, writes `trace.jsonl`, and exits with code `0`. Verify and export the trace:

```bash
python -m nullforge verify trace.jsonl
python -m nullforge export trace.jsonl --format html --out reports/sqli.html
```

## Why it ran without an API key

NullForge supports two planner modes:

| Mode | API key | What it does |
| --- | --- | --- |
| **SCRIPTED PLANNER** | Not required | Runs built-in, deterministic tool-call sequences for supported fixtures and traps. It makes no LLM request and is intended for demos and repeatable tests. |
| **LIVE LLM** | Required for hosted providers | Sends the task to the configured model. This is the mode to use when evaluating novel targets; results still depend on the model and need human review. |

Passing `--offline` always selects the scripted planner. Without a key, non-interactive runs (including `--json`) also fall back to it; an interactive run prompts for a key and lets you press **Enter** to continue offline. The active mode is shown in the run output and trace as `SCRIPTED PLANNER` or `LIVE LLM`.

To configure a hosted provider, run `python -m nullforge setup` and follow the prompts. The wizard saves settings locally to `.env` (ignored by Git). Alternatively, set the provider's key in the environment, for example `OPENAI_API_KEY`. Never commit `.env` or paste secrets into source files. The trusted host uses the configured key for model requests; the sandbox runs with a stripped environment.

For a local Ollama setup, start Ollama first, then run:

```bash
python -m nullforge setup --provider ollama
```

Use `python -m nullforge doctor` to see the selected planner, configuration status, and sandbox isolation mode. `doctor --test` probes a configured model endpoint.

## Try the bundled scenarios

```bash
# Remediation examples
python -m nullforge demo --fixture vuln_sqli --offline
python -m nullforge demo --fixture vuln_ssrf --offline --plain
python -m nullforge demo --fixture vuln_traversal --offline --plain
python -m nullforge demo --fixture vuln_cmdi --offline --plain
python -m nullforge demo --fixture vuln_js_proto --offline --plain

# Expected security / circuit-breaker stops (non-zero exit codes are intentional)
python -m nullforge demo --fixture trap_injection --offline --plain
python -m nullforge demo --fixture trap_loop --offline --plain

# Run the automated tests and reproducible offline benchmarks
python -m pytest -q -rs
python scripts/run_benchmarks.py
```

The demo works on a **copy** of its fixture in an ephemeral workspace; it does not patch the checked-in fixture files. Traces and reports are written in your working directory (the default trace and generated report folders are Git-ignored).

## What happens during a run

```mermaid
flowchart LR
    A[Untrusted target or diff] --> B[Airlock scan]
    B -->|clean| C[Path Authority]
    B -->|suspicious| X[Tripwire / abort]
    C --> D[Ephemeral sandbox]
    D --> E[Exploit verification]
    E --> F[Bounded remediation]
    F --> G[Re-test and verify]
    G --> H[Hash-chained audit trace]
    K[Kill switch] -.-> D
    K -.-> F
```

- **Airlock** scans untrusted text and diffs for prompt-injection signals, hidden content, Unicode smuggling, and suspicious encoded payloads.
- **Path Authority** applies configured read/write rules and blocks protected paths and traversal.
- **Ephemeral sandbox** runs exploit checks in a temporary, zero-secret workspace with a timeout. Docker, Podman, or Bubblewrap, when available, provide stronger OS-level isolation; the local Shadow Directory + audit-hook fallback is explicitly marked **WEAK ISOLATION** and should not be treated as equivalent to a container boundary.
- **Bounded agent loop** limits remediation attempts and supports operator and automatic kill triggers.
- **Audit trace** records events in `trace.jsonl`; `verify` checks hash-chain integrity, and `export` generates HTML, Markdown, or SARIF reports.

## CLI reference

| Command | Purpose |
| --- | --- |
| `nullforge demo [--fixture NAME] [--offline] [--plain] [--json]` | Run a fixture with a terminal UI or plain / JSON output. |
| `nullforge run --fixture NAME` or `--target FILE` | Run the headless remediation flow. Supports policy, environment-file, and report options. |
| `nullforge setup [--provider PROVIDER]` | Configure a hosted provider or Ollama; `init` is an alias. |
| `nullforge doctor [--json] [--test]` | Check Python, dependencies, sandbox, policy, fixtures, and LLM configuration. |
| `nullforge verify TRACE` | Verify trace schema and SHA-256 hash chain. |
| `nullforge export TRACE --format html\|md\|sarif --out FILE` | Export an audit report. |
| `nullforge replay TRACE [--speed N] [--plain]` | Replay a recorded run. |
| `nullforge pr-scan --diff-file FILE` or `--base REF` | Scan a diff with the Airlock and emit a report. |
| `nullforge kill RUN_ID` or `--all` | Request termination of an active run. |
| `nullforge mcp` | Start the stdio MCP server. |

Run `python -m nullforge COMMAND --help` for each command’s full options. See [docs/PLUGINS.md](docs/PLUGINS.md) for MCP and pre-tool hook setup, and [docs/JUDGE_RUNBOOK.md](docs/JUDGE_RUNBOOK.md) for a guided walkthrough.

## Security and scope

NullForge is a development and evaluation tool, not a guarantee that arbitrary code is safe. Local audit hooks are defense in depth, not a replacement for OS-level isolation. Use disposable environments for untrusted targets, inspect all proposed changes, and keep backups. Airlock detection is heuristic; novel or heavily obfuscated attacks may evade it. Live-model output can be incorrect and must be reviewed.

The bundled offline planner follows predefined scenarios. It is useful for verifying the workflow, UI, reports, and audit chain; it does **not** demonstrate live model reasoning or general remediation capability. Configure a provider only when you intentionally want to test live LLM behavior.

## Project layout

```text
nullforge/       CLI, agent loop, policy, reporting, sandbox, and security controls
fixtures/        Bundled vulnerability and trap scenarios
traps/           Prompt-injection and untrusted-input samples
scripts/         Benchmarks and integration helpers
tests/           Unit, integration, security, and UI tests
docs/            Operator runbook and integration documentation
```
