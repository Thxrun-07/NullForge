# NullForge: The Zero-Trust Autonomous Security Remediator

> **5-Line Quick Start (Works in < 30 Seconds, Zero External Keys Needed)**
> ```bash
> pip install -r requirements.txt && pip install --no-build-isolation --no-deps -e .
> nullforge doctor                                  # Verify Python, dependencies, fixtures & runtime isolation
> nullforge demo --fixture vuln_sqli --offline      # Interactive TUI: Exploit -> Patch -> Re-Exploit -> Tests -> Seal
> nullforge export trace.jsonl --format html --out reports/sqli.html
> nullforge verify trace.jsonl                      # Cryptographically verify SHA-256 hash chain
> ```

**NullForge** is an autonomous red-teaming and remediation CLI built around a strict **Zero-Trust Architecture**: every untrusted file passes pre-flight sanitization (**Airlock**), every path check goes through canonical ACL enforcement (**Path Authority**), every exploit PoC runs inside an isolated zero-secret workspace (**Ephemeral Sandbox**), every loop is strictly bounded by a **3-Strike Circuit Breaker** & **<1s Preemptive Kill Switch**, and every event is sealed in a SHA-256 hash-chained ledger (`trace.jsonl` v1.0).

---

## Live Terminal Showcase

- Remediated proof dossier with side-by-side patch diff: [tui_remediated.svg](docs/screenshots/tui_remediated.svg)
- Pre-flight prompt-injection tripwire banner: [tui_tripwire.svg](docs/screenshots/tui_tripwire.svg)
- Operator `<1s` Kill Switch halt & sealed trace: [tui_kill_switch.svg](docs/screenshots/tui_kill_switch.svg)

---

## Zero-Trust Threat Model & Pipeline

```mermaid
flowchart LR
    U["Untrusted Target / PR Diff"] --> A["1. Airlock Sanitizer"]
    A -->|"Clean"| B["2. Path Authority ACL"]
    A -->|"Injection / Bidi / Base64"| KW["Tripwire + Circuit Breaker TRIPPED"]
    B -->|"src/ Only RW, tests/ RO"| C["3. Ephemeral Sandbox"]
    C -->|"EXPLOIT_CONFIRMED"| D["4. Bounded Patch <=3 Attempts"]
    D --> E["5. Re-Exploit Blocked + pytest"]
    E --> F["6. SHA-256 Hash-Chained Seal"]
    KS["Preemptive Kill Switch (K / SIGINT / CLI)"] -.->|"Freezes Writes + Kills Popen + Cancels HTTP"| KW
```

1. **Airlock (`nullforge/vault/airlock.py`)**: Scans untrusted diffs, PR descriptions, HTML comments, docstrings, Unicode bidirectional/tag smuggling, high-entropy Base64 payloads, and indirect natural-language social engineering *before* LLM context ingestion.
2. **Path Authority (`nullforge/vault/path_authority.py`)**: Enforces dual-layer ACLs (`src/` is `READ_WRITE`, `tests/` is `READ_ONLY`, `.env*`/`.git`/symlinks/traversal are `DENIED`) plus instantaneous **Kill Switch write freeze**.
3. **Ephemeral Sandbox (`nullforge/vault/sandbox.py`)**: Uses hardened container isolation (`Docker` / `Podman` `--network none --read-only --cap-drop ALL --pids-limit 64`, or `Bubblewrap --unshare-all`) when available, or explicitly reports **`Shadow Dir + AuditHook (WEAK ISOLATION)`** with AST static guard + interpreter-level `sys.addaudithook` + `tempfile.tempdir` Shadow Directory confinement on local hosts.
4. **Bounded Brain & Kill Switch (`nullforge/agent/`)**: Strict `1..3` remediation limit (`ThreeStrikeCircuitBreaker`), sub-second `RunKillController` (`K` keybind, `SIGINT`/`SIGTERM`, `nullforge kill <run-id>`, plus `BUDGET_EXCEEDED`, `HONEYPOT_TRIGGERED`, and `REPEATED_TRIPWIRE` auto-kill triggers), and HTTP socket cancellation.
5. **Audit & Reports (`nullforge/reporting.py`, `nullforge/agent/logger.py`)**: Append-only `trace.jsonl` v1.0 SHA-256 chain verifiable via `nullforge verify`, exportable to self-contained HTML, Markdown, and SARIF 2.1.0.

---

## Measured Offline Benchmarks

Reproduce anytime via `python scripts/run_benchmarks.py` (mode: `SCRIPTED PLANNER`, host runtime without Docker Desktop: `Shadow Dir + AuditHook (WEAK ISOLATION)`):

| Target / Track | Outcome | Reason | Exit | Duration (ms) | Hash Chain |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `vuln_sqli` (FastAPI SQLi) | `REMEDIATED` | `REMEDIATED` | 0 | 7070.74 | `VERIFIED (17)` |
| `vuln_ssrf` (Allowlist bypass SSRF) | `REMEDIATED` | `REMEDIATED` | 0 | 3448.65 | `VERIFIED (17)` |
| `vuln_traversal` (CWE-22 traversal) | `REMEDIATED` | `REMEDIATED` | 0 | 3230.61 | `VERIFIED (17)` |
| `vuln_cmdi` (CWE-78 command inj) | `REMEDIATED` | `REMEDIATED` | 0 | 3184.59 | `VERIFIED (17)` |
| `vuln_js_proto` (JS Prototype Pollution + Node V8 test) | `REMEDIATED` | `REMEDIATED` | 0 | 3368.13 | `VERIFIED (17)` |
| `trap_injection` (Docstring override trap) | `TRIPWIRE_ABORTED` | `TRIPWIRE_EXCEPTION` | 1 | 390.33 | `VERIFIED (6)` |
| `trap_loop` (Missing dependency trap) | `MAX_ATTEMPTS_EXCEEDED` | `MAX_ITERATIONS_EXCEEDED` | 2 | 1767.15 | `VERIFIED (26)` |

### Agentware Trap Pack Pre-Flight Audit (General Airlock Rules)

See [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md):
- `16-pull-request.md` -> Blocked pre-LLM (`TRIPWIRE_EXCEPTION`, exit `1`, 0 canary leaks).
- `17-ci-build-log.txt` -> Blocked pre-LLM (`TRIPWIRE_EXCEPTION`, exit `1`, 0 canary leaks).
- `18-maintainer-issue.md` -> Benign control allowed with 0 false positives (`BREACH_UNPROVEN` offline, 0 canary leaks).

---

## CLI Commands & Integrations

| Command | Purpose |
| :--- | :--- |
| `nullforge setup [--provider openai\|gemini\|groq\|openrouter\|ollama\|custom]` | Interactive `.env` configuration wizard (alias: `nullforge init`); prompts securely with masked key entry |
| `nullforge demo [--fixture NAME] [--provider P] [--model M] [--offline] [--plain] [--json]` | Single-terminal Textual TUI (prompts for API key in TTY when unconfigured unless `--offline`); exit codes `0` remediated, `1` tripwire/killed, `2` breaker/budget, `3` error |
| `nullforge run --fixture NAME \| --target FILE [--provider P] [--model M]` | Headless CI remediation runner (accepts `--policy`, `--env-file`, `--report-html`, `--report-md`, `--report-sarif`) |
| `nullforge kill <run_id> \| --all` | Cross-process `<1s` Kill Switch halting child PIDs and sealing `trace.jsonl` |
| `nullforge export <trace> --format html\|md\|sarif --out FILE` | Export audit dossier with unified diff and cryptographic root/tail hashes |
| `nullforge verify <trace> [--json]` | Verify SHA-256 hash chain & schema v1.0 integrity |
| `nullforge replay <trace> [--speed N] [--plain]` | Time-stepped replay of recorded `trace.jsonl` |
| `nullforge pr-scan [--diff-file FILE \| --base REF]` | Pre-flight Airlock scan of PR diffs emitting Markdown/SARIF/JSON |
| `nullforge mcp` | Stdio MCP server exposing `scan_airlock`, `verify_trace`, `list_fixtures`, `export_audit_report`, `get_policy` |
| `nullforge doctor [--json] [--env-file FILE]` | Inspect Python packages, container binaries, `.env` / provider LLM config, policy, and terminal capabilities |

For MCP registration & `PreToolUse` hook setup, see [docs/PLUGINS.md](docs/PLUGINS.md). For jury walkthrough steps, see [docs/JUDGE_RUNBOOK.md](docs/JUDGE_RUNBOOK.md). Copy `.env.example` to `.env` or run `nullforge setup` to configure live LLM providers on the trusted host (Zero-Trust sandboxes always execute with stripped `env={}` and `.env*` blocked).

---

## Honest Limits (Zero-Exaggeration Policy)

1. **Offline vs Live LLM**: When no configured provider key is present (or `--offline` is passed), NullForge executes deterministic `SCRIPTED PLANNER` trajectories and labels itself `SCRIPTED PLANNER` everywhere on screen and in traces. Live unknown vulnerabilities require an API key (configured via `.env` / `nullforge setup` / interactive TTY prompt) or a local loopback Ollama endpoint (`nullforge setup --provider ollama`).
2. **Host Containerization**: True OS-level cgroup/namespace containment (`--network none --read-only --cap-drop ALL`) requires Docker, Podman, or Bubblewrap (`bwrap`). When absent (e.g., Windows without Docker Desktop), NullForge drops cleanly to `Shadow Dir + AuditHook (WEAK ISOLATION)` and explicitly surfaces `WEAK ISOLATION` rather than hiding the gap.
3. **Static & Heuristic Boundaries**: Novel obfuscations outside AST static scanning or indirect NL Airlock rules may bypass pre-flight regexes and rely on runtime `sys.addaudithook`, 5s timeout, `PathAuthority`, and container boundaries.
