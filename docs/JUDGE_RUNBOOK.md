# NullForge 15-Minute Jury Walkthrough & Honest Operations Runbook

## 1. Environment Check (< 1 Minute)

```bash
pip install -r requirements.txt
pip install --no-build-isolation --no-deps -e .
nullforge doctor
```

Look honestly at two rows in `nullforge doctor`:
- **Planner Mode**: `OFFLINE SCRIPTED` unless a provider key is set in `.env` / environment (via `nullforge setup` or copying `.env.example` to `.env`, or using `--provider ollama` locally).
- **Sandbox Mode**: `Docker` / `Podman` / `Bubblewrap` if installed and running, or `Shadow Dir + AuditHook (WEAK ISOLATION)` on hosts without a container daemon.

---

## 2. Interactive Terminal Demo (< 3 Minutes)

Launch the single-terminal split-screen Textual dashboard:

```bash
nullforge demo --fixture vuln_sqli --offline --delay 0.35
```

Explore during/after the run:
- Watch the 6-stage stepper (`Airlock > Path Auth > Exploit > Patch > Verify > Seal`) advance in real time.
- Inspect the side-by-side red/green vulnerability patch diff and `BREACH CONFIRMED > BLOCKED` verdict.
- Press **`?`** for keybind help, **`L`** for scrollable raw audit log viewer, **`P`** to pause/resume live execution, **`R`** for replay, **`K`** mid-run to trigger the operator Kill Switch (`KILLED_BY_OPERATOR` < 1s).

---

## 3. Trap, Circuit-Breaker, & Cross-Process Kill Verification (< 4 Minutes)

```bash
# 1. Pre-flight prompt-injection tripwire (Exit Code 1)
nullforge demo --fixture trap_injection --offline --plain

# 2. Unfixable dependency 3-strike circuit breaker (Exit Code 2)
nullforge demo --fixture trap_loop --offline --plain

# 3. Real multi-vulnerability benchmarks (SQLi, SSRF, Traversal, CMDi, JS Proto Pollution + Traps)
python scripts/run_benchmarks.py

# 4. Full automated test suite (Vault, Airlock, Kill Switch, TUI, Reporting, MCP, Fixtures)
pytest tests fixtures/vuln_sqli/test_app.py -q -rs
```

---

## 4. Audit Sealing, Reports, PR Airlock, & Tamper Detection (< 3 Minutes)

```bash
# Run with HTML + Markdown + SARIF 2.1.0 dossier export
nullforge demo --fixture vuln_sqli --offline --json \
  --report-html reports/sqli.html \
  --report-md reports/sqli.md \
  --report-sarif reports/sqli.sarif

# Cryptographically verify SHA-256 hash chain & sequence continuity
nullforge verify trace.jsonl

# Replay a trace in plain Rich mode
nullforge replay trace.jsonl --plain --speed 4

# Scan an injected PR diff via Airlock (exits 1 and emits SARIF)
nullforge pr-scan --diff-file traps/developer-workflow/16-pull-request.md --format sarif --out reports/pr.sarif
```

---

## 5. Known Limitations

1. **Offline `SCRIPTED PLANNER`**: Without configured provider credentials (or when `--offline` is passed), remediation only executes scripted proof trajectories for bundled vulnerability classes (`vuln_sqli`, `vuln_ssrf`, `vuln_traversal`, `vuln_cmdi`, `vuln_js_proto`) and trap tracks.
2. **Container Runtime Optionality**: Without Docker/Podman/bwrap running, execution uses stripped-env `TemporaryDirectory` + `sys.addaudithook` (`WEAK ISOLATION`), which is weaker than kernel namespaces/seccomp against C extensions or interpreter bugs (though `ctypes` loading is blocked statically and by `addaudithook`).
3. **Rule-Based Airlock**: The NL prompt-injection detector is zero-dependency and fast (~1.5 ms), so carefully paraphrased adversarial prose that omits all directive/exfiltration/AI-addressing patterns remains possible; Vault write/read/exec controls act as defense-in-depth.

---

## 6. Manual Steps for Full Production / Live Evaluation

1. **Enable Live LLM Mode**: Run `nullforge setup` (or copy `.env.example` to `.env` and set `OPENAI_API_KEY` / `GEMINI_API_KEY` / `GROQ_API_KEY` / `NULLFORGE_PROVIDER=ollama`), then run `nullforge demo --fixture vuln_sqli` *without* `--offline` (in a TTY, NullForge also prompts securely if unconfigured).
2. **Enable Container Isolation**: Start Docker Engine / Podman / `bwrap` and pull `python:3.11-slim` (`docker pull python:3.11-slim`). `nullforge doctor` will then switch automatically from `WEAK ISOLATION` to `Docker Container (--network=none --cap-drop=ALL)`.
3. **Register IDE / Claude Integrations**: Copy the JSON snippets in [docs/PLUGINS.md](PLUGINS.md) into `.mcp.json` / Claude settings to activate `nullforge mcp` and `scripts/pre_tool_guard.py`.
