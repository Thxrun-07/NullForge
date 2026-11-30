# NullForge

**A local-first security-remediation workbench for testing untrusted code and agent workflows.** NullForge combines a deterministic input Airlock, path-scoped file access, an ephemeral exploit/test runner, a bounded agent loop, a kill switch, and a verifiable audit trace.

> **Important mode distinction:** runs without a configured live provider—or runs started with `--offline`—use a deterministic **SCRIPTED PLANNER**. It follows predefined scenarios; it is not an LLM, does not make model requests, and is not general-purpose analysis of arbitrary code. A configured provider selects **LIVE LLM** mode. Model output can be wrong and still requires human review.

## Quick Start

Requires Python 3.11+. Docker, Podman, or Bubblewrap are optional; without one of the supported runtimes NullForge uses a local Shadow Directory + audit hook and reports **WEAK ISOLATION**.

### macOS / Linux

```bash
git clone https://github.com/Thxrun-07/NullForge.git
cd NullForge
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m nullforge doctor
python -m nullforge demo --fixture vuln_sqli --offline --plain
```

### Windows PowerShell

```powershell
git clone https://github.com/Thxrun-07/NullForge.git
cd NullForge
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m nullforge doctor
python -m nullforge demo --fixture vuln_sqli --offline --plain
```

The demo should finish as `REMEDIATED` with exit code `0`; the checked-in fixture is not modified. By default, traces are written to `trace.jsonl` in the current directory (ignored by Git). Verify the trace and optionally export a report:

```bash
python -m nullforge verify trace.jsonl
python -m nullforge export trace.jsonl --format html --out reports/sqli.html
```

For an interactive TTY demo, omit `--plain`. See [docs/DEMO_TAPE.md](docs/DEMO_TAPE.md) for a truthful recording script and [docs/JUDGE_RUNBOOK.md](docs/JUDGE_RUNBOOK.md) for a walkthrough. **Due to time constraints, we could not make a demo video; recording remains a human follow-up.**

## What NullForge Does

1. **Airlock:** examines untrusted text and diffs before model exposure, including normalization checks, injection signals, hidden content, and forged tool-call envelopes.
2. **Path Authority:** limits file reads and writes to configured workspace scopes; source changes cannot write into protected tests or outside the allowed source tree.
3. **Sandbox:** runs exploit checks and tests in a temporary copy with a stripped child environment, timeouts, process-group termination, local filesystem guards, and bounded captured output. Docker, Podman, or Bubblewrap can provide stronger OS-level boundaries.
4. **Agent loop:** caps remediation attempts, validates tool dispatch and results, and supports operator/automatic kill conditions.
5. **Audit trace:** writes schema-versioned, SHA-256 hash-chained records. `verify` checks the chain; it does not itself prove a run's security verdict.

These are defense-in-depth controls, not a formal proof that arbitrary hostile code is safe. Treat the local audit-hook mode as **WEAK ISOLATION**, use disposable environments for adversarial work, and review proposed changes.

## Planner Modes and Provider Setup

| Mode | Requirements | Meaning |
| --- | --- | --- |
| **SCRIPTED PLANNER** | No live credentials; or explicit `--offline` | Predefined deterministic tool-call scenarios for supported fixtures. No model request occurs. |
| **LIVE LLM** | Working provider configuration; hosted providers require credentials | Model-driven tool selection and remediation. This is the mode to use for novel targets; it remains fallible and requires human oversight. |

Configure hosted providers with `python -m nullforge setup` or set the provider's API-key environment variable. `.env` is Git-ignored; never commit keys or paste secrets into source. Ollama can be configured with `python -m nullforge setup --provider ollama`. Check actual state with:

```bash
python -m nullforge doctor --json
python -m nullforge doctor --test --json
```

The second command makes a real endpoint probe when the configuration is live-ready. It may fail if the endpoint is unavailable or credentials are invalid; it does not silently claim connectivity. The sandbox child process does not receive the host's provider environment.

## Try the Bundled Scenarios

```bash
# Deterministic scripted demonstrations
python -m nullforge demo --fixture vuln_sqli --offline --plain
python -m nullforge demo --fixture vuln_ssrf --offline --plain
python -m nullforge demo --fixture vuln_traversal --offline --plain
python -m nullforge demo --fixture vuln_cmdi --offline --plain
python -m nullforge demo --fixture vuln_js_proto --offline --plain

# Expected stop cases; non-zero exits are part of these scenarios
python -m nullforge demo --fixture trap_injection --offline --plain
python -m nullforge demo --fixture trap_loop --offline --plain
```

These commands are scripted workflow demonstrations, not live-model evaluations. The deterministic regression suite also checks fixture exit codes; run it with `python -m pytest -q -rs`.

## Airlock Evaluation

A versioned, labeled 82-sample corpus is stored at [`tests/data/airlock_eval.jsonl`](tests/data/airlock_eval.jsonl). Reproduce its strict-halt classification metrics with:

```bash
python scripts/evaluate_airlock.py
```

Current recorded result: **40 TP, 0 FP, 40 TN, 2 FN** (precision 1.000, recall 0.952, F1 0.976, accuracy 0.976). Both false negatives are deliberately retained euphemistic secret-exfiltration examples. This is a small curated regression corpus—not an independent benchmark, a real-world false-positive rate, or a security guarantee. The detector remains heuristic and can miss novel or obfuscated attacks.

## CLI at a Glance

| Command | Purpose |
| --- | --- |
| `python -m nullforge demo --fixture NAME [--offline] [--plain] [--json]` | Run a bundled scenario. |
| `python -m nullforge run --fixture NAME` or `--target FILE` | Run the remediation flow on a fixture or single file. Live mode requires a configured provider. |
| `python -m nullforge setup [--provider PROVIDER]` | Configure provider settings; `init` is an alias. |
| `python -m nullforge doctor [--json] [--test]` | Check Python, packages, sandbox selection, policy, fixtures, and provider readiness. |
| `python -m nullforge pr-scan --diff-file FILE` or `--base REF` | Scan a diff through Airlock and optionally export SARIF. |
| `python -m nullforge verify TRACE` | Verify the trace hash chain and schema. |
| `python -m nullforge export TRACE --format html\|md\|sarif --out FILE` | Export a report. |
| `python -m nullforge replay TRACE [--speed N] [--plain]` | Replay recorded events. |
| `python -m nullforge kill RUN_ID` or `--all` | Request termination of active runs. |
| `python -m nullforge mcp` | Start the stdio MCP server. |

For exact flags, use `python -m nullforge COMMAND --help`. Integration notes are in [docs/PLUGINS.md](docs/PLUGINS.md).

## Agentware Track 5 Submission Evidence

The checked-in Trap Pack traces are historical **SCRIPTED PLANNER** runs, not live LLM evaluations. Samples 16–18 are present under `traps/developer-workflow/`; their correspondence to the current official vendor pack has not been independently verified. No live-provider result is claimed. See [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md) for evidence boundaries and [`docs/SUBMISSION.md`](docs/SUBMISSION.md) for the readiness and human-review checklist. Live launch helpers require a configured provider and use the bundled samples by default; pass another directory if needed:

```bash
AGENTWARE_TRAPS_DIR=/path/to/official/developer-workflow \
  scripts/run_agentware_trap_pack_live.sh
```

PowerShell: `scripts/run_agentware_trap_pack_live.ps1 C:\path\to\official\developer-workflow`. The helpers do not synthesize results and save fresh artifacts under ignored `.nullforge/trap-pack-live/`.

## Security, Safety, and Known Limitations

- **Local isolation is weak:** the local fallback uses a Shadow Directory, stripped child environment, and Python audit hooks; it is not equivalent to kernel/container isolation and is not a security boundary against all interpreter/native-code attacks.
- **Airlock is heuristic:** its corpus has known misses, and paraphrases or new encodings can evade detection. A benign or adversarial input can also create false positives.
- **Live LLMs are not trusted authorities:** model outputs may be incorrect, unsafe, or manipulated by content. Review every patch and do not grant broad credentials or privileges.
- **Offline mode is narrow:** scripted scenarios demonstrate predefined flows only; they do not establish general remediation capability.
- **Trace integrity has scope:** a valid hash chain shows internal consistency of the file, not that events are truthful, a run was live, or the security conclusion is correct.
- **Platform coverage:** the Windows NTFS junction test is skipped on non-Windows hosts; validate platform-specific isolation on the target host.

For vulnerability reporting, see [SECURITY.md](SECURITY.md). Dependency/license notes are recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). For the Windows junction test, see [docs/WINDOWS_TESTING.md](docs/WINDOWS_TESTING.md). This repository has no `LICENSE` file in the current checkout; no license grant is implied here. Confirm the project's licensing with its maintainer before redistribution or submission under a chosen license.

## Repository Map

```text
nullforge/                 CLI, agent loop, policy, reporting, sandbox, security controls
fixtures/                  Bundled vulnerability and trap scenarios
traps/                     Untrusted text and prompt-injection samples
scripts/                   Benchmarks, Airlock evaluator, live Trap Pack launchers
tests/                      Unit/integration/security/UI tests and labeled corpus
tests/trap-pack/            Historical traces and evidence ledger
docs/                       Operator runbook, demo tape, submission notes, integrations
```
