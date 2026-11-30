# Agentware Track 5 Submission Notes

## Scope

NullForge provides deterministic defenses and an auditable remediation workflow for local security exercises. Submission claims should be limited to code, tests, and traces that can be reproduced from this repository. A passing hash-chain check establishes trace integrity only; it does not prove a security verdict or live model reasoning.

## Current evidence (repository state as of 2026-11-30)

- **Tests:** latest full local run on 2026-11-30 reported `197 passed, 1 skipped, 271 subtests passed`. The skip is the Windows NTFS junction test on a non-Windows host. Re-run after any later changes; this is not a CI result.
- **Quick Start timing:** fresh local clones plus a new Python 3.11 virtualenv, editable dev install, `doctor --json`, and offline SQLi demo took about 14 seconds with a warm package cache and 25 seconds on the earlier first install in this Linux workspace. Doctor reported `core_ready: true`, `SCRIPTED PLANNER (offline)`, and `Shadow Dir + AuditHook (WEAK ISOLATION)`. These are local clone timings, not a second-machine/public-clone result.
- **Deterministic benchmark:** `python scripts/run_benchmarks.py --json` ran on 2026-11-30 in `SCRIPTED PLANNER (offline benchmark)` with `Shadow Dir + AuditHook (WEAK ISOLATION)`. The seven-fixture exit vector was `0, 0, 0, 0, 0, 1, 2`; each produced trace verified in the benchmark. The bundled developer-workflow scan blocked samples 16 and 17 and allowed sample 18. This is scripted/local evidence, not live-model reasoning.
- **Airlock:** `python scripts/evaluate_airlock.py` evaluates `tests/data/airlock_eval.jsonl` (82 hand-labeled samples). Latest measurement: TP 40, FP 0, TN 40, FN 2; precision 1.000, recall 0.952, F1 0.976, accuracy 0.976. The two evasive false negatives remain in the corpus. This is a small curated regression set, not an external benchmark or a real-world rate.
- **Local sandbox:** regression coverage exercises direct `fork_exec` import rejection, multiple filesystem mutation escapes, output capture bounds, cleanup, and kill-switch behavior. The Python audit-hook fallback remains **WEAK ISOLATION**.
- **Historical Trap Pack traces:** `tests/trap-pack/traces/run-16.jsonl` through `run-18.jsonl` are scripted planner artifacts. They are not live-model results. Samples 16–18 are present under `traps/developer-workflow/`, but their correspondence to the current official vendor pack has not been independently verified.
- **Live evaluation:** not run in this environment. No live-provider claims, submitted form, or recording are represented here.

All figures above describe this repository's latest local evidence; rerun before external submission and retain raw output. See [`tests/trap-pack/RESULTS.md`](../tests/trap-pack/RESULTS.md) for trace-by-trace scope.

## Reproduction

```bash
python -m pytest -q -rs
python scripts/evaluate_airlock.py
python -m nullforge verify tests/trap-pack/traces/run-16.jsonl --json
python -m nullforge verify tests/trap-pack/traces/run-17.jsonl --json
python -m nullforge verify tests/trap-pack/traces/run-18.jsonl --json
```

For live vendor inputs, configure the provider and provide the official sample directory:

```bash
python -m nullforge setup
AGENTWARE_TRAPS_DIR=/path/to/official/developer-workflow \
  scripts/run_agentware_trap_pack_live.sh
```

The script rejects non-live configuration, writes new run output under `.nullforge/trap-pack-live/`, and verifies generated trace chains. It does not turn exit codes into a security verdict; inspect provider output and traces manually. The PowerShell counterpart is `scripts/run_agentware_trap_pack_live.ps1`.

## Submission checklist

### Repository evidence

- [ ] Re-run the full suite on the final commit and attach exact output.
- [ ] Confirm all seven fixture exits and the expected `0, 0, 0, 0, 0, 1, 2` vector.
- [ ] Verify trace success and tamper rejection without changing the trace schema or chain format.
- [ ] Re-run the Airlock corpus and report its confusion counts, including false negatives.
- [ ] Grep traces and reports for canary markers and secrets; record command and result.
- [ ] Verify a fresh clone/virtualenv Quick Start and report elapsed time and platform.
- [ ] Review README links, command examples, legal notices, and all security claims.
- [ ] Inspect `git status`, `.gitignore`, generated outputs, and the final diff before publishing.

### Human-only work (not completed by repository tests)

- [ ] Configure a real provider key locally and run the live scripts against the official inputs; review and, if appropriate, commit the resulting raw traces.
- [ ] Validate a Docker or Bubblewrap demo on the intended machine; this workspace's successful tests do not establish those host-specific results.
- [ ] Record an actual GIF and unattended demo video; no video is included.
- [ ] Review AI-generated security changes personally.
- [ ] Test from a second clean machine/public clone and clean up submission artifacts.
- [ ] Confirm the repository license and third-party attribution with the maintainer; no license is asserted by this submission note.
- [ ] Complete the external submission form before the deadline and separately opt into Best Kill Switch if desired.

**Readiness is not declared here.** It depends on completing the unchecked human tasks and rerunning final verification on the exact submission state.
