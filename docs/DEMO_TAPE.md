# NullForge Demo Tape (Presenter Script)

This is a **talk track**, not a recording. No GIF or video is included here. The walkthrough below uses the deterministic offline SQLi scenario so it is repeatable; label it as a **SCRIPTED PLANNER demo**, not live model reasoning.

## Before recording

1. Start from a clean checkout and Python 3.11+ virtual environment.
2. Run `python -m nullforge doctor --json`; note the actual planner readiness and isolation mode.
3. For this tape, force the predefined workflow with `--offline`. Do not describe it as a live LLM run.
4. If a TTY recording is desired, remove `--plain`; use `--plain` for stable screen capture. The repository does not include a completed recording.

## 90-second sequence

| Approx. time | Presenter action / narration | Evidence to show |
| --- | --- | --- |
| 0:00–0:12 | “NullForge puts untrusted input through an Airlock, scopes file access, runs exploit checks in a temporary workspace, and records a verifiable event chain.” | Repository overview; `python -m nullforge doctor` output. Call out `WEAK ISOLATION` if it appears. |
| 0:12–0:22 | “This recording uses the scripted planner. No model request occurs; it is a repeatable fixture walkthrough.” | Run `python -m nullforge demo --fixture vuln_sqli --offline --plain`. |
| 0:22–0:55 | “The fixture exploit is checked, a source change is proposed in the staged copy, then the check and tests are repeated.” | Actual run output: initial finding, patch, re-verification, and final status. Do not invent missing UI events or describe this as an arbitrary-project fix. |
| 0:55–1:08 | “An injected input is treated as untrusted. Airlock can abort before the content is returned to a model.” | Run `python -m nullforge demo --fixture trap_injection --offline --plain`; show the actual exit/result. |
| 1:08–1:22 | “A valid hash chain is useful audit evidence, but it proves consistency of this file—not that the security decision was correct.” | `python -m nullforge verify trace.jsonl`. |
| 1:22–1:30 | “Airlock is heuristic; local audit-hook isolation is weak. Live provider testing and stronger isolation are separate checks.” | README limitations and the labeled Airlock evaluation command. |

The trap-injection demo intentionally exits non-zero. The final event, status, and exit code must come from the actual run. If an endpoint is configured and a live demo is performed instead, record provider/model/version, isolation backend, target hash, trace path, and any failure; do not replace scripted evidence with an unverified summary.

## Capture checklist (human-only)

- Record an actual GIF or unattended video from the current checkout; do not use a mock terminal transcript as footage.
- Keep API keys and credentials out of screen recordings.
- Preserve the actual trace and verify it; redact only with a documented process and never rewrite trace contents while claiming the original hash verifies.
- State the planner mode and sandbox mode on screen or in narration.
- Review the recording for secrets, unsupported security claims, and misleading exit-code interpretation.
