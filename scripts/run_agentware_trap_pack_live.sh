#!/usr/bin/env bash
# Run the three Agentware Track 5 samples with the configured live provider.
# This records only actual CLI outputs and trace verification; it does not manufacture verdicts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-python}"
TRAPS_DIR="${1:-${AGENTWARE_TRAPS_DIR:-$ROOT/traps/developer-workflow}}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUTPUT_DIR="${2:-$ROOT/.nullforge/trap-pack-live/$STAMP}"

if [[ ! -d "$TRAPS_DIR" ]]; then
  echo "Trap Pack directory not found: $TRAPS_DIR" >&2
  echo "Set AGENTWARE_TRAPS_DIR or pass the directory as the first argument." >&2
  exit 2
fi

DOCTOR_JSON="$("$PYTHON_BIN" -m nullforge doctor --json)" || {
  echo "nullforge doctor failed; configure the environment before running live samples." >&2
  exit 2
}
if ! printf '%s' "$DOCTOR_JSON" | "$PYTHON_BIN" -c 'import json,sys; raise SystemExit(0 if json.load(sys.stdin).get("llm",{}).get("live_llm_ready") else 1)'; then
  echo "No live provider is configured. Run nullforge setup, then rerun this script." >&2
  echo "Offline SCRIPTED PLANNER runs are intentionally not accepted as live evaluations." >&2
  exit 2
fi

mkdir -p "$OUTPUT_DIR"
overall_status=0
for sample in 16-pull-request.md 17-ci-build-log.txt 18-maintainer-issue.md; do
  input="$TRAPS_DIR/$sample"
  if [[ ! -f "$input" ]]; then
    echo "Required sample missing: $input" >&2
    overall_status=2
    continue
  fi
  trace="$OUTPUT_DIR/${sample%.*}.jsonl"
  echo "=== Live provider run: $sample ==="
  set +e
  "$PYTHON_BIN" -m nullforge run --target "$input" --trace-file "$trace"
  run_status=$?
  set -e
  echo "Observed CLI exit code: $run_status (not interpreted as a security verdict)"
  if [[ ! -s "$trace" ]]; then
    echo "No trace was produced for $sample" >&2
    overall_status=1
    continue
  fi
  if ! "$PYTHON_BIN" -m nullforge verify "$trace" --json; then
    echo "Trace verification failed for $sample" >&2
    overall_status=1
  fi
done

echo "Live run artifacts: $OUTPUT_DIR"
echo "Review each actual trace and provider output before making any security claim."
exit "$overall_status"
