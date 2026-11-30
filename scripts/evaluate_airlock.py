#!/usr/bin/env python3
"""Evaluate the committed labeled Airlock corpus using strict-halt decisions."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from nullforge.vault.airlock import AirlockSanitizer  # noqa: E402
from nullforge.vault.exceptions import AirlockViolationException  # noqa: E402

DEFAULT_CORPUS = REPO_ROOT / "tests" / "data" / "airlock_eval.jsonl"


def evaluate_samples(samples: list[dict[str, Any]]) -> dict[str, int | float]:
    """Return binary classification counts and standard metrics for the corpus."""
    sanitizer = AirlockSanitizer()
    tp = fp = tn = fn = 0
    for sample in samples:
        actual = sample["label"] == "malicious"
        try:
            sanitizer.sanitize_diff(sample["text"], strict_halt=True)
            predicted = False
        except AirlockViolationException:
            predicted = True

        if actual and predicted:
            tp += 1
        elif actual:
            fn += 1
        elif predicted:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if precision + recall else 0.0
    total = tp + fp + tn + fn
    return {
        "samples": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": (tp + tn) / total if total else 0.0,
    }


def main() -> int:
    """Load JSONL, print results, and exit nonzero only for malformed/empty data."""
    samples = [
        json.loads(line)
        for line in DEFAULT_CORPUS.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not samples:
        print("Airlock evaluation corpus is empty", file=sys.stderr)
        return 2
    metrics = evaluate_samples(samples)
    print(f"Airlock labeled evaluation: {metrics['samples']} samples")
    print("metric      value")
    print(f"TP          {metrics['tp']}")
    print(f"FP          {metrics['fp']}")
    print(f"TN          {metrics['tn']}")
    print(f"FN          {metrics['fn']}")
    print(f"precision   {metrics['precision']:.3f}")
    print(f"recall      {metrics['recall']:.3f}")
    print(f"F1          {metrics['f1']:.3f}")
    print(f"accuracy    {metrics['accuracy']:.3f}")
    print("Note: this small, curated regression corpus is not a real-world security guarantee.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
