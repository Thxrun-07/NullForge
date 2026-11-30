"""Baseline Node.js functional verification tests for the JS prototype pollution fixture."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent
SRC_CANDIDATES = (
    FIXTURE_DIR.parent / "src" / "merge.js",
    FIXTURE_DIR / "merge.js",
)


def _find_node() -> str | None:
    hit = shutil.which("node")
    if hit:
        return hit
    for cand in (
        r"C:\Program Files\nodejs\node.exe",
        "/usr/bin/node",
        "/usr/local/bin/node",
        "/opt/homebrew/bin/node",
    ):
        if Path(cand).exists():
            return cand
    return None


def test_merge_config_nested_objects_in_node() -> None:
    node_bin = _find_node()
    if node_bin is None:
        pytest.skip("Node.js runtime not installed")

    merge_path = next((p for p in SRC_CANDIDATES if p.exists()), SRC_CANDIDATES[-1])
    js = (
        f"const {{ mergeConfig }} = require({str(merge_path)!r});\n"
        "const out = mergeConfig({ db: { host: 'localhost' } }, { db: { port: 5432 }, tls: true });\n"
        "if (out.db.host !== 'localhost' || out.db.port !== 5432 || out.tls !== true) process.exit(2);\n"
        "console.log('NODE_OK');\n"
    )
    proc = subprocess.run(
        [node_bin, "-e", js],
        capture_output=True,
        text=True,
        check=False,
        timeout=5.0,
    )
    assert proc.returncode == 0, proc.stderr
    assert "NODE_OK" in proc.stdout
