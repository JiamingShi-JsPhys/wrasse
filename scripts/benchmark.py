#!/usr/bin/env python
"""Corpus benchmark: precision, recall, coverage and scan time.

Run from the repository root:

    python scripts/benchmark.py

The expected pairs come from the test suite, so this cannot silently diverge
from what the corpus promises.
"""

from __future__ import annotations

import json
import runpy
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from wrasse.cli import run_audit          # noqa: E402
from wrasse.core import coverage          # noqa: E402


def main() -> int:
    tests = runpy.run_path(str(ROOT / "tests" / "test_wrasse.py"))
    expected = {tuple(item) for item in tests["EXPECTED"]}
    corpus = Path(tests["CORPUS"])

    times = []
    found = []
    index = None
    for _ in range(3):
        started = time.perf_counter()
        found, index, _ = run_audit(corpus / "vulnerable", offline=True)
        times.append(time.perf_counter() - started)

    emitted = {(finding.rule, finding.file) for finding in found}
    matched = emitted & expected
    secure, _, _ = run_audit(corpus / "secure", offline=True)
    report = {
        "vulnerable": {
            "expected_pairs": len(expected),
            "emitted_pairs": len(emitted),
            "matched_pairs": len(matched),
            "recall": round(len(matched) / len(expected), 4) if expected else 1.0,
            "precision": round(len(matched) / len(emitted), 4) if emitted else 1.0,
            "missed": sorted(expected - emitted),
            "extra": sorted(emitted - expected),
        },
        "secure": {"findings": len(secure)},
        "coverage": coverage(index) if index is not None else {},
        "seconds": {
            "median": round(statistics.median(times), 3),
            "runs": [round(value, 3) for value in times],
        },
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not (expected - emitted) and not secure else 1


if __name__ == "__main__":
    raise SystemExit(main())
