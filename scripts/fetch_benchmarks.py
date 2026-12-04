#!/usr/bin/env python
"""Clone the pinned external benchmark targets. Network access, opt-in only."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dest", required=True, help="directory to clone into")
    args = parser.parse_args()
    manifest = json.loads((ROOT / "benchmarks" / "external.json").read_text(encoding="utf-8"))
    destination = Path(args.dest).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    for dataset in manifest["datasets"]:
        target = destination / dataset["name"]
        if target.exists():
            print(f"skip {dataset['name']} (exists)")
            continue
        print(f"clone {dataset['name']} @ {dataset['commit'][:12]}")
        subprocess.run(["git", "clone", "--quiet", dataset["url"], str(target)], check=True)
        subprocess.run(["git", "-C", str(target), "checkout", "--quiet", dataset["commit"]],
                       check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
