"""Suppressions — accept a finding on purpose, never hide one by accident.

An entry must name a rule and a file, and must carry a non-empty reason. A file
from the repository is untrusted input, so a malformed entry is dropped on its
own rather than disabling the rest, and entries that cannot match anything are
kept visible in the file where a reviewer can see the stale decision.
"""

from __future__ import annotations

import json
from pathlib import Path

from .core import Finding, safe_read

IGNORE_FILE = "ignore.json"


def _valid(entry: object) -> dict | None:
    if not isinstance(entry, dict):
        return None
    rule, file, reason = entry.get("rule"), entry.get("file"), entry.get("reason")
    if not isinstance(rule, str) or not rule.strip():
        return None
    if not isinstance(file, str) or not file.strip():
        return None
    if not isinstance(reason, str) or not reason.strip():
        return None                      # a suppression without a reason is a silent skip
    out: dict = {"rule": rule.strip(), "file": file.strip(), "reason": reason.strip()}
    if isinstance(entry.get("line"), int):
        out["line"] = entry["line"]
    if isinstance(entry.get("id"), str) and entry["id"].strip():
        out["id"] = entry["id"].strip()
    return out


def load(root: Path) -> list[dict]:
    text = safe_read(root, root / ".wrasse" / IGNORE_FILE)
    if not text:
        return []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    items = data.get("suppressions") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return []
    return [entry for entry in (_valid(item) for item in items) if entry is not None]


def _matches(finding: Finding, entry: dict) -> bool:
    if entry.get("id"):
        return finding.id == entry["id"]
    if finding.rule != entry["rule"] or finding.file != entry["file"]:
        return False
    line = entry.get("line")
    return line is None or line == finding.line


def apply(findings: list[Finding], entries: list[dict]) -> tuple[list[Finding], int]:
    if not entries:
        return findings, 0
    kept = [finding for finding in findings
            if not any(_matches(finding, entry) for entry in entries)]
    return kept, len(findings) - len(kept)
