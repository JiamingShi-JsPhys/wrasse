"""Suppressions — accept a finding on purpose, never hide one by accident.

An entry must name a rule and a file, and must carry a non-empty reason. A file
from the repository is untrusted input, so a malformed entry is dropped on its
own rather than disabling the rest, and entries that cannot match anything are
kept visible in the file where a reviewer can see the stale decision.
"""

from __future__ import annotations

import json
from datetime import date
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
    if isinstance(entry.get("approved_by"), str) and entry["approved_by"].strip():
        out["approved_by"] = entry["approved_by"].strip()
    if isinstance(entry.get("expires"), str) and entry["expires"].strip():
        out["expires"] = entry["expires"].strip()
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


def gate_trusted(entry: dict, today: date | None = None) -> bool:
    """Whether this entry may take a finding out of the CI gate.

    A precise entry (stable id or a line) was reviewed against one finding. A
    broad rule+file entry can hide a whole class of issues, so it needs an
    approver and an expiry — a PR author cannot add one for themselves.

    `approved_by` is a policy string, not proof of identity: wrasse cannot
    verify who wrote it. Deployments must protect the ignore file itself
    (CODEOWNERS / branch protection) for this check to mean anything.
    """
    if entry.get("id") or entry.get("line") is not None:
        return True
    if not entry.get("approved_by"):
        return False
    expires = entry.get("expires")
    if not isinstance(expires, str):
        return False
    try:
        expiry = date.fromisoformat(expires)
    except ValueError:
        return False
    return expiry >= (today or date.today())


def apply(findings: list[Finding], entries: list[dict]) -> tuple[list[Finding], list[tuple[Finding, dict]]]:
    if not entries:
        return findings, []
    kept: list[Finding] = []
    suppressed: list[tuple[Finding, dict]] = []
    for finding in findings:
        entry = next((item for item in entries if _matches(finding, item)), None)
        if entry is None:
            kept.append(finding)
        else:
            suppressed.append((finding, entry))
    return kept, suppressed
