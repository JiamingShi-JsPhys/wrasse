"""Suppressions — accept a finding on purpose, never hide one by accident.

An entry must name a rule and a file, and must carry a non-empty reason. A file
from the repository is untrusted input, so a malformed entry is dropped on its
own rather than disabling the rest, and entries that cannot match anything are
kept visible in the file where a reviewer can see the stale decision.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .core import Finding, safe_read

IGNORE_FILE = "ignore.json"
TRUST_ENV = "WRASSE_TRUSTED_SUPPRESSIONS"
MAX_TRUSTED_BYTES = 1024 * 1024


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


def _entries(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    items = data.get("suppressions") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return []
    return [entry for entry in (_valid(item) for item in items) if entry is not None]


def load(root: Path) -> list[dict]:
    """Suppressions from the repository: they change the report, never the gate."""
    return _entries(safe_read(root, root / ".wrasse" / IGNORE_FILE))


def load_trusted(root: Path) -> list[dict]:
    """Gate-affecting suppressions from a protected file outside the repository.

    `WRASSE_TRUSTED_SUPPRESSIONS` must be an absolute path outside the scanned
    project. A PR can edit a file inside the repository, so nothing there is
    trusted to clear the gate on its own.
    """
    raw = os.environ.get(TRUST_ENV, "").strip()
    if not raw:
        return []
    path = Path(raw).expanduser()
    if not path.is_absolute() or path.is_symlink():
        return []
    try:
        if path.resolve().is_relative_to(root.resolve()):
            return []
        if path.stat().st_size > MAX_TRUSTED_BYTES:
            return []
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    entries = _entries(text)
    for entry in entries:
        entry["_trusted"] = True
    return entries


def _matches(finding: Finding, entry: dict) -> bool:
    if entry.get("id"):
        return finding.id == entry["id"]
    if finding.rule != entry["rule"] or finding.file != entry["file"]:
        return False
    line = entry.get("line")
    return line is None or line == finding.line


def gate_trusted(entry: dict) -> bool:
    """Only a protected file outside the repository may clear the CI gate.

    A precise entry from the repository is still repository-controlled: the
    commit that adds it is the commit being scanned. Deployment sets
    `WRASSE_TRUSTED_SUPPRESSIONS` to a file the PR cannot edit.
    """
    return entry.get("_trusted") is True


def apply(findings: list[Finding], entries: list[dict]) -> tuple[list[Finding], list[tuple[Finding, dict]]]:
    if not entries:
        return findings, []
    kept: list[Finding] = []
    suppressed: list[tuple[Finding, dict]] = []
    for finding in findings:
        matches = [item for item in entries if _matches(finding, item)]
        if not matches:
            kept.append(finding)
            continue
        entry = next((item for item in matches if item.get("_trusted")), matches[0])
        suppressed.append((finding, entry))
    return kept, suppressed
