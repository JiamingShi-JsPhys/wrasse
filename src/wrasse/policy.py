"""Policy — turn findings and coverage into a decision a CI can act on.

Findings say what was found; policy says what to do about it. A repository may
carry a policy file, but it can only tighten the profile, never loosen it.
"""

from __future__ import annotations

import json
from pathlib import Path

from .core import SEVERITY_RANK, Finding, Severity, Status, safe_read

PROFILES: dict[str, dict] = {
    "developer": {
        "threshold": "high", "require_complete": False,
        "require_supported_language": False, "review_on_unknown": False,
        "review_on_needs_review": False, "strict_review": False,
    },
    "ci": {
        "threshold": "high", "require_complete": True,
        "require_supported_language": False, "review_on_unknown": False,
        "review_on_needs_review": False, "strict_review": False,
    },
    "untrusted-submission": {
        "threshold": "medium", "require_complete": True,
        "require_supported_language": True, "review_on_unknown": True,
        "review_on_needs_review": True, "strict_review": True,
    },
}

_BOOL_KEYS = ("require_complete", "require_supported_language", "review_on_unknown",
              "review_on_needs_review", "strict_review")
_ORDER = {"pass": 0, "review_required": 1, "block": 2}


def load(path: Path) -> dict:
    """Read a policy file; an invalid one is ignored rather than trusted."""
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("policy must be a JSON object")
    out: dict = {}
    if data.get("threshold") in SEVERITY_RANK:
        out["threshold"] = data["threshold"]
    for key in _BOOL_KEYS:
        if isinstance(data.get(key), bool):
            out[key] = data[key]
    return out


def tighten(base: dict, override: dict) -> dict:
    """Merge without letting an override weaken the base."""
    merged = dict(base)
    if "threshold" in override:
        merged["threshold"] = max((base["threshold"], override["threshold"]),
                                  key=lambda value: SEVERITY_RANK[Severity(value)])
    for key in _BOOL_KEYS:
        if key in override:
            merged[key] = bool(base.get(key)) or bool(override[key])
    return merged


def decide(findings: list[Finding], *, complete: bool, coverage: dict,
           policy: dict, digest_ok: bool = True) -> tuple[str, list[str]]:
    decision = "pass"
    reasons: list[str] = []

    def raise_to(level: str) -> None:
        nonlocal decision
        if _ORDER[level] > _ORDER[decision]:
            decision = level

    if not digest_ok:
        raise_to("block")
        reasons.append("tree digest does not match --require-digest")

    threshold = SEVERITY_RANK[Severity(policy["threshold"])]
    blocking = [f for f in findings
                if f.status is Status.CONFIRMED and SEVERITY_RANK[f.severity] <= threshold]
    if blocking:
        raise_to("block")
        reasons.append(f"{len(blocking)} confirmed finding(s) at or above {policy['threshold']}")

    if not complete and policy.get("require_complete"):
        raise_to("block")
        reasons.append("scan incomplete")

    totals = coverage.get("totals", {}) if isinstance(coverage, dict) else {}
    unsupported = int(totals.get("unsupported", 0) or 0)
    if unsupported and policy.get("require_supported_language"):
        raise_to("review_required")
        reasons.append(f"{unsupported} file(s) have no deep analysis")

    if policy.get("review_on_unknown") and (unsupported or not complete):
        raise_to("review_required")
        reasons.append("coverage is incomplete")

    needs_review = [f for f in findings if f.status is Status.NEEDS_REVIEW]
    if needs_review and policy.get("review_on_needs_review"):
        raise_to("review_required")
        reasons.append(f"{len(needs_review)} finding(s) need review")

    return decision, reasons


def project_override(root: Path) -> dict:
    """A repository policy may only tighten the selected profile."""
    text = safe_read(root, root / ".wrasse" / "policy.json")
    if not text:
        return {}
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict = {}
    if data.get("threshold") in SEVERITY_RANK:
        out["threshold"] = data["threshold"]
    for key in _BOOL_KEYS:
        if isinstance(data.get(key), bool):
            out[key] = data[key]
    return out
