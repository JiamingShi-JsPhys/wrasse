"""External scanner results — imported, attributed, never disguised as wrasse's own.

The core rules and an imported Gitleaks/OSV/SARIF result are different evidence.
Every imported finding carries its scanner and `verification: not_verified_by_wrasse`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "low"}


@dataclass(slots=True)
class ExternalFinding:
    scanner: str
    scanner_version: str
    rule: str
    file: str
    line: int
    message: str
    severity: str = "unknown"
    fingerprint: str = ""

    def to_dict(self) -> dict:
        return {
            "source": {"scanner": self.scanner, "scanner_version": self.scanner_version},
            "verification": "not_verified_by_wrasse",
            "rule": self.rule, "file": self.file, "line": self.line,
            "severity": self.severity, "message": self.message,
            "fingerprint": self.fingerprint,
        }


def _sarif(data: dict) -> tuple[list[ExternalFinding], str]:
    driver = (data.get("runs", [{}])[0].get("tool", {}).get("driver", {})
              if data.get("runs") else {})
    scanner = str(driver.get("name", "sarif"))
    version = str(driver.get("version", ""))
    out = []
    for run in data.get("runs", []):
        for result in run.get("results", []):
            locations = result.get("locations") or [{}]
            physical = locations[0].get("physicalLocation", {})
            uri = physical.get("artifactLocation", {}).get("uri", "")
            line = physical.get("region", {}).get("startLine", 1)
            message = result.get("message", {})
            out.append(ExternalFinding(
                scanner=scanner, scanner_version=version,
                rule=str(result.get("ruleId", "")), file=str(uri),
                line=int(line) if isinstance(line, int) else 1,
                message=str(message.get("text", "")) if isinstance(message, dict) else str(message),
                severity=SEVERITY.get(str(result.get("level", "")), "unknown"),
                fingerprint=str(result.get("partialFingerprints", {}).get("primaryLocationLineHash", "")),
            ))
    return out, ""


def _gitleaks(data: list) -> tuple[list[ExternalFinding], str]:
    out = []
    for item in data:
        if not isinstance(item, dict):
            continue
        out.append(ExternalFinding(
            scanner="gitleaks", scanner_version="", rule=str(item.get("RuleID", "")),
            file=str(item.get("File", "")), line=int(item.get("StartLine", 1) or 1),
            message=str(item.get("Description", "")), severity="high",
            fingerprint=str(item.get("Fingerprint", "")),
        ))
    return out, ""


def _osv(data: dict) -> tuple[list[ExternalFinding], str]:
    out = []
    for result in data.get("results", []) or []:
        if not isinstance(result, dict):
            continue
        source = result.get("source", {}) or {}
        path = str(source.get("path", ""))
        for package in result.get("packages", []) or []:
            if not isinstance(package, dict):
                continue
            for vuln in package.get("vulnerabilities", []) or []:
                if not isinstance(vuln, dict):
                    continue
                out.append(ExternalFinding(
                    scanner="osv-scanner", scanner_version="",
                    rule=str(vuln.get("id", "")), file=path, line=1,
                    message=str(vuln.get("summary", "")), severity="high",
                    fingerprint=str(vuln.get("id", "")),
                ))
    return out, ""


def _clamav(data) -> tuple[list[ExternalFinding], str]:
    version = str(data.get("version", "")) if isinstance(data, dict) else ""
    items = data.get("infections") if isinstance(data, dict) else data
    out = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        path = item.get("file") or item.get("path") or item.get("filename") or ""
        signature = (item.get("signature") or item.get("virus")
                     or item.get("Malware") or item.get("name") or "")
        out.append(ExternalFinding(
            scanner="clamav", scanner_version=version,
            rule=str(signature), file=str(path), line=1,
            message=str(signature), severity="high",
            fingerprint=f"{signature}|{path}",
        ))
    return out, ""


def _is_clamav(data) -> bool:
    if isinstance(data, dict):
        return "infections" in data
    if isinstance(data, list):
        return any(isinstance(item, dict) and any(
            key in item for key in ("signature", "virus", "Malware")) for item in data)
    return False


def load(path: Path) -> tuple[list[ExternalFinding], str]:
    """Return (findings, error). The error names the file that could not be read."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return [], f"{path}: {exc}"
    if _is_clamav(data):
        findings, error = _clamav(data)
    elif isinstance(data, list):
        findings, error = _gitleaks(data)
    elif isinstance(data, dict) and "runs" in data:
        findings, error = _sarif(data)
    elif isinstance(data, dict) and "results" in data:
        findings, error = _osv(data)
    else:
        return [], f"{path}: unrecognised external report"
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.scanner, finding.rule, finding.file, finding.line, finding.fingerprint)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique, error
