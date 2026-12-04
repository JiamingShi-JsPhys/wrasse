"""Incremental scan cache — reuse the line-level pass for files that did not change.

The invariant is the whole design: a cached scan must produce the same findings
as a cold one. That rules out caching anything cross-file: structural rules,
route inheritance and data flow are re-run on the full index every time. What is
cached is only the per-file L1 result, keyed by the file's content and by the
rule set, config and version that produced it.

The cache lives in `.wrasse/`, which a repository can ship, so it is treated as
untrusted input: JSON only (never pickle), every entry validated, and any
mismatch drops the whole cache rather than guessing.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from . import __version__
from . import facts
from .core import (Confidence, Evidence, Finding, Mainline, ProjectIndex, Severity, Status,
                   safe_read)
from .rules import RULES

CACHE_DIR = ".wrasse"
CACHE_FILE = "cache.json"
SCHEMA = 1


def _ruleset_hash() -> str:
    """Everything that can change a line-level result, not just rules.py."""
    digest = hashlib.sha256()
    for path in sorted(Path(__file__).resolve().parent.glob("*.py")):
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _finding_from(data: dict, path: str) -> Finding | None:
    """Rebuild one cached Finding, or None when anything about it is off."""
    if not isinstance(data, dict):
        return None
    rule_id = data.get("rule")
    if rule_id not in RULES or data.get("file") != path:
        return None
    try:
        fix = data.get("fix") or {}
        evidence = []
        for item in data.get("evidence") or []:
            if not isinstance(item, dict):
                continue
            line = item.get("line")
            evidence.append(Evidence(
                kind=str(item.get("kind", "")), file=str(item.get("file", path)),
                line=line if isinstance(line, int) else None,
                snippet=str(item.get("snippet", "")), note=str(item.get("note", ""))))
        return Finding(
            rule=rule_id, title=str(data.get("title", "")),
            mainline=Mainline(data.get("mainline")),
            severity=Severity(data.get("severity")),
            status=Status(data.get("status")),
            file=path, line=int(data.get("line", 1)), column=int(data.get("column", 1)),
            why=str(data.get("why", "")),
            minus=[str(x) for x in (fix.get("minus") or [])],
            plus=[str(x) for x in (fix.get("plus") or [])],
            evidence=evidence, prompt=str(data.get("prompt", "")),
            fix_kind=str(fix.get("kind", "template")),
            confidence=Confidence(data.get("confidence", "medium")),
            cwe=tuple(str(x) for x in (data.get("cwe") or [])),
        ).finalize()
    except (ValueError, TypeError, KeyError):
        return None


class Cache:
    """One project's `.wrasse/cache.json`. Missing or invalid means a cold scan."""

    def __init__(self, root: Path, *, mode: str, focus: str, include_tests: bool, lang: str):
        self.root = root.resolve()
        self.dir = self.root / CACHE_DIR
        self.path = self.dir / CACHE_FILE
        self.config = {"mode": mode, "focus": focus,
                       "include_tests": bool(include_tests), "lang": lang}
        self.ruleset = _ruleset_hash()
        self.entries: dict[str, dict] = {}
        self.valid = False
        self.reused = 0

    # ---------------------------------------------------------------- read

    def load(self) -> bool:
        """JSON is safe to parse; nothing here is executed. Any surprise: cold."""
        self.entries, self.valid = {}, False
        if self.path.is_symlink():
            return False
        text = safe_read(self.root, self.path)
        if not text:
            return False
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return False
        if not isinstance(data, dict):
            return False
        if (data.get("schema") != SCHEMA or data.get("version") != __version__
                or data.get("ruleset") != self.ruleset or data.get("config") != self.config):
            return False
        files = data.get("files")
        if not isinstance(files, dict):
            return False
        self.entries = {k: v for k, v in files.items()
                        if isinstance(k, str) and isinstance(v, dict)
                        and isinstance(v.get("hash"), str)
                        and isinstance(v.get("findings"), list)}
        self.valid = True
        return True

    def lookup(self, path: str, text: str) -> list[Finding] | None:
        if not self.valid:
            return None
        entry = self.entries.get(path)
        if not entry or entry.get("hash") != _text_hash(text):
            return None
        found, dropped = [], False
        for item in entry["findings"]:
            finding = _finding_from(item, path)
            if finding is None:
                dropped = True
                continue
            found.append(finding)
        if dropped:                      # one unreadable entry invalidates the file
            return None
        return found

    # ---------------------------------------------------------------- write

    def scan(self, index: ProjectIndex, lang: str) -> list[Finding]:
        """Line-level findings, reusing unchanged files; then refresh the cache."""
        self.load()
        cached: list[Finding] = []
        changed: set[str] = set()
        for path, text in index.texts.items():
            got = self.lookup(path, text)
            if got is None:
                changed.add(path)
            else:
                cached.extend(got)
        fresh = facts.scan(index, lang, paths=changed) if changed else []
        by_file: dict[str, list[Finding]] = {}
        for finding in cached + fresh:
            by_file.setdefault(finding.file, []).append(finding)
        self.reused = len(cached)
        self.store(index.texts, by_file)
        return cached + fresh

    def store(self, texts: dict[str, str], by_file: dict[str, list[Finding]]) -> bool:
        payload = {
            "schema": SCHEMA, "version": __version__,
            "ruleset": self.ruleset, "config": self.config,
            "files": {
                path: {"hash": _text_hash(text),
                       "findings": [dict(f.to_dict(), prompt=f.prompt)
                                    for f in sorted(by_file.get(path, []),
                                                    key=lambda f: (f.line, f.rule))]}
                for path, text in sorted(texts.items())
            },
        }
        try:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            return False
        return self._write(body)

    def _write(self, body: str) -> bool:
        if self.dir.is_symlink() or (self.dir.exists() and not self.dir.is_dir()):
            return False
        if self.path.is_symlink():
            return False
        try:
            self.dir.mkdir(exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.dir), prefix=".cache-", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(body)
            os.replace(tmp, self.path)
            return True
        except OSError:
            return False

    # ---------------------------------------------------------------- admin

    def clear(self) -> bool:
        if self.path.is_symlink() or not self.path.exists():
            return False
        try:
            self.path.unlink()
            return True
        except OSError:
            return False

    def stats(self) -> dict:
        """Read the file without deciding that a different config makes it wrong."""
        info = {"path": self.path, "valid": False, "entries": 0, "bytes": 0,
                "version": __version__, "ruleset": self.ruleset[:12], "reason": ""}
        if self.path.is_symlink():
            info["reason"] = "symlink"
            return info
        if not self.path.exists():
            info["reason"] = "no cache"
            return info
        try:
            info["bytes"] = self.path.stat().st_size
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            info["reason"] = "unreadable"
            return info
        if not isinstance(data, dict):
            info["reason"] = "not an object"
        elif data.get("schema") != SCHEMA:
            info["reason"] = "schema"
        elif data.get("version") != __version__:
            info["reason"] = f"version {data.get('version')}"
        elif data.get("ruleset") != self.ruleset:
            info["reason"] = "rule set changed"
        else:
            info["valid"] = True
        files = data.get("files") if isinstance(data, dict) else None
        info["entries"] = len(files) if isinstance(files, dict) else 0
        info["config"] = data.get("config") if isinstance(data, dict) else None
        return info
