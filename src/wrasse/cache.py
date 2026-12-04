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
import hmac
import json
import os
import secrets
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
MAX_CACHE_BYTES = 8 * 1024 * 1024

_KEY: bytes | None = None


def _key_path() -> Path:
    """Outside the project: a repository cannot ship the key that signs its cache."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    return base / "wrasse" / "cache.key"


def _key() -> bytes | None:
    global _KEY
    if _KEY is not None:
        return _KEY
    path = _key_path()
    try:
        if path.exists():
            data = path.read_bytes()
            if len(data) >= 32:
                _KEY = data
                return _KEY
        key = secrets.token_bytes(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(key)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        _KEY = key
        return key
    except OSError:
        return None


def _canonical(data: dict) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _mac(data: dict) -> str | None:
    key = _key()
    if key is None:
        return None
    return hmac.new(key, _canonical(data), hashlib.sha256).hexdigest()


def _ruleset_hash() -> str:
    """Everything that can change a line-level result, not just rules.py."""
    digest = hashlib.sha256()
    for path in sorted(Path(__file__).resolve().parent.glob("*.py")):
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _str_list(value: object) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return list(value)


def _finding_from(data: object, path: str) -> Finding | None:
    """Rebuild one cached Finding, or None when anything about it is off."""
    if not isinstance(data, dict):
        return None
    rule_id = data.get("rule")
    if rule_id not in RULES or data.get("file") != path:
        return None
    fix = data.get("fix")
    if not isinstance(fix, dict):
        return None
    minus = _str_list(fix.get("minus", []))
    plus = _str_list(fix.get("plus", []))
    if minus is None or plus is None:
        return None
    title, why = data.get("title"), data.get("why")
    if not isinstance(title, str) or not isinstance(why, str):
        return None
    line, column = data.get("line"), data.get("column", 1)
    if not isinstance(line, int) or isinstance(line, bool) or not isinstance(column, int):
        return None
    cwe = _str_list(data.get("cwe", []))
    if cwe is None:
        return None
    fix_kind = fix.get("kind", "template")
    if fix_kind not in ("verified", "template", "manual"):
        return None
    raw_evidence = data.get("evidence", [])
    if not isinstance(raw_evidence, list) or not all(isinstance(item, dict) for item in raw_evidence):
        return None
    try:
        evidence = []
        for item in raw_evidence:
            ev_line = item.get("line")
            if ev_line is not None and (not isinstance(ev_line, int) or isinstance(ev_line, bool)):
                return None
            evidence.append(Evidence(
                kind=str(item.get("kind", "")), file=str(item.get("file", path)),
                line=ev_line, snippet=str(item.get("snippet", "")),
                note=str(item.get("note", ""))))
        return Finding(
            rule=rule_id, title=title,
            mainline=Mainline(data.get("mainline")),
            severity=Severity(data.get("severity")),
            status=Status(data.get("status")),
            file=path, line=line, column=column, why=why,
            minus=minus, plus=plus,
            evidence=evidence, prompt=str(data.get("prompt", "")),
            fix_kind=fix_kind,
            confidence=Confidence(data.get("confidence", "medium")),
            cwe=tuple(cwe),
        ).finalize()
    except (ValueError, TypeError, KeyError, AttributeError):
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

    def _location_ok(self) -> bool:
        """.wrasse or cache.json may be a link a repository shipped."""
        if self.dir.is_symlink() or (self.dir.exists() and not self.dir.is_dir()):
            return False
        return not self.path.is_symlink()

    def load(self) -> bool:
        """JSON is safe to parse; nothing here is executed. Any surprise: cold."""
        self.entries, self.valid = {}, False
        if not self._location_ok():
            return False
        text = safe_read(self.root, self.path, max_bytes=MAX_CACHE_BYTES)
        if not text:
            return False
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return False
        if not isinstance(data, dict):
            return False
        mac = data.pop("mac", None)
        if not isinstance(mac, str) or mac != _mac(data):
            return False                     # forged or signed by another machine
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
            mac = _mac(payload)
        except (TypeError, ValueError):
            return False
        if mac is None:                      # no key: do not write a cache nobody can verify
            return False
        payload["mac"] = mac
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
        if not self._location_ok() or not self.path.exists():
            return False
        try:
            self.path.unlink()
            return True
        except OSError:
            return False

    def stats(self) -> dict:
        """Report the layers separately; `valid` means the scanner can reuse it."""
        info = {"path": self.path, "exists": False, "valid": False, "entries": 0,
                "bytes": 0, "version": __version__, "ruleset": self.ruleset[:12],
                "reason": "", "structure": False, "signature": False, "matches": False}
        if not self._location_ok():
            info["reason"] = "unsafe location (symlink)"
            return info
        if not self.path.exists():
            info["reason"] = "no cache"
            return info
        info["exists"] = True
        try:
            size = self.path.stat().st_size
            info["bytes"] = size
            if size > MAX_CACHE_BYTES:
                info["reason"] = "too large"
                return info
        except OSError:
            info["reason"] = "unreadable"
            return info
        text = safe_read(self.root, self.path, max_bytes=MAX_CACHE_BYTES)
        if not text:
            info["reason"] = "unreadable"
            return info
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            info["reason"] = "not JSON"
            return info
        if not isinstance(data, dict):
            info["reason"] = "not an object"
            return info
        info["structure"] = True
        mac = data.pop("mac", None)
        if not isinstance(mac, str) or mac != _mac(data):
            info["reason"] = "signature"
            return info
        info["signature"] = True
        if data.get("schema") != SCHEMA:
            info["reason"] = "schema"
        elif data.get("version") != __version__:
            info["reason"] = f"version {data.get('version')}"
        elif data.get("ruleset") != self.ruleset:
            info["reason"] = "rule set changed"
        else:
            info["matches"] = True
            info["valid"] = True
        files = data.get("files")
        info["entries"] = len(files) if isinstance(files, dict) else 0
        info["config"] = data.get("config")
        return info
