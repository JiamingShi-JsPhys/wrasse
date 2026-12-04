"""Rule packs — declarative metadata only. A pack never executes code.

A pack can enable a built-in rule id or override display metadata. It cannot add
a detector: installing a pack from a repository must not become code execution.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from .core import safe_read

PACK_DIR = ".wrasse/packs"
MAX_PACK_BYTES = 1024 * 1024


def validate(data: object) -> tuple[dict | None, str]:
    if not isinstance(data, dict):
        return None, "manifest must be an object"
    name, version, rules = data.get("name"), data.get("version"), data.get("rules")
    if not isinstance(name, str) or not name.strip():
        return None, "name is required"
    if not isinstance(version, str) or not version.strip():
        return None, "version is required"
    if not isinstance(rules, list):
        return None, "rules must be a list"
    for item in rules:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            return None, "every rule needs a string id"
        if item.get("enabled") is not None and not isinstance(item["enabled"], bool):
            return None, "enabled must be a boolean"
    return {"name": name.strip(), "version": version.strip(), "rules": rules}, ""


def load_file(path: Path) -> tuple[dict | None, str]:
    try:
        if path.stat().st_size > MAX_PACK_BYTES:
            return None, f"{path}: too large"
        text = path.read_text(encoding="utf-8")
        return validate(json.loads(text))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return None, f"{path}: {exc}"


def installed(root: Path) -> list[dict]:
    out = []
    directory = root / PACK_DIR
    if directory.is_symlink() or not directory.is_dir():
        return out
    for path in sorted(directory.glob("*.json")):
        manifest, error = load_file(path)
        if manifest is not None:
            out.append(manifest)
    return out


def install(root: Path, source: Path) -> tuple[Path | None, str]:
    manifest, error = load_file(source)
    if manifest is None:
        return None, error
    directory = root / PACK_DIR
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        return None, f"{directory} is not a safe directory"
    target = directory / f"{manifest['name']}.json"
    if target.is_symlink():
        return None, f"{target} is a symlink"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(directory), prefix=".pack-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, target)
    except OSError as exc:
        return None, str(exc)
    return target, ""
