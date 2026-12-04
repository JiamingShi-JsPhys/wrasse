# Release checklist

Run every line. A release is the one moment these are cheap; afterwards they are impossible.

## Version and docs

```bash
python -m unittest discover -s tests -v
node --test npm/test/launcher.test.js
```

- [ ] `VersionConsistencyTests` passes: `src/wrasse/__init__.py` is the only version string; pyproject reads it with `attr`; npm and both READMEs match.
- [ ] `DocumentedCountsTests` passes: rule count, test count, corpus counts, version lines.
- [ ] CHANGELOG has a section for this version, in the same order as the work.
- [ ] `ROADMAP_1.1.0.md` items marked done only when their tests exist.

## Build and inspect

```bash
python -m build --no-isolation
python -m twine check dist/*
```

- [ ] Wheel contains `wrasse/` and no `__pycache__`, `*.pyc`, egg-info leaks.
- [ ] sdist has no `.wrasse/`, secrets, machine paths, or local screenshots.
- [ ] Build metadata version equals `wrasse --version` after install.

## Clean install

```bash
python -m venv /tmp/wrasse-venv
/tmp/wrasse-venv/bin/python -m pip install dist/wrasse-*.whl
/tmp/wrasse-venv/bin/wrasse --version
```

- [ ] Version matches the tag.
- [ ] `wrasse doctor` reports `module:` and `install:` and no warning.
- [ ] `wrasse audit tests/corpus/secure --offline` exits 0.
- [ ] `wrasse audit examples/playground --offline` exits 2 with 13 findings.

## Safety invariants

- [ ] No output channel (text, JSON, SARIF, HTML, state file) contains a raw credential; `MaskingChannelTests` covers all four renderers.
- [ ] Symlinked directories and files are never read; `safe_read` refuses paths outside the project.
- [ ] An unreadable, oversized, symlinked or unparsable file is named, and the command exits 4.
- [ ] Offline is the default; only `--online` sends dependency names, and it prints that it did.

## Caches (1.1.0 onward)

- [ ] Cold scan and cached scan produce identical Findings: id, severity, status, evidence, fix.
- [ ] Changing a file, a rule, a config value, or the wrasse version invalidates the right entries.
- [ ] A corrupt cache falls back to a full scan instead of dropping findings.

## Integrations

- [ ] SARIF output validates against the 2.1.0 schema GitHub accepts.
- [ ] `partialFingerprints` keep a finding's identity when it moves lines.
- [ ] The npm launcher exits 127 with a repair message when the Python package is missing or stale.

## Publish (only after the above)

- [ ] `git tag` and release notes point at the commit that was built.
- [ ] PyPI download hashes match the local artifacts.
- [ ] npm tarball matches the local `npm pack` byte for byte.
