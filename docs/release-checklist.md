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
- [ ] Build metadata version equals `wrasse --version` after install. PEP 440 normalization is expected: `1.1.0-beta.2` builds as `1.1.0b2`.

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
- [ ] An incomplete scan exits 4 even when it also found a blocking finding.
- [ ] A credential in a comment or a docstring is reported and masked in every renderer.
- [ ] Offline is the default; only `--online` sends dependency names, and it prints that it did.

## Caches (1.1.0 onward)

- [ ] Cold scan and cached scan produce identical Findings: id, severity, status, evidence, fix.
- [ ] Changing a file, a rule, a config value, or the wrasse version invalidates the right entries.
- [ ] A corrupt cache falls back to a full scan instead of dropping findings.
- [ ] A cache with rewritten findings fails its HMAC and is rescanned; a cache signed by another machine is ignored.
- [ ] A cache over the size limit is ignored rather than parsed into memory.

## CI trust boundary (suppressions)

- [ ] `.wrasse/ignore.json` is protected by CODEOWNERS or branch protection, so a PR cannot add `approved_by` / `expires` to itself. wrasse executes the entry; it cannot verify who approved it.
- [ ] A broad `rule` + `file` suppression without `approved_by` hides the finding but still exits 2.
- [ ] The same entry with `approved_by` and a future `expires` exits 0; an expired entry exits 2 again.
- [ ] A precise `id` or `line` suppression exits 0, and the suppressed count is still reported.

## Integrations

- [ ] SARIF output validates against the 2.1.0 schema GitHub accepts.
- [ ] `partialFingerprints` keep a finding's identity when it moves lines. Unit tests cover the hash; the GitHub behaviour is verified by the next item.
- [ ] **Real GitHub Code Scanning test.** Upload a finding, then move unrelated code above it and upload again. GitHub must update the same alert instead of closing it and opening a duplicate. This is the only way to confirm GitHub uses `primaryLocationLineHash` as intended.
- [ ] The npm launcher exits 127 with a repair message when the Python package is missing or stale.

## Publish (only after the above)

- [ ] `git tag` and release notes point at the commit that was built.
- [ ] PyPI download hashes match the local artifacts.
- [ ] npm tarball matches the local `npm pack` byte for byte.
