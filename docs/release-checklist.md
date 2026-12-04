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

## Machine contract (1.1.1 onward)

- [ ] JSON validates against `schemas/finding-v1.json`; `schema_version` is present.
- [ ] `ruleset_digest` is stable across runs; `tree_digest` changes when a file changes and is independent of file order.
- [ ] `scan.coverage` names every language as deep/partial/line/unsupported.
- [ ] `--profile developer|ci|untrusted-submission` changes `policy.decision`, not findings.
- [ ] A repository policy that tries to loosen the profile is rejected.
- [ ] `--require-digest` mismatch blocks; `--git-commit` writes `target.commit_sha`.
- [ ] `--external-report` keeps `source.scanner` and `verification: not_verified_by_wrasse`.
- [ ] `wrasse pack` cannot execute code; a malformed manifest is rejected.

## CI trust boundary (suppressions)

- [ ] Repository suppressions hide findings but never clear `--fail-on`; the audit still exits 2.
- [ ] `WRASSE_TRUSTED_SUPPRESSIONS` points to an absolute file outside the project; entries there clear the gate.
- [ ] A trusted path inside the project, a relative path, or a symlink is ignored.
- [ ] The trusted file is stored where a PR cannot edit it (CI secret, protected mount, or a separate repository).

## Output and cache boundaries

- [ ] A symlinked `report.html` / `-o` target is refused with exit 3, and the sentinel outside the project is unchanged.
- [ ] Writing a report replaces the file atomically; an existing symlink is not followed.
- [ ] `wrasse cache clear` refuses a symlinked `.wrasse` directory and leaves the external file intact.
- [ ] `wrasse cache stats` reports structure, signature, and version/ruleset separately; an unsigned, oversized or tampered cache is not called reusable.
- [ ] A cached module and a cached function can both be collected (`weakref` + `gc.collect()`).

## Integrations

- [ ] SARIF output validates against the 2.1.0 schema GitHub accepts.
- [ ] `partialFingerprints` keep a finding's identity when it moves lines. Unit tests cover the hash; the GitHub behaviour is verified by the next item.
- [ ] **Real GitHub Code Scanning test.** Upload a finding, then move unrelated code above it and upload again. GitHub must update the same alert instead of closing it and opening a duplicate. This is the only way to confirm GitHub uses `primaryLocationLineHash` as intended.
- [ ] The npm launcher exits 127 with a repair message when the Python package is missing or stale.

## Publish (only after the above)

- [ ] `git tag` and release notes point at the commit that was built.
- [ ] PyPI download hashes match the local artifacts.
- [ ] npm tarball matches the local `npm pack` byte for byte.
