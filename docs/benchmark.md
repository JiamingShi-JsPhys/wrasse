# Local benchmark (2026-12)

This is a regression baseline, not a contest with Semgrep. One run per project,
after the OS file cache had been warmed, on this machine:

- Windows 11, Python 3.12
- `wrasse audit <path> --offline --no-state --format json`
- 1.1.0 working tree, before and after the precision/performance changes

Project names are withheld; the file counts are enough to reproduce the shape.
These are single runs, not a public performance claim: use them as a regression
baseline on this machine.

## Scan time

| Project | files | before | after | speedup |
|---|---:|---:|---:|---:|
| Python A | 369 | 17.0 s | 5.0 s | 3.4× |
| Python B | 510 | 22.5 s | 6.7 s | 3.4× |
| Python C | 435 | 32.5 s | 9.5 s | 3.4× |
| Python D | 33 | 1.5 s | 0.5 s | 2.7× |
| Python E | 59 | 3.2 s | 1.0 s | 3.1× |
| wrasse itself | 44 | 5.1 s | 1.6 s | 3.2× |
| JS project | 149 | 2.8 s | 2.4 s | 1.2× |

The JavaScript-heavy project gained little at first: its time is line-level
matching, not the Python AST passes. Precompiling the literal patterns that ran
through `re.search(...)` per line moved it from 1.0× to 1.2×; what remains is the
matching itself.

## Cached scan

Same tree, second run, cache enabled (`.wrasse/cache.json`). Only the per-file
L1 pass is reused; structural rules always re-run on the full index.

| Project | mode | cold | warm | speedup |
|---|---|---|---:|---:|
| Python B (copy) | standard | 7.47 s | 4.55 s | 1.6× |
| Python B (copy) | quick | 2.85 s | 0.49 s | 5.8× |
| wrasse | standard | 1.78 s | 1.37 s | 1.3× |
| wrasse | quick | 0.77 s | 0.29 s | 2.6× |

Findings were identical between cold and warm runs (11/11 and 0/0).

## 1.1.0 hot-path pass (ECC benchmark loop)

Metric: median wall time of five interleaved cold scans per project
(`--offline --no-state --format json`). Hard constraints: the 345-test suite,
identical findings on seven real projects, secure corpus at zero, playground at
13. Baseline and candidate were measured alternately from two source trees to
cancel machine drift.

| Variant | Hypothesis | Decision |
|---|---|---|
| `_code_only` fast path | a line with no quote, backtick or slash needs no substitutions | kept |
| provider precheck | one hint regex before nine provider patterns | kept |
| `_taint_of` node list | one cached node list per call instead of one lookup per pass | kept |
| skip Python tokenizer on JS | no gain outside noise | rejected |

| Project | baseline | candidate | delta |
|---|---:|---:|---:|
| Python C | 6.912 s | 6.549 s | +5.2% |
| Python B | 4.414 s | 4.003 s | +9.3% |
| JS project | 1.400 s | 1.160 s | +17.2% |

Acceptance run after the change:

- seven projects, standard mode: findings hash identical (5, 11, 0, 0, 1, 0, 4);
- seven projects, `--mode quick`: identical;
- `--focus privacy`, `--focus ai`, `--lang zh`: identical on the two projects
  that produce findings;
- cold scan without cache, cold scan with cache, warm scan: identical (11/11/11).

Limits: one Windows machine, OS file cache warm, Python 3.12 only. No memory or
p95 measurement. Python 3.11/3.13 are covered by the CI matrix, not by this run;
the local 3.14 install is broken and could not be used.

External MIT-licensed targets and the datasets deliberately excluded on licence
grounds are listed in [benchmarks/README.md](../benchmarks/README.md). Nothing
third-party is vendored.

## Precision

24 findings before, 21 after. The confirmed findings that were wrong are fixed
and have regression tests:

| Project | Finding | Verdict | Fix |
|---|---|---|---|
| Python D | `secret/assignment-entropy` on `_TOKEN_ALPHABET` | false positive | a character set is not a credential: name suffix and all-unique-character check |
| Python B | `upload/path-from-filename` on `md.write_text(...)` | false positive | the receiver is the path, the first argument is the content; `slugify()`-derived names are not attacker text |
| Python C | `deps/undeclared-import` on `PIL` | false positive | every `requirements*.txt` in a folder counts, including `requirements-build.txt` |

The remaining 21:

- **19 `deps/undeclared-import`** (`needs_review`). Each was checked against the
  nearest manifest: nine Python packages and four framework-injected client
  packages really are absent from the declare file that applies to them. The
  four client packages are supplied by their host at runtime rather than through
  npm — the rule is right to say they are not declared, and `needs_review` is the
  right severity.
- **2 `log/sensitive-field`** (`needs_review`). A CLI prints a freshly issued
  approval token to stdout on purpose. That is a real exposure to CI logs, so the
  finding stays; it is not counted by `--fail-on`.

No confirmed finding survived as a false positive in these seven projects.
`tests/corpus/secure` stays at zero, and `examples/playground` still reports 13.
