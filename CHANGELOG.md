# Changelog

## 1.1.1

Contract, policy and interoperability. No detection changes.

- **Finding Schema v1.** `schemas/finding-v1.json` documents the JSON contract;
  `schema_version`, `ruleset_digest`, `target.tree_digest` and `scan.coverage`
  are now part of every report.
- **Digests bind a result to what produced it.** `ruleset_digest` covers the
  package code; `tree_digest` covers the files read and skipped, independent of
  file order. Both appear in JSON and SARIF.
- **Coverage is explicit.** Each language is reported as `deep`, `partial`,
  `line` or `unsupported` instead of being silently absent.
- **Policy Engine.** `--profile developer|ci|untrusted-submission` and
  `--policy` produce `policy.decision` (`pass`, `review_required`, `block`).
  A repository policy can only tighten the profile. `--require-digest` and
  `--git-commit` bind the decision to a snapshot.
- **External scanner import.** `--external-report` reads Gitleaks, OSV, Semgrep
  SARIF and similar JSON; imported findings keep `source.scanner` and
  `verification: not_verified_by_wrasse` and never masquerade as native results.
- **Declarative rule packs.** `wrasse pack validate|install|list` reads a
  manifest of rule ids and metadata; it cannot execute code.
- **Rule metadata and export.** Every rule carries language, framework, CWE and
  confidence; data-flow rules also name sources, sinks and sanitizers.
  `wrasse rules export --format json` writes the full registry.
- **Benchmark script.** `scripts/benchmark.py` reports corpus precision, recall,
  coverage and median scan time, using the same expected pairs as the tests.
- **Five corpus categories.** `vulnerable`, `secure`, `adversarial`, `framework`
  and `regression`; the regression set pins the false positives fixed in 1.1.0.
- **ClamAV adapter.** `--external-report` also recognises ClamAV JSON
  (`infections`, or a list with `signature`/`virus`).
- **Pinned external targets.** `benchmarks/external.json` names only
  MIT-licensed datasets at exact commits; GPL and unlicensed corpora are listed
  as excluded. Nothing third-party is vendored.
- Test count: 345.

## 1.1.0

Stable release: the beta fixes plus the second static-audit pass.

- **Reports are written atomically and never through a symlink.** HTML, JSON,
  SARIF and text outputs share one writer: a temp file in the destination
  directory plus `os.replace`, with an explicit refusal when the target is a
  symlink or a directory.
- **Cache management has the same boundary as cache loading.** `.wrasse` and
  `cache.json` symlinks are refused by `load`, `clear` and `stats`; `stats`
  enforces the size limit and reports structure, signature and version/ruleset
  separately instead of calling an unsigned file valid.
- **Only an external trusted file can clear the CI gate.** Repository
  suppressions still hide a finding from the report, but `--fail-on` ignores
  them; `WRASSE_TRUSTED_SUPPRESSIONS` must point to a protected file outside the
  project. `approved_by` / `expires` remain metadata, not authentication.
- **The AST cache no longer keeps its own key alive.** Cached values exclude the
  root node, so a REPL or a long-lived API process can release old trees; a
  `weakref` + `gc.collect()` test covers it.
- **Call-graph symbols are scope-aware.** `(path, qualified name)` distinguishes
  methods in different classes; imports resolve in the scope that contains the
  call; an attribute call on an unknown object gets no edge.
- **Terminal warnings sanitise repository-controlled names** and show control
  characters as `[U+XXXX]`.
- **Docs and stats are consistent:** one test count (321), the Roadmap baseline
  matches the implementation, and the release checklist covers the new
  boundaries.

## 1.1.0-beta.2

Fixes from the static audit of 1.1.0-beta. Release blockers first.

- **A cache can no longer hide a finding.** `.wrasse/cache.json` is signed with
  an HMAC key kept outside the project. A repository that ships a cache with
  rewritten findings is rejected and the file is rescanned. Entries are also
  type-checked field by field, and a cache over 8 MB is ignored.
- **An unreadable directory is a hole, not a pass.** `os.walk` errors now mark
  the scan incomplete and name the directory, so the command exits 4.
- **Credentials in comments and docstrings are scanned.** Provider keys, private
  key blocks and high-entropy assignments are checked before comment and
  docstring skipping; code rules still ignore comments.
- **Cross-module name collisions no longer merge functions.** The call graph
  keys symbols by `(path, name)` and resolves a call through its import. An
  ambiguous name — across modules or duplicated in one file — gets no edge, and
  file order no longer changes the result.
- **A broad suppression cannot open the CI gate by itself.** A rule+file entry
  without `approved_by` and an unexpired `expires` is hidden from the report but
  still fails `--fail-on`; precise id/line entries keep working.
- **Bidi and zero-width characters are visible.** Terminal and HTML output show
  them as `[U+XXXX]` instead of deleting or reordering the line.
- **An incomplete scan exits 4 even when it found something.** The exit code now
  reports completeness as the stronger signal.
- SARIF carries `primaryLocationLineHash` alongside the stable finding id, so a
  moved line keeps its identity.
- Three behavior-preserving hot-path changes cut cold scans by 5–17% on three
  real projects: a fast path in `_code_only`, one provider hint check before the
  nine key patterns, and one cached node list per `_taint_of` call. Quick mode,
  focus, language and cached scans were re-checked; findings are identical on
  seven projects. Ledger: [docs/benchmark.md](docs/benchmark.md).

## 1.1.0-beta

Engineering release. The rule set is unchanged; what changes is what can be
proven, what the engine follows, and what a repeated scan costs. Scope and
ordering: [ROADMAP_1.1.0.md](ROADMAP_1.1.0.md).

- **One version string.** `src/wrasse/__init__.py` is the source;
  `pyproject.toml` reads it with `attr`, and a test fails when npm or either
  README drifts. Documented test counts are checked the same way, including
  `CONTRIBUTING.md`, which had been stale since the first release.
- **Masking is tested on every renderer, not just the terminal.** Text, JSON,
  SARIF and HTML are asserted to contain no raw credential, and connection
  strings cover PostgreSQL, Redis, JDBC, Oracle and MongoDB forms.
- **Severity and confidence are now separate fields.** Every rule carries a
  confidence (high / medium / low) and at least one CWE; `wrasse rules show`
  prints them, and JSON and SARIF carry them per finding. A critical rule can
  fire with medium confidence without pretending otherwise.
- **SARIF is usable by code scanning.** Results carry a `partialFingerprints`
  entry built from the stable finding id, `ruleIndex` for each rule, and a
  `fixes` replacement only for `verified` one-line fixes. Templates and manual
  notes never become patches.
- **Data flow follows two function boundaries instead of one.** A request value
  passed through two helpers to an SQL, shell, path, SSRF or XSS sink is now
  reported with the chain in the evidence. Depth is bounded per path; a third
  helper is not followed, and recursive edges are cut.
- **Incremental scan.** Line-level results are cached in `.wrasse/cache.json`
  and reused for files whose content, rule set, config and wrasse version all
  match. Structural rules always run on the full index, so a cache can never
  hide a cross-file finding. A corrupt or mismatched cache is ignored, never
  repaired by guessing. `--no-cache` disables it; `wrasse cache stats | clear`
  manages it.
- **Suppressions need a reason.** `.wrasse/ignore.json` accepts a finding by
  rule and file (or by stable id), but an entry without a non-empty reason is
  dropped. Suppressed findings leave the report, the count goes to stderr and
  to `summary.suppressed` in JSON, and `wrasse suppress add | list | remove`
  writes the file. Nothing disappears without a sentence explaining why.
- **Two confirmed false positives are gone, with regression tests.** A character
  alphabet (`_TOKEN_ALPHABET`) is no longer a hard-coded credential, and
  `path.write_text(content)` is judged by its receiver rather than by the text
  being written; a `slugify()`-derived name is no longer read as an uploaded
  filename.
- **Every `requirements*.txt` in a folder counts**, not just `requirements.txt`
  and `requirements-dev.txt`. A Pillow import declared only in
  `requirements-build.txt` no longer looks undeclared.
- **Scan time on real projects fell by about 3x** (seven local projects, 33–510
  files). Each rule used to walk the same AST independently; the walk is now
  cached per tree, rules that need `log` / `pickle` / `requests` skip files that
  cannot contain them, and literal patterns are compiled once instead of being
  looked up through `re.search(...)` per line. Cold vs cached numbers and the
  finding-by-finding precision review are in [docs/benchmark.md](docs/benchmark.md).
- **A missing dependency names the manifest it is missing from** — the nearest
  `requirements*.txt` / `pyproject.toml`, or `package.json` for a JS import —
  instead of saying "any manifest". The nested requirements that apply to a
  skill are the ones it is judged against.
- **Boundary regressions have tests:** symlinked files are skipped and reported,
  `safe_read` refuses paths outside the project, every finding has a known
  `fix_kind`, and SARIF output is checked for the 2.1.0 shape GitHub accepts.
- `ROADMAP_1.1.0.md` and `docs/release-checklist.md`: the milestones, the file
  each one touches, and the condition that makes it done.

## 1.0.1

Fixes for the install path, not the rules.

- **A stale `wrasse` command no longer hides the real problem.** An editable
  install (`pip install -e`) records a source directory instead of copying the
  code; when that directory moves or is deleted, the `wrasse` script stays on
  PATH and fails with `ModuleNotFoundError`, while `pip install wrasse` still
  reports "already satisfied" because it only compares version numbers. The npm
  launcher now recognises that traceback and prints the uninstall and reinstall
  commands instead of forwarding it.
- **`wrasse doctor` reports where the running copy came from** — the module
  directory, the pip distribution (editable or wheel), and a warning when more
  than one copy is on disk.
- The documented install command is now `pip install wrasse`; `--pre` had
  outlived the beta.

## 1.0.0

First stable release. The rule set, the report formats, the session and the
config file are as described under `1.0.0-beta`; what changed is how the
analysis decides that code is safe.

- **A guard has to dominate the request.** It must run before the sink, cannot
  sit inside a branch some callers never take, and cannot be defeated by the
  exception path: a handler that swallows the rejection, a handler that returns
  the row, or a request in a `finally:` block all mean the guard proved nothing.
- **Escaping is judged where it is bound.** `shlex.quote` and
  `urllib.parse.quote` are not HTML escaping; a rebound `escape`, an imported
  module replaced by another object, and a local `escape = lambda v: v` are not
  the escaper they look like.
- **An ownership check has to refuse on every path that does not own the row** —
  the `else` branch, a nested branch, a loop's `else`, and a context manager
  that swallows exceptions (`suppress` under any import alias, or a local
  `__exit__` / `__aexit__` that can return something truthy).
- **A credential is masked before any renderer sees it**, including the password
  inside a connection string at any length, `?password=` in a query, and
  Oracle's `user/password@host` form.
- **An incomplete scan says so in every output.** A file that is too large,
  unreadable, unstattable, symlinked or unparsable is named and the command
  exits 4; JSON carries `scan.complete`, SARIF sets
  `invocations[].executionSuccessful`, and the HTML page opens with a banner.
- A Java file the parser cannot read is reported instead of skipped, and a
  `.csrf()` / `.disable()` chain split across lines is found.

## 1.0.0-beta

First usable release. No dependencies, no model calls, offline by default.

### Detection

62 rules across two mainlines.

Privacy: hard-coded provider keys, entropy-scored assignments, private key
blocks, secrets in frontend variables, secrets in browser code, sensitive
values in logs, exception text returned to clients, secret fields in response
models, upload paths built from filenames, `.env` readable by an agent.

AI pitfalls: packages that do not exist, pinned versions that do not exist,
typosquatted names, routes with no authentication, queries with no ownership
constraint, request bodies without a schema, debug mode, wildcard CORS with
credentials, unsafe deserialization, SQL built from values, command injection,
SSRF, ownership checked only inside one role branch, credentials that were
deleted but still sit in git history, request data rendered into HTML without
escaping, endpoints on disposable tunnels, machine paths and private addresses
leaked into docs, undeclared imports, and a licence declaration that the LICENSE
file does not support.

Three groups were added later in the same release.

- Input models and passwords: mass assignment through a privileged field on an
  input model, MD5/SHA-1 password hashing, outbound `requests` / `httpx` calls
  with no timeout.
- From the 2026 reports: invisible characters (zero-width, bidi, tag) in agent
  instruction files, reported without echoing the line; request text written
  into a log line with no newline handling (CWE-117); broken ciphers (DES, RC4,
  3DES, ECB, a literal key, Java `Cipher.getInstance`); a dependency whose first
  release is under 90 days old, the one signal slopsquatting leaves before
  install.
- OWASP API gaps: server-side template injection; a request body used directly
  as a Mongo filter; an admin path that requires login but no role; a list
  endpoint with no `limit`; API docs left open on an app that already looks
  shipped; a dependency installed over plain HTTP; a `verify*` function whose
  `except` returns `True`; strong PII (`id_card`, `ssn`, card numbers) on a
  response model.

### Java and Spring

Two line-level Java rules need nothing installed: `Cipher.getInstance` and
`MessageDigest.getInstance`. Three Spring rules need a parser, not a JDK:
`pip install wrasse[java]` adds wildcard `@CrossOrigin`, `.csrf().disable()` and
`permitAll()`. Nothing is compiled or run.

### Precision

Measured on seven real repositories: 191 findings became 54. What changed:

- A logging call has to be a level method. `logger.setup_logging(...)` stopped
  matching as a sink.
- A value counts as request data when it is request-derived, or when the file
  imports a web framework. A CLI's `args` stopped counting.
- Lines inside multi-line strings are skipped, so prompt text and docstrings no
  longer match code rules.
- An import inside `try/except ImportError` counts as an optional dependency.
- `fs/promises` resolves to the Node builtin, and `vscode` / `electron` are
  host-provided.
- Machine paths produce one finding per file instead of one per line.
- `shell=True` fires only when request data reaches the command.
- A monorepo's own workspace packages count as declared.
- A Python import is checked against Python manifests only.
- Placeholder paths such as `/Users/x/` and `/Users/demo/` are ignored.
- A private address counts where it configures a host, and not in a pentest
  example or a help string.
- Build caches (`.cache`, `.turbo`, `.nx`, `.esbuild`) are out of scope.
- A bucket ACL and the Django host-check setting match only when a value is
  assigned, so another scanner's rule table no longer matches them.
- In JavaScript and TypeScript only `eval(` is a sink. `exec(` is an interface
  method and `RegExp.prototype.exec`, so it no longer matches there.

### Green lines carry their kind

Each finding now says whether its green line is a verified replacement (`+`), a
template to adapt (`~`), or a case with no automatic fix (`!`). The kind is in
JSON (`fix.kind`) and SARIF (`properties.fix_kind`), so a CI job can treat a
template differently from a patch.

### Session and configuration

`wrasse` opens a session with a banner, the last scan, and a numbered list.
Typing `/` opens a command menu (`Tab` completes, `↑↓` selects, `Esc` closes,
the list scrolls). `/config` opens an arrow-key panel over four settings:
`lang`, `fail_on`, `mode`, `focus`. Both fall back to plain input when there is
no TTY, so piped use is unchanged.

Settings live in `.wrasse/config.json`, written only by `wrasse config set` and
by `/config`; every command reads it. `--lang` overrides the language for one
run and writes nothing, so you can read someone else's repository in your own
language without leaving a file in it. `.wrasse/last.json` stays out of version
control; `config.json` and `baseline.json` can be committed.

### Reporting

`--diff REF`, `--baseline FILE`, `--sarif FILE`, and a `baseline` command
(`create` / `diff`). Output is text (red/green fix lines, line gutter, context),
JSON, SARIF 2.1.0, or a single-file HTML report, in English or Chinese.

The project model is a Python AST index with symbol and route extraction,
FastAPI `Depends` chains, `APIRouter(prefix=…)` and `include_router(prefix=…)`
resolution, dependency manifests, and agent config discovery.

Commands: `audit`, `preflight`, `review`, `open`, `explain`, `rules`, `config`,
`baseline`, `doctor`. Finding ids are stable across scans; `open 3` works on the
last scan's numbering.

### Privacy and honesty

Offline by default; `--online` is the only way package names leave the machine,
and the run says which ones it checked. Every finding is `confirmed` or
`needs_review`, severity is kept separate from confidence, exit code 4 means the
scan did not finish, and a credential is masked before any renderer sees it.

### Known limits

- Python and FastAPI in depth. Java gets two line rules plus the optional Spring
  parser; other languages are not scanned.
- Authorization is structural. Semantic inference is planned for 1.1.
- No incremental scan.
- `pytest`-style fixtures are not modelled.

### Review rounds

The first external review turned up three things. This round also gave every
green line a kind, so a reader can tell a verified replacement from a template.

- Baseline reads and writes go through the same writer as state and config:
  atomic, and refusing a symlinked `.wrasse/` or a symlinked target. Reading a
  baseline inside the project no longer follows a symlink.
- `.wrasse/last.json` is treated as untrusted input. Every string is cleaned of
  control characters and the entries are validated before `explain`, `review`
  or `baseline diff` prints them.
- An ownership check now needs a comparison, or a query keyword whose value is
  the caller. A row field that merely carries the name `owner_id` is not a
  check: `if order.owner_id:` passes every row and is reported again.

Each finding says whether its green line is a verified replacement (`+`), a
template to adapt (`~`), or a case with no automatic fix (`!`). The kind is in
JSON (`fix.kind`) and SARIF (`properties.fix_kind`). Ten rules produce verified
fixes today; the rest stay templates.

`npm/` holds `wrasse-audit`, a four-file launcher that forwards its arguments to
the installed Python CLI. It contains no scanner.

The second external review found four things. Two could produce a wrong answer;
one could leak what the tool exists to protect.

- A caller-supplied `Evidence` snippet is now masked like the red and green
  lines. It used to reach JSON, SARIF and the state file untouched, so a line
  that matched an authorization rule and carried a key would show that key.
- An ownership guard is checked for direction. `if order.owner_id != user.id:
  return order` used to count as a check; it hands the row to the wrong caller
  and is reported now. A mismatch branch that raises still counts.
- `FastAPI(dependencies=[Depends(...)])` is collected as an app-level
  dependency, so routes on that app are no longer reported as unauthenticated.
- The state file has to be a regular file under 8 MB, and text read from it is
  folded onto one line before it is printed, so a planted `.wrasse/last.json`
  cannot start a forged entry.

The README now shows a rendered finding instead of drawing one in ASCII; a
Chinese copy sits beside it. `REVIEW.md` numbers match the tree again.

The third round read the detectors themselves. Five of them answered wrongly,
each now fixed with a test and a safe twin: `html.unescape` no longer counts as
escaping; an ownership constraint on another table no longer protects the row
being returned; an allowlist that is defined but never used is not a guard; a
query renamed through a local variable is followed to the sink; and a `.wrasse`
that is a file is refused instead of crashing the scan.

The fourth review read the detectors again and found four heuristics passing
themselves off as proof. `shlex.quote` and `urllib.parse.quote` no longer count
as HTML escaping; an f-string whose literal part is only `https://` no longer
counts as a fixed host; an allowlist mentioned in the function is no longer a
guard unless the check compares this URL's host; and an `else: return order` no
longer counts as refusing the request. SQL aliases are followed to a fixed
point instead of two hops, and a router in another file inherits the app-level
dependencies of the `FastAPI()` that mounts it.

The fifth review found the offline promise had a hole behind the prompt. The
interactive `/audit` shortcut inherited a default that let the dependency check
reach PyPI, while the plain `audit` command did not; offline is now the default
of the pipeline itself, and `--online` is the only thing that changes it. The
same round found the 2 MB per-file cap skipping files without saying so: a
skipped file now marks the scan incomplete, is named in the warning, and makes
the command exit 4.

The sixth review asked for proof rather than shape, and found three places where
a shape was enough. A prefix test counted as a host check, although
`https://api.example.com.attacker.example` passes `startswith()`; a bare
`escape()` counted as HTML escaping even when this file defined it; and a nested
`else: if ... else: return order` counted as a refusal. Guards now need a parsed
host or a membership test on the URL, a bare escaper needs an import from an HTML
module (a local definition wins), and nested branches are followed one by one.
A router imported by name (`from ... import router as x`) joins the dependency
graph, and the session now says how many files it did not scan.

The seventh review's four detector reports were already fixed in the build it
read, but one of its counterexamples still slipped through: `else: if not
user.is_admin: return order` counted as an authorised branch because the test
named a role, and a negated role test is the opposite of a guard. Only a
positive role test counts now. It was also right that a file whose size or
contents cannot be read was dropped in silence: a stat or read failure is now
recorded like an oversized file. The corpus numbers in AGENTS.md were two rounds
stale; the suite checks them now, the same way it checks the test count.
