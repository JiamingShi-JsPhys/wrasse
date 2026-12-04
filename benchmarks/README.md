# External benchmark targets

wrasse does not vendor third-party corpora. `external.json` pins MIT-licensed
repositories at exact commits so a benchmark run can be reproduced:

```bash
python scripts/fetch_benchmarks.py --dest /tmp/wrasse-benchmarks
```

What each target can and cannot prove:

| Dataset | License | What it is useful for |
|---|---|---|
| cwe-bench-java | MIT | Java coverage; wrasse's Java support is partial, so no recall claim |
| PrimeVul | MIT | C/C++ reference only; wrasse does not analyse those languages |
| PyGoat | MIT | Python smoke/coverage target; no per-finding labels |
| Juice Shop | MIT | JavaScript line-level smoke and false-positive review |

Excluded on purpose: OWASP Benchmark (GPL-2.0) and Vul4J (GPL-3.0) are
copyleft; SecBench.js declares no license; Juliet/SARD uses NIST terms.

The in-repo corpus under `tests/corpus/` remains the source of truth for
precision and recall: `vulnerable`, `secure`, `adversarial`, `framework` and
`regression`.
