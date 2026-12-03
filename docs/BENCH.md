# Benchmark

`scripts/bench_1k.py` indexes 1,001 synthetic Python files (a fake `pkg` of 1,000 modules with
cross-imports) and exits non-zero past the CI gate.

Gate: under 60 s wall and under 200 MB peak RSS (`ru_maxrss`). CI runs it on every push
(`.github/workflows/ci.yml`, job `bench`).

Reproduce:

```
python3 scripts/bench_1k.py
```

Baseline, committed 2026-12-03 (Arch Linux, Python 3.14.0, standard SQLite build):

| Metric | Value |
| --- | --- |
| Wall time | 0.447 s |
| Peak RSS | 55.9 MB |
| Files indexed | 1,001 |
| Nodes | 6,003 |
| Edges | 8,002 |

If a change pushes these past the gate, fix the indexer before merging; do not raise the gate
without a written reason here.
