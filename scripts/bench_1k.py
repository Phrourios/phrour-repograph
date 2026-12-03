#!/usr/bin/env python3
"""Benchmark: index 1,000 synthetic Python files, fail past a wall or memory gate.

CI gate (docs/CONTRIBUTING and release.yml): 60 s wall, 200 MB peak RSS.
Run:  python3 scripts/bench_1k.py [--keep]
Prints one JSON line with seconds, peak RSS in MB and node/edge counts.
"""

from __future__ import annotations

import argparse
import json
import resource
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402

FILE_COUNT = 1000
WALL_LIMIT_S = 60.0
RSS_LIMIT_MB = 200.0

MODULE = '''"""Module {n:04d}: a synthetic service layer."""

import json
import os
from pkg.mod_{other:04d} import helper_{other:04d}

VALUE_{n} = {n}


def handler_{n}(payload):
    """Do request work."""
    data = json.loads(payload)
    return helper_{other:04d}(data)


def helper_{n}(data):
    return os.getenv("ENV_{n}", data)


class Service{n}:
    def run(self):
        return handler_{n}("{{}}")
'''


def generate(root: Path) -> None:
    pkg = root / "pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    for n in range(FILE_COUNT):
        text = MODULE.format(n=n, other=(n + 1) % FILE_COUNT)
        (pkg / f"mod_{n:04d}.py").write_text(text, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", action="store_true", help="keep the temp tree for inspection")
    args = parser.parse_args()

    workspace = Path(tempfile.mkdtemp(prefix="bench1k-"))
    root = workspace / "bench"
    try:
        generate(root)
        graph = Graph(workspace / "bench.db")
        start = time.monotonic()
        summary = index_repository(graph, root)
        elapsed = time.monotonic() - start
        peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        stats = graph.stats()
        graph.close()
    finally:
        if not args.keep:
            import shutil

            shutil.rmtree(workspace, ignore_errors=True)

    result = {
        "files": summary.files,
        "indexed": summary.indexed,
        "seconds": round(elapsed, 3),
        "peak_rss_mb": round(peak_mb, 1),
        "nodes": sum(stats["nodes"].values()),
        "edges": sum(stats["edges"].values()),
    }
    print(json.dumps(result, sort_keys=True))
    failed = False
    if elapsed >= WALL_LIMIT_S:
        print(f"FAIL: wall time {elapsed:.1f}s >= {WALL_LIMIT_S}s", file=sys.stderr)
        failed = True
    if peak_mb >= RSS_LIMIT_MB:
        print(f"FAIL: peak RSS {peak_mb:.1f} MB >= {RSS_LIMIT_MB} MB", file=sys.stderr)
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
