#!/usr/bin/env python3
"""Benchmark: `watch` over 1,000 synthetic Python files (the bench_1k.py tree). Linux only.

Measures, for the watch process at the chosen interval: CPU while idle (percent of one core
and milliseconds per poll), RSS (current and peak), and the latency from a file save to the
graph update, read from the store by a second connection. Also times one in-process stat scan.
Budget (VISION.md): under 200 MB RSS; idle CPU under 1% of one core.

Run:  python3 scripts/bench_watch.py [--interval 2] [--idle 60] [--edits 10]
Prints one JSON line.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"
sys.path.insert(0, str(SRC))
sys.path.insert(0, str(HERE))

from bench_1k import FILE_COUNT, generate  # noqa: E402
from phrour_repograph.watch import DEFAULT_INTERVAL, scan_tree  # noqa: E402

TICK = os.sysconf("SC_CLK_TCK")


def cpu_seconds(pid: int) -> float:
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK  # utime + stime


def rss_mb(pid: int) -> tuple[float, float]:
    values = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, rest = line.partition(":")
        if key in ("VmRSS", "VmHWM"):
            values[key] = int(rest.split()[0]) / 1024.0
    return values["VmRSS"], values["VmHWM"]


def wait_for(db: Path, name: str, timeout: float = 30.0) -> float:
    conn = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if conn.execute("SELECT 1 FROM nodes WHERE name = ? LIMIT 1", (name,)).fetchone():
                    return time.monotonic()
            except sqlite3.OperationalError:
                pass
            time.sleep(0.005)
    finally:
        conn.close()
    raise TimeoutError(name)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL)
    parser.add_argument("--debounce", type=float, default=None)
    parser.add_argument("--idle", type=float, default=60.0, help="idle seconds to measure")
    parser.add_argument("--edits", type=int, default=10)
    args = parser.parse_args()

    workspace = Path(tempfile.mkdtemp(prefix="benchwatch-"))
    root = workspace / "bench"
    db = workspace / "bench.db"
    proc = None
    try:
        generate(root)
        scans = []
        for _ in range(20):
            start = time.process_time()
            scan_tree(root)
            scans.append(time.process_time() - start)
        command = [sys.executable, "-m", "phrour_repograph.cli", "--db", str(db), "watch", "--interval", str(args.interval)]
        if args.debounce is not None:
            command += ["--debounce", str(args.debounce)]
        proc = subprocess.Popen(
            [*command, str(root)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            env=dict(os.environ, PYTHONPATH=str(SRC)),
        )
        lines: list[dict] = []
        reader = threading.Thread(target=lambda: [lines.append(json.loads(line)) for line in proc.stdout], daemon=True)
        reader.start()
        deadline = time.monotonic() + 120
        while not lines and time.monotonic() < deadline:
            time.sleep(0.05)
        sync = lines[0]
        time.sleep(args.interval)  # let the first idle tick settle
        cpu0, t0 = cpu_seconds(proc.pid), time.monotonic()
        time.sleep(args.idle)
        cpu1, t1 = cpu_seconds(proc.pid), time.monotonic()
        idle_cpu = cpu1 - cpu0
        polls = (t1 - t0) / args.interval
        latencies = []
        rng = random.Random(7)
        for i in range(args.edits):
            time.sleep(rng.uniform(0, args.interval))
            n = rng.randrange(FILE_COUNT)
            target = root / "pkg" / f"mod_{n:04d}.py"
            name = f"edited_{i}_{n}"
            saved = time.monotonic()
            with target.open("a", encoding="utf-8") as handle:
                handle.write(f"\n\ndef {name}():\n    return {i}\n")
            latencies.append((wait_for(db, name) - saved) * 1000)
        rss, hwm = rss_mb(proc.pid)
        proc.send_signal(signal.SIGINT)
        code = proc.wait(timeout=30)
        changes = [line for line in lines if line["event"] == "change"]
        latencies.sort()
        print(json.dumps({
            "files": FILE_COUNT,
            "interval_s": args.interval,
            "sync_ms": sync["ms"],
            "scan_cpu_ms_median": round(sorted(scans)[len(scans) // 2] * 1000, 2),
            "idle_seconds": round(t1 - t0, 1),
            "idle_cpu_percent_of_core": round(idle_cpu / (t1 - t0) * 100, 3),
            "idle_cpu_ms_per_poll": round(idle_cpu * 1000 / polls, 2),
            "rss_mb": round(rss, 1),
            "peak_rss_mb": round(hwm, 1),
            "latency_ms_median": round(latencies[len(latencies) // 2], 1),
            "latency_ms_max": round(latencies[-1], 1),
            "batch_ms_median": sorted(c["ms"] for c in changes)[len(changes) // 2] if changes else None,
            "batches": len(changes),
            "exit_code": code,
        }, sort_keys=True))
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        shutil.rmtree(workspace, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
