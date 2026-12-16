"""`watch`: keep `graph.db` current while files change, by stat polling.

No inotify and no dependency: each tick walks the tree with `os.scandir` under the same rules
as `index.iter_files` (skip dirs, nested repositories, symlinks, operator ignore rules,
secret-like names) and compares one `lstat` per file: mtime, ctime, size and inode. Nothing is
read or hashed while the tree is quiet.

A change starts a batch. The batch waits until the tree has been quiet for the debounce time
(a `git checkout` lands as one batch), then hands the changed paths to `index_repository`,
which keeps its SHA-256 skip, its per-file replace and its repository-wide passes. A batch
therefore leaves the store as `index` would: `export` matches a fresh `index --force`.

stdout carries one JSON line per batch. Diagnostics go to stderr.
"""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .graph import Graph
from .index import SKIP_DIRS, _secret_like, skip_dir, canonical_path, index_repository, repo_name
from .storelock import LockTimeout, writer_lock
from .trust import TrustConfig

# Measured on a 12-core workstation, 2026-12-12 (scripts/bench_watch.py, CHANGELOG): one idle tick over
# 1,000 Python files costs 5.7 ms of CPU, so 2 s keeps an idle watch at 0.28% of one core,
# with room under the 1% budget on a slower machine.
DEFAULT_INTERVAL = 2.0
DEFAULT_DEBOUNCE = 0.3
# A burst that never goes quiet (a long build writing files) still lands this often.
MAX_BATCH_WAIT = 10.0
LOCKED_RETRY_SECONDS = 0.5


class _Stop(Exception):
    """Raised by the signal handler to end a sleep; never raised inside a batch."""


def scan_tree(root: Path, ignore=None, cache: dict | None = None) -> dict[str, tuple[Path, tuple[int, int, int, int]]]:
    """Raw relative path -> (path, stat key) for every file `index` would consider.

    Same order and same rules as `index.iter_files`, plus the secret-name skip. One `lstat`
    per file; directory entry types come from `scandir` without a syscall.
    """
    cache = {} if cache is None else cache
    out: dict[str, tuple[Path, tuple[int, int, int, int]]] = {}
    stack: list[tuple[str, str]] = [("", str(root))]
    while stack:
        prefix, current = stack.pop()
        try:
            with os.scandir(current) as handle:
                entries = sorted(handle, key=lambda entry: entry.name)
        except OSError:
            continue
        dirs: list[os.DirEntry] = []
        for entry in entries:
            try:
                is_dir = entry.is_dir()
            except OSError:
                is_dir = False
            if is_dir:
                dirs.append(entry)
                continue
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            relative = prefix + entry.name
            if ignore is not None and _ignored(ignore, cache, "f", relative):
                continue
            path = Path(entry.path)
            if _secret_like(path):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            out[relative] = (path, (info.st_mtime_ns, info.st_ctime_ns, info.st_size, info.st_ino))
        kept: list[tuple[str, str]] = []
        for entry in dirs:
            if skip_dir(entry.path) or entry.is_symlink():
                continue
            if os.path.exists(os.path.join(entry.path, ".git")):
                continue
            relative = prefix + entry.name
            if ignore is not None and _ignored(ignore, cache, "d", relative):
                continue
            kept.append((relative + "/", entry.path))
        stack.extend(reversed(kept))
    return out


def _ignored(ignore, cache: dict, kind: str, relative: str) -> bool:
    key = (kind, relative)
    hit = cache.get(key)
    if hit is None:
        test = ignore.matches if kind == "f" else ignore.prunes
        hit = test(relative) or test(canonical_path(relative))
        cache[key] = hit
    return hit


class RepoWatch:
    """One working tree: its repository key, its last stat snapshot."""

    def __init__(self, root: Path, *, trust: TrustConfig, trust_origin: bool = True):
        self.root = root.resolve()
        self.trust = trust
        self.trust_origin = trust_origin
        self.repo = repo_name(self.root, trust_origin=trust_origin, trust=trust)
        self.ignore = trust.ignore_set()
        self._cache: dict = {}
        self.state: dict[str, tuple[Path, tuple[int, int, int, int]]] = {}

    def scan(self) -> None:
        self.state = scan_tree(self.root, self.ignore, self._cache)

    def diff(self) -> set[str]:
        """Rescan; return the canonical paths added, changed or removed since the last scan."""
        before = self.state
        self.scan()
        after = self.state
        changed = {rel for rel, (_, key) in after.items() if before.get(rel, (None, None))[1] != key}
        changed |= before.keys() - after.keys()
        return {canonical_path(rel) for rel in changed}

    def files(self) -> list[Path]:
        return [path for path, _ in self.state.values()]


def _fingerprint(graph: Graph) -> tuple[set, set]:
    nodes = {row[0] for row in graph.conn.execute("SELECT key FROM nodes")}
    edges = {tuple(row) for row in graph.conn.execute("SELECT src, dst, kind, path FROM edges")}
    return nodes, edges


def _stamp() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Watcher:
    def __init__(
        self,
        db: str,
        paths: list[Path],
        *,
        trust: TrustConfig,
        workspace: bool = False,
        interval: float = DEFAULT_INTERVAL,
        debounce: float = DEFAULT_DEBOUNCE,
        out=None,
        err=None,
    ):
        self.db = db
        self.paths = [Path(p).resolve() for p in paths]
        self.trust = trust
        self.workspace = workspace
        self.interval = interval
        self.debounce = debounce
        self.out = out or sys.stdout
        self.err = err or sys.stderr
        self.targets: dict[Path, RepoWatch] = {}
        self.stopping = False
        self.busy = False
        self.graph: Graph | None = None

    # -- discovery -------------------------------------------------------------------------

    def _wanted(self) -> list[tuple[Path, bool]]:
        """(root, trust_origin) for every tree, by the rules of `index` and `index --workspace`."""
        wanted: list[tuple[Path, bool]] = []
        for root in self.paths:
            if not self.workspace:
                wanted.append((root, True))
                continue
            if (root / ".git").exists():
                wanted.append((root, True))
            try:
                children = sorted(root.iterdir())
            except OSError:
                continue
            for child in children:
                if child.is_dir() and (child / ".git").exists() and child.name not in SKIP_DIRS:
                    wanted.append((child.resolve(), False))
        return wanted

    def _refresh_targets(self) -> list[RepoWatch]:
        """Add trees that appeared (a new clone in a workspace); drop trees that went away."""
        wanted = dict(self._wanted())
        for root in list(self.targets):
            if root not in wanted:
                del self.targets[root]
        new = []
        for root, trust_origin in wanted.items():
            if root not in self.targets:
                target = RepoWatch(root, trust=self.trust, trust_origin=trust_origin)
                self.targets[root] = target
                new.append(target)
        return new

    # -- batches ---------------------------------------------------------------------------

    def _open(self) -> Graph:
        if self.graph is None:
            self.graph = Graph(self.db)
        return self.graph

    def batch(self, target: RepoWatch, only: set[str] | None) -> dict | None:
        """Index one tree under the writer lock. `only` None is a full hash sync."""

        def waiting() -> None:
            print(f"phrour-repograph: watch: another writer holds {self.db}; waiting", file=self.err, flush=True)

        while True:
            try:
                with writer_lock(self.db, on_wait=waiting, stop=lambda: self.stopping):
                    started = time.perf_counter()
                    graph = self._open()
                    nodes_before, edges_before = _fingerprint(graph)
                    records_before = set(graph.index_records(target.repo))
                    summary = index_repository(
                        graph,
                        target.root,
                        repo=target.repo,
                        trust=self.trust,
                        files=target.files(),
                        only=only,
                    )
                    nodes_after, edges_after = _fingerprint(graph)
                    records_after = set(graph.index_records(target.repo))
                    elapsed = (time.perf_counter() - started) * 1000
            except LockTimeout:
                return None
            except sqlite3.OperationalError as exc:
                # A writer that does not take the lock file (an older build) can still hold
                # SQLite's lock past busy_timeout. Every step is idempotent: try again.
                print(f"phrour-repograph: watch: {exc}; retrying", file=self.err, flush=True)
                if self.stopping:
                    return None
                time.sleep(LOCKED_RETRY_SECONDS)
                continue
            break
        added = records_after - records_before
        removed = records_before - records_after
        record = {
            "event": "sync" if only is None else "change",
            "time": _stamp(),
            "repo": target.repo,
            "files": len(only) if only is not None else summary.indexed + len(removed),
            "files_added": len(added),
            "files_changed": summary.indexed - len(added),
            "files_removed": len(removed),
            "indexed": summary.indexed,
            "failed": summary.failed,
            "nodes_added": len(nodes_after - nodes_before),
            "nodes_removed": len(nodes_before - nodes_after),
            "edges_added": len(edges_after - edges_before),
            "edges_removed": len(edges_before - edges_after),
            "ms": round(elapsed, 1),
        }
        print(json.dumps(record, sort_keys=True), file=self.out, flush=True)
        for line in summary.errors:
            print(f"phrour-repograph: watch: {target.repo}: {line}", file=self.err, flush=True)
        if summary.warning:
            print(f"warning: {summary.warning}", file=self.err, flush=True)
        return record

    def _guarded(self, fn, *args):
        self.busy = True
        try:
            return fn(*args)
        finally:
            self.busy = False

    def _sync(self, targets: list[RepoWatch]) -> list[dict]:
        records = []
        for target in targets:
            if self.stopping:
                break
            target.scan()
            record = self._guarded(self.batch, target, None)
            if record:
                records.append(record)
        return records

    def _changes(self) -> dict[Path, set[str]]:
        found = {}
        for root, target in list(self.targets.items()):
            changed = target.diff()
            if changed:
                found[root] = changed
        return found

    def _flush(self, pending: dict[Path, set[str]]) -> list[dict]:
        records = []
        for root, only in sorted(pending.items()):
            target = self.targets.get(root)
            if target is not None and not self.stopping:
                record = self._guarded(self.batch, target, only)
                if record:
                    records.append(record)
        return records

    def start(self) -> list[dict]:
        """Find the trees and sync each one against the store (a full hash pass)."""
        return self._sync(self._refresh_targets())

    def poll(self) -> list[dict]:
        """One tick with no debounce: rescan every tree and index what changed."""
        records = self._sync(self._refresh_targets())
        return records + self._flush(self._changes())

    def close(self) -> None:
        if self.graph is not None:
            self.graph.close()
            self.graph = None

    # -- loop ------------------------------------------------------------------------------

    def run(self, once: bool = False) -> int:
        try:
            self.start()
            if once or self.stopping:
                return 0
            pending: dict[Path, set[str]] = {}
            first = last = 0.0
            while not self.stopping:
                pause = self.interval if not pending else max(0.02, min(self.interval, self.debounce / 2))
                self._sleep(pause)
                if self.stopping:
                    break
                self._sync(self._refresh_targets())
                now = time.monotonic()
                for root, changed in self._changes().items():
                    if not pending:
                        first = now
                    pending.setdefault(root, set()).update(changed)
                    last = now
                if pending and (now - last >= self.debounce or now - first >= MAX_BATCH_WAIT):
                    self._flush(pending)
                    pending = {}
            return 0
        except _Stop:
            return 0
        finally:
            self.close()

    def _sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def request_stop(self) -> None:
        """Signal path: stop now when idle, or after the running batch commits."""
        self.stopping = True
        if not self.busy:
            raise _Stop()


def run_watch(
    db: str,
    paths: list[str],
    *,
    trust: TrustConfig,
    workspace: bool = False,
    interval: float = DEFAULT_INTERVAL,
    debounce: float = DEFAULT_DEBOUNCE,
    once: bool = False,
) -> int:
    for item in paths:
        if not Path(item).is_dir():
            print(f"phrour-repograph: not a directory: {item}", file=sys.stderr)
            return 2
    watcher = Watcher(db, [Path(p) for p in paths], trust=trust, workspace=workspace, interval=interval, debounce=debounce)

    def handler(_signum, _frame) -> None:
        watcher.request_stop()

    previous = {}
    for name in ("SIGINT", "SIGTERM"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            previous[signum] = signal.signal(signum, handler)
        except ValueError:  # not the main thread: the caller owns signals
            pass
    try:
        return watcher.run(once=once)
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)
