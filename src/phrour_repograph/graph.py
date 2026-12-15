"""SQLite graph store. One file, no server, deterministic queries.

Hardening rules this module enforces:

- Core tables are `STRICT` and the file carries `PRAGMA user_version`, mapped 1:1 to
  `ONTOLOGY_VERSION`. A store written by a newer or older tool is refused with rebuild
  instructions instead of being silently upgraded or half-read.
- A database opened as untrusted (exported files, anything not written by this process) goes
  through `Graph.open_readonly`: read-only URI, `query_only`, and every object in
  `sqlite_master` must match the allowlist. Triggers, views and unknown tables fail closed.
- WAL is used on local filesystems and dropped to `DELETE` on network mounts, where WAL's
  shared memory is unsafe. `VACUUM INTO` writes portable single-file copies.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Iterable

from .private import private_store
from . import __version__
from .model import ONTOLOGY_VERSION, Edge, Node

# PRAGMA user_version tracks the ontology: "0.1" -> 1, "0.2" -> 2, and a storage
# revision inside one ontology minor gets its own number.
# 2: ontology 0.2 (endpoint, middleware, handles, sits_before, routes_to) plus repository
#    identity by origin slug.
# 3: edges are keyed by their creating file (PRIMARY KEY src,dst,kind,path): two
#    manifests declaring the same service keep separate edge rows, so re-indexing
#    or removing one file cannot delete the other's edge. path is NOT NULL ('' for
#    repo-wide inferences). Stores from schema 2 or older are refused with the
#    rebuild hint: `repograph index` rebuilds the store.
#    Ontology 0.3 (2026-12-12) adds the `runs` edge kind only. Tables and keys do not
#    change, so it keeps schema 3 and a 0.2 store opens without a rebuild.
CURRENT_SCHEMA_VERSION = 3

_REBUILD_HINT = "this index is disposable; delete the file and run: phrour-repograph index ."


class StoreVersionError(RuntimeError):
    """The store was written by another tool version. Refused, never auto-migrated."""


class UncheckpointedStore(RuntimeError):
    """A read-only folder holds a store whose sidecar (WAL or journal) cannot be applied."""


class UntrustedDatabaseError(ValueError):
    """A database opened for reading holds objects outside the schema allowlist."""


SCHEMA_CORE = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS nodes (
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    path TEXT,
    line INTEGER,
    attrs TEXT NOT NULL DEFAULT '{}'
) STRICT;
CREATE TABLE IF NOT EXISTS edges (
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    kind TEXT NOT NULL,
    provenance TEXT NOT NULL,
    confidence REAL NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    line INTEGER,
    attrs TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (src, dst, kind, path)
) STRICT;
CREATE TABLE IF NOT EXISTS files (
    repo TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    indexer TEXT NOT NULL,
    indexed_at TEXT NOT NULL,
    PRIMARY KEY (repo, path)
) STRICT;
CREATE INDEX IF NOT EXISTS nodes_kind ON nodes(kind);
CREATE INDEX IF NOT EXISTS nodes_path ON nodes(repo, path);
CREATE INDEX IF NOT EXISTS edges_src ON edges(src);
CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst);
"""

SCHEMA_FTS = """
CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
    name, path, attrs,
    content='nodes', content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);
CREATE TRIGGER IF NOT EXISTS nodes_fts_ai AFTER INSERT ON nodes BEGIN
    INSERT INTO nodes_fts(rowid, name, path, attrs)
    VALUES (new.rowid, new.name, new.path, new.attrs);
END;
CREATE TRIGGER IF NOT EXISTS nodes_fts_ad AFTER DELETE ON nodes BEGIN
    INSERT INTO nodes_fts(nodes_fts, rowid, name, path, attrs)
    VALUES ('delete', old.rowid, old.name, old.path, old.attrs);
END;
CREATE TRIGGER IF NOT EXISTS nodes_fts_au AFTER UPDATE ON nodes BEGIN
    INSERT INTO nodes_fts(nodes_fts, rowid, name, path, attrs)
    VALUES ('delete', old.rowid, old.name, old.path, old.attrs);
    INSERT INTO nodes_fts(rowid, name, path, attrs)
    VALUES (new.rowid, new.name, new.path, new.attrs);
END;
"""

# sqlite_master objects a legitimate store may contain. Anything else is hostile or foreign.
_ALLOWED_TABLES = {"meta", "nodes", "edges", "files", "nodes_fts"}
_ALLOWED_TABLE_PREFIXES = ("nodes_fts_",)  # FTS5 shadow tables: _config, _data, _docsize, _idx
_ALLOWED_TRIGGERS = {"nodes_fts_ai", "nodes_fts_ad", "nodes_fts_au"}
_ALLOWED_INDEXES_PREFIXES = ("sqlite_autoindex_",)
_ALLOWED_INDEXES = {"nodes_kind", "nodes_path", "edges_src", "edges_dst"}

_NETWORK_FS_TYPES = {
    "nfs", "nfs4", "cifs", "smb", "smb2", "smb3", "smbfs", "fuse.smbfs", "afpfs",
    "glusterfs", "sshfs", "9p", "vboxsf", "ncpfs", "afs", "ceph", "lustre",
}

_DRIVE_REMOTE = 4  # Win32 GetDriveTypeW DRIVE_REMOTE (winbase.h); 3 is DRIVE_FIXED, a local disk.


def _network_fs_linux(resolved: str) -> bool:
    """Linux: longest-matching mount point in /proc/mounts, type in _NETWORK_FS_TYPES."""
    best_mount = ""
    best_type = ""
    try:
        with open("/proc/mounts", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mount, fstype = parts[1], parts[2]
                if resolved == mount or resolved.startswith(mount.rstrip("/") + "/"):
                    if len(mount) > len(best_mount):
                        best_mount, best_type = mount, fstype
    except OSError:
        return False
    return best_type in _NETWORK_FS_TYPES


def _win_get_drive_type(drive_root: str) -> int:
    """Win32 GetDriveTypeW for a drive root such as `V:\\`. Seam for tests."""
    import ctypes

    return int(ctypes.windll.kernel32.GetDriveTypeW(drive_root))


_WIN_ROOT_RE = re.compile(r"^(?:([A-Za-z]:)|\\\\[^\\]+\\[^\\]+)")


def _network_fs_windows(path: Path) -> bool:
    """Windows: a mapped drive or UNC share (GetDriveTypeW == DRIVE_REMOTE) is a network mount."""
    text = str(path)
    match = _WIN_ROOT_RE.match(text)
    if not match:
        return False
    root = match.group(1) + "\\" if match.group(1) else text[: match.end()] + "\\"
    try:
        return _win_get_drive_type(root) == _DRIVE_REMOTE
    except Exception:
        return False


def _darwin_mount_lines() -> list[str]:
    """Output lines of `mount`. Seam for tests."""
    import subprocess

    try:
        done = subprocess.run(["mount"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return done.stdout.splitlines() if done.returncode == 0 else []


_MOUNT_LINE_RE = re.compile(r" on (\S+) \(([^,()]+)")


def _network_fs_darwin(resolved: str) -> bool:
    """macOS: `mount` prints `server:/x on /Volumes/x (nfs, ...)`; check the mount type."""
    best_mount = ""
    best_type = ""
    for line in _darwin_mount_lines():
        match = _MOUNT_LINE_RE.search(line)
        if not match:
            continue
        mount, fstype = match.group(1), match.group(2)
        if resolved == mount or resolved.startswith(mount.rstrip("/") + "/"):
            if len(mount) > len(best_mount):
                best_mount, best_type = mount, fstype
    return best_type in _NETWORK_FS_TYPES


def _is_network_fs(path: Path) -> bool:
    """True when `path` lives on a known network filesystem on this OS (else False)."""
    try:
        resolved = str(path.resolve())
    except OSError:
        return False
    if sys.platform.startswith("linux"):
        return _network_fs_linux(resolved)
    if os.name == "nt":
        return _network_fs_windows(path)
    if sys.platform == "darwin":
        return _network_fs_darwin(resolved)
    return False


def _journal_mode(path: Path) -> str:
    return "DELETE" if _is_network_fs(path) else "WAL"


def _has_fts5() -> bool:
    probe = sqlite3.connect(":memory:")
    try:
        probe.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        probe.close()


def pending_sidecars(path: str | Path) -> dict[str, int]:
    """Bytes held by a `-wal` or `-journal` next to `path`; empty when none holds data."""
    target = Path(path)
    out: dict[str, int] = {}
    for suffix in ("-wal", "-journal"):
        side = target.with_name(target.name + suffix)
        try:
            size = side.stat().st_size
        except OSError:
            size = 0
        if size:
            out[suffix] = size
    return out


def _sidecar_refusal(target: Path, suffix: str, size: int) -> Exception:
    side = target.with_name(target.name + suffix)
    return UncheckpointedStore(
        f"{target} has a {suffix} file with {size} bytes that this read cannot apply; "
        f"copy {target.name} and {side.name} into a writable folder and open the copy"
    )


def _check_user_version(conn: sqlite3.Connection) -> None:
    stored = conn.execute("PRAGMA user_version").fetchone()[0]
    legacy = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='edges'").fetchone()
    if stored == CURRENT_SCHEMA_VERSION:
        return
    if stored > CURRENT_SCHEMA_VERSION:
        raise StoreVersionError(
            f"graph store was written by a newer tool (schema version {stored}, "
            f"this tool knows {CURRENT_SCHEMA_VERSION}). {_REBUILD_HINT}"
        )
    if stored > 0:
        raise StoreVersionError(
            f"graph store was written by an older tool (schema version {stored}, "
            f"this tool needs {CURRENT_SCHEMA_VERSION}). {_REBUILD_HINT}"
        )
    if legacy:
        raise StoreVersionError(
            f"graph store has an unversioned pre-0.1 schema. {_REBUILD_HINT}"
        )


class Graph:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        private_store(self.path)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(f"PRAGMA journal_mode={_journal_mode(self.path)}")
        self.conn.execute("PRAGMA busy_timeout=5000")
        _check_user_version(self.conn)
        self.conn.executescript(SCHEMA_CORE)
        self.fts_enabled = _has_fts5()
        if self.fts_enabled:
            self.conn.executescript(SCHEMA_FTS)
        self.conn.execute("PRAGMA user_version = %d" % CURRENT_SCHEMA_VERSION)
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('ontology', ?)", (ONTOLOGY_VERSION,)
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('tool_version', ?)", (__version__,)
        )
        self.conn.commit()

    @classmethod
    def open_readonly(
        cls, path: str | Path, *, verify: bool = True, immutable: bool | None = None
    ) -> "Graph":
        """Open an untrusted store: read-only, query-only, schema allowlist checked.

        Use this for any database file the user did not just index in this same command:
        exports, downloads, another machine's file.

        `immutable=True` opens the main file only and creates no `-shm` or `-wal` sidecar,
        so the folder keeps its file list and mtimes. It ignores any sidecar content: the
        caller must first prove that no `-wal` or `-journal` holds data. `None` (default)
        keeps the older behaviour and picks immutable automatically on a read-only folder.
        """
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(f"no such database: {target}")
        graph = cls.__new__(cls)
        graph.path = target
        # WAL needs a -shm file next to the store. On a read-only folder SQLite cannot create it,
        # so open immutable. That is only safe when no sidecar holds data: immutable ignores the
        # WAL, which would silently show stale rows or "no such table".
        query = "?mode=ro"
        if immutable is True:
            # immutable ignores sidecars; refuse rather than show stale rows to a caller
            # that forgot the check.
            pending = pending_sidecars(target)
            if pending:
                suffix, size = next(iter(pending.items()))
                raise _sidecar_refusal(target, suffix, size)
            query = "?mode=ro&immutable=1"
        elif immutable is None and not os.access(target.parent, os.W_OK):
            pending = pending_sidecars(target)
            if pending:
                suffix, size = next(iter(pending.items()))
                raise _sidecar_refusal(target, suffix, size)
            query = "?mode=ro&immutable=1"
        private_store(target)
        graph.conn = sqlite3.connect(target.resolve().as_uri() + query, uri=True)
        graph.conn.row_factory = sqlite3.Row
        graph.conn.execute("PRAGMA query_only = ON")
        graph.conn.execute("PRAGMA busy_timeout=5000")
        _check_user_version(graph.conn)
        names = {
            (row["type"], row["name"])
            for row in graph.conn.execute(
                "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
            )
        }
        if verify:
            _verify_objects(graph.conn, target)
        graph.fts_enabled = any(name == "nodes_fts" for _, name in names)
        return graph

    def meta_value(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def repo_roots(self, repo: str) -> list[str]:
        """Working-tree paths this repository key has been indexed from, in first-seen order."""
        raw = self.meta_value(f"repo_roots:{repo}")
        if not raw:
            return []
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return []
        return [str(item) for item in value] if isinstance(value, list) else []

    def add_repo_root(self, repo: str, root: str) -> None:
        roots = self.repo_roots(repo)
        if root not in roots:
            roots.append(root)
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
                (f"repo_roots:{repo}", json.dumps(roots)),
            )

    def close(self) -> None:
        self.conn.close()

    # -- writes -----------------------------------------------------------------

    def upsert_node(self, node: Node) -> None:
        # A node that names the file defining it (has a path) beats a shared stub that
        # only references the key, whatever order the files index in. Without this a
        # manifest stub (source "referenced") could overwrite the compose or Kubernetes
        # service node that carries the real attrs.
        self.conn.execute(
            "INSERT INTO nodes(key, kind, name, repo, path, line, attrs) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET kind=excluded.kind, name=excluded.name, "
            "repo=excluded.repo, path=excluded.path, line=excluded.line, attrs=excluded.attrs "
            "WHERE nodes.path IS NULL OR excluded.path IS NOT NULL",
            (
                node.key,
                node.kind,
                node.name,
                node.repo,
                node.path,
                node.line,
                json.dumps(node.attrs, sort_keys=True),
            ),
        )

    def upsert_edge(self, edge: Edge) -> None:
        self.conn.execute(
            "INSERT INTO edges(src, dst, kind, provenance, confidence, path, line, attrs) "
            "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(src, dst, kind, path) DO UPDATE SET "
            "provenance=excluded.provenance, confidence=excluded.confidence, "
            "line=excluded.line, attrs=excluded.attrs",
            (
                edge.src,
                edge.dst,
                edge.kind,
                edge.provenance,
                edge.confidence,
                edge.path or "",
                edge.line,
                json.dumps(edge.attrs, sort_keys=True),
            ),
        )

    def replace_file(
        self,
        repo: str,
        path: str,
        sha256: str,
        size: int,
        indexer: str,
        nodes: Iterable[Node],
        edges: Iterable[Edge],
        now: str,
    ) -> None:
        """Replace everything one file contributed, in one transaction.

        Edges are deleted by their source key, never by their path alone: a path such as
        `tests/test_cli.py` exists in many repositories, and a path-wide delete would wipe the
        edges of every other repository that uses the same relative path.
        """
        with self.conn:
            own = self._contributed_keys(repo, path)
            if own:
                placeholders = ",".join("?" for _ in own)
                # Delete only the edges this file created. A service key can be
                # declared by two manifests (compose plus its override), and both
                # write through the same node: deleting every edge the key owns
                # would silently erase the other manifest's `exposes` ports.
                self.conn.execute(
                    f"DELETE FROM edges WHERE src IN ({placeholders}) AND path = ?",
                    (*own, path),
                )
            self._delete_own_nodes(repo, path)
            for node in nodes:
                self.upsert_node(node)
            for edge in edges:
                self.upsert_edge(edge)
            self.conn.execute(
                "INSERT INTO files(repo, path, sha256, size, indexer, indexed_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(repo, path) DO UPDATE SET sha256=excluded.sha256, "
                "size=excluded.size, indexer=excluded.indexer, indexed_at=excluded.indexed_at",
                (repo, path, sha256, size, indexer, now),
            )

    def remove_file(self, repo: str, path: str) -> None:
        with self.conn:
            own = self._contributed_keys(repo, path)
            if own:
                placeholders = ",".join("?" for _ in own)
                self.conn.execute(
                    f"DELETE FROM edges WHERE src IN ({placeholders}) AND path = ?",
                    (*own, path),
                )
            self.conn.execute("DELETE FROM files WHERE repo=? AND path=?", (repo, path))
            self._delete_own_nodes(repo, path)

    def _contributed_keys(self, repo: str, path: str) -> list[str]:
        """Keys this file's reindex owns the cleanup of: nodes it carries the path of,
        plus anything it declares - a shared manifest node may have lost its path
        column to another declaring file while both still contribute edges."""
        rows = self.conn.execute(
            "SELECT key FROM nodes WHERE repo=? AND path=?"
            " UNION SELECT e.dst FROM edges e WHERE e.kind='defines' AND e.path=?"
            "   AND e.dst IN (SELECT key FROM nodes WHERE repo=?)",
            (repo, path, path, repo),
        )
        return [row[0] for row in rows]

    def _delete_own_nodes(self, repo: str, path: str) -> None:
        """Drop the nodes this file owned, unless another file still needs them.

        A node records one owning path, but edges are per creating file: while any
        *other* file declares the key - or merely targets it with `routes_to` or
        `depends_on` - deleting the node would strand that file's live edge in the
        next prune. Survivors re-point to a declaring file that still exists.
        """
        self.conn.execute(
            "DELETE FROM nodes WHERE repo=? AND path=? AND NOT EXISTS ("
            "  SELECT 1 FROM edges e WHERE e.dst = nodes.key"
            "    AND e.path <> '' AND e.path IS NOT ?"
            ")",
            (repo, path, path),
        )
        # Survivors must not cite the file that just went away: report the node from
        # a file that still declares it, and fall back to a path-less stub - the same
        # shape a fresh index gives a referenced-but-undefined service.
        self.conn.execute(
            "UPDATE nodes SET (path, line) = ("
            "  SELECT e2.path, e2.line FROM edges e2"
            "   WHERE e2.dst = nodes.key AND e2.kind = 'defines' AND e2.path <> ''"
            "   ORDER BY e2.path LIMIT 1"
            ") WHERE repo = ? AND path = ?"
            "  AND EXISTS (SELECT 1 FROM edges e2 WHERE e2.dst = nodes.key"
            "              AND e2.kind = 'defines' AND e2.path <> '')",
            (repo, path),
        )
        self.conn.execute(
            "UPDATE nodes SET path = '', line = NULL, "
            "  attrs = json_set(attrs, '$.source', 'referenced') "
            "WHERE repo = ? AND path = ?",
            (repo, path),
        )

    def _prune(self, path: str | None = None) -> None:
        if path is None:
            self.conn.execute(
                "DELETE FROM edges WHERE src NOT IN (SELECT key FROM nodes) "
                "OR dst NOT IN (SELECT key FROM nodes)"
            )
        else:
            self.conn.execute(
                "DELETE FROM edges WHERE path=? AND (src NOT IN (SELECT key FROM nodes) "
                "OR dst NOT IN (SELECT key FROM nodes))",
                (path,),
            )

    def prune(self) -> int:
        before = self.conn.total_changes
        with self.conn:
            self._prune()
        return self.conn.total_changes - before

    def vacuum_into(self, target: str | Path) -> Path:
        """Write a compacted, single-file copy that carries no WAL files."""
        destination = Path(target)
        if destination.parent and not destination.parent.exists():
            destination.parent.mkdir(parents=True, exist_ok=True)
        if self.conn.in_transaction:
            self.conn.commit()
        quoted = str(destination).replace("'", "''")
        try:
            self.conn.executescript(f"VACUUM INTO '{quoted}'")
        except sqlite3.Error as error:
            raise RuntimeError(f"VACUUM INTO {destination} failed: {error}") from error
        return destination

    # -- reads ------------------------------------------------------------------

    def file_record(self, repo: str, path: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM files WHERE repo=? AND path=?", (repo, path)
        ).fetchone()
        return dict(row) if row else None

    def index_records(self, repo: str) -> dict[str, dict]:
        rows = self.conn.execute("SELECT * FROM files WHERE repo=?", (repo,)).fetchall()
        return {row["path"]: dict(row) for row in rows}

    def get(self, key: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM nodes WHERE key=?", (key,)).fetchone()
        return _node_row(row) if row else None

    def query(
        self,
        kind: str | None = None,
        name: str | None = None,
        path: str | None = None,
        repo: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        clauses: list[str] = []
        values: list[object] = []
        if kind:
            clauses.append("kind=?")
            values.append(kind)
        if name:
            clauses.append("name LIKE ?")
            values.append(f"%{name}%")
        if path:
            clauses.append("path=?")
            values.append(path)
        if repo:
            clauses.append("repo=?")
            values.append(repo)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM nodes{where} ORDER BY kind, name, key LIMIT ?",
            (*values, limit),
        ).fetchall()
        return [_node_row(row) for row in rows]

    def search_text(self, text: str, repo: str | None = None, limit: int = 50) -> list[dict]:
        """Full-text search over node name, path and attrs, best match first.

        Tokens are quoted before reaching FTS5, so a query cannot change the query grammar.
        Ordering is bm25 then key: the same store and query always give the same order.
        """
        if not self.fts_enabled:
            raise RuntimeError("this SQLite build has no FTS5 module")
        tokens = re.findall(r"[A-Za-z0-9_./:#-]+", text)
        if not tokens:
            return []
        match = " ".join('"' + token.replace('"', '""') + '"' for token in tokens)
        clauses = ["nodes_fts MATCH ?"]
        values: list[object] = [match]
        if repo:
            clauses.append("nodes.repo = ?")
            values.append(repo)
        rows = self.conn.execute(
            "SELECT nodes.* FROM nodes_fts JOIN nodes ON nodes.rowid = nodes_fts.rowid "
            f"WHERE {' AND '.join(clauses)} ORDER BY bm25(nodes_fts), nodes.key LIMIT ?",
            (*values, limit),
        ).fetchall()
        return [_node_row(row) for row in rows]

    def neighbors(
        self,
        key: str,
        direction: str = "out",
        kinds: list[str] | None = None,
        min_confidence: float = 0.0,
    ) -> list[dict]:
        if direction not in {"out", "in", "both"}:
            raise ValueError("direction must be out, in or both")
        if not 0.0 <= min_confidence <= 1.0:
            raise ValueError("min_confidence must be between 0 and 1")
        results: list[dict] = []
        conditions: list[str] = []
        values: list[object] = []
        if kinds:
            conditions.append(f"kind IN ({','.join('?' for _ in kinds)})")
            values.extend(kinds)
        if min_confidence > 0.0:
            conditions.append("confidence >= ?")
            values.append(min_confidence)
        edge_filter = "".join(f" AND {condition}" for condition in conditions)
        if direction in {"out", "both"}:
            rows = self.conn.execute(
                f"SELECT * FROM edges WHERE src=?{edge_filter} ORDER BY kind, dst", (key, *values)
            ).fetchall()
            for row in rows:
                node = self.get(row["dst"])
                results.append({"edge": _edge_row(row), "node": node, "direction": "out"})
        if direction in {"in", "both"}:
            rows = self.conn.execute(
                f"SELECT * FROM edges WHERE dst=?{edge_filter} ORDER BY kind, src", (key, *values)
            ).fetchall()
            for row in rows:
                node = self.get(row["src"])
                results.append({"edge": _edge_row(row), "node": node, "direction": "in"})
        return results

    def walk(
        self,
        start: str,
        depth: int = 2,
        kinds: list[str] | None = None,
        min_confidence: float = 0.0,
    ) -> list[dict]:
        """Breadth-first reachability. Returns one entry per reached node, nearest first."""
        seen = {start}
        frontier = [(start, 0)]
        results: list[dict] = []
        while frontier:
            key, level = frontier.pop(0)
            if level >= depth:
                continue
            # Strongest edge first: when two edges reach one node, the entry carries the
            # highest-confidence justification, not whichever kind sorts first.
            neighbors = self.neighbors(key, "out", kinds, min_confidence=min_confidence)
            for item in sorted(neighbors, key=lambda it: -it["edge"]["confidence"]):
                target = item["node"]
                if target is None or target["key"] in seen:
                    continue
                seen.add(target["key"])
                results.append(
                    {
                        "depth": level + 1,
                        "node": target,
                        "edge": item["edge"],
                        "via": key,
                    }
                )
                frontier.append((target["key"], level + 1))
        return sorted(results, key=lambda item: (item["depth"], item["node"]["kind"], item["node"]["key"]))

    def paths(
        self,
        src: str,
        dst: str,
        max_depth: int = 4,
        limit: int = 20,
        min_confidence: float = 0.0,
    ) -> list[list[str]]:
        results: list[list[str]] = []

        def visit(current: str, trail: list[str]) -> None:
            if len(results) >= limit or len(trail) > max_depth:
                return
            if current == dst:
                results.append(list(trail))
                return
            for item in self.neighbors(current, "out", min_confidence=min_confidence):
                target = item["node"]
                if target is None or target["key"] in trail:
                    continue
                trail.append(target["key"])
                visit(target["key"], trail)
                trail.pop()

        visit(src, [src])
        return sorted(results, key=len)

    def stats(self) -> dict:
        node_rows = self.conn.execute(
            "SELECT kind, COUNT(*) AS n FROM nodes GROUP BY kind ORDER BY kind"
        ).fetchall()
        edge_rows = self.conn.execute(
            "SELECT kind, COUNT(*) AS n FROM edges GROUP BY kind ORDER BY kind"
        ).fetchall()
        files = self.conn.execute("SELECT COUNT(*) AS n FROM files").fetchone()["n"]
        repos: dict[str, dict] = {}
        for row in self.conn.execute(
            "SELECT repo, COUNT(*) AS n FROM nodes WHERE repo IS NOT NULL GROUP BY repo ORDER BY repo"
        ):
            repos[row["repo"]] = {"nodes": row["n"], "files": 0}
        for row in self.conn.execute("SELECT repo, COUNT(*) AS n FROM files GROUP BY repo"):
            repos.setdefault(row["repo"], {"nodes": 0})["files"] = row["n"]
        return {
            "ontology": ONTOLOGY_VERSION,
            "files": files,
            "nodes": {row["kind"]: row["n"] for row in node_rows},
            "edges": {row["kind"]: row["n"] for row in edge_rows},
            # What one database answers for: every repo and what it holds. A workspace
            # shows every member here, keyed by repo identity (origin slug or name+hash).
            "repos": dict(sorted(repos.items())),
        }

    def export(self) -> dict:
        nodes = [_node_row(row) for row in self.conn.execute("SELECT * FROM nodes ORDER BY key")]
        edges = [_edge_row(row) for row in self.conn.execute("SELECT * FROM edges ORDER BY src, dst, kind")]
        return {"ontology": ONTOLOGY_VERSION, "nodes": nodes, "edges": edges}


def _verify_objects(conn: sqlite3.Connection, path: Path) -> None:
    """Fail closed on any sqlite_master object outside the allowlist."""
    for row in conn.execute(
        "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ):
        kind, name = row["type"], row["name"]
        if kind == "table" and (name in _ALLOWED_TABLES or name.startswith(_ALLOWED_TABLE_PREFIXES)):
            continue
        if kind == "index" and (
            name in _ALLOWED_INDEXES or name.startswith(_ALLOWED_INDEXES_PREFIXES)
        ):
            continue
        if kind == "trigger" and name in _ALLOWED_TRIGGERS:
            continue
        raise UntrustedDatabaseError(
            f"{path}: unexpected {kind} {name!r}; refusing to open this database"
        )


def _attrs(raw: str | None) -> dict:
    """Parse a stored attrs column without ever crashing a read.

    `strict=False` accepts control bytes inside strings: a hostile exported store may
    carry them, and every consumer escapes again at print time. Unparseable or
    non-object JSON becomes a visible marker, not a traceback and not a silent {}
    """
    try:
        value = json.loads(raw or "{}", strict=False)
    except json.JSONDecodeError:
        return {"attrs_invalid": True}
    if not isinstance(value, dict):
        return {"attrs_invalid": True, "attrs_value": value}
    return value


def _node_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["attrs"] = _attrs(data.get("attrs"))
    return data


def _edge_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["attrs"] = _attrs(data.get("attrs"))
    return data
