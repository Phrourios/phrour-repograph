"""SQLite graph store. One file, no server, deterministic queries."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Iterable

from .model import ONTOLOGY_VERSION, Edge, Node

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    path TEXT,
    line INTEGER,
    attrs TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS edges (
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    kind TEXT NOT NULL,
    provenance TEXT NOT NULL,
    confidence REAL NOT NULL,
    path TEXT,
    line INTEGER,
    attrs TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (src, dst, kind)
);
CREATE TABLE IF NOT EXISTS files (
    repo TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    indexer TEXT NOT NULL,
    indexed_at TEXT NOT NULL,
    PRIMARY KEY (repo, path)
);
CREATE INDEX IF NOT EXISTS nodes_kind ON nodes(kind);
CREATE INDEX IF NOT EXISTS nodes_path ON nodes(repo, path);
CREATE INDEX IF NOT EXISTS edges_src ON edges(src);
CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst);
"""


class Graph:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('ontology', ?)", (ONTOLOGY_VERSION,)
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # -- writes -----------------------------------------------------------------

    def upsert_node(self, node: Node) -> None:
        self.conn.execute(
            "INSERT INTO nodes(key, kind, name, repo, path, line, attrs) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET kind=excluded.kind, name=excluded.name, "
            "repo=excluded.repo, path=excluded.path, line=excluded.line, attrs=excluded.attrs",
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
            "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(src, dst, kind) DO UPDATE SET "
            "provenance=excluded.provenance, confidence=excluded.confidence, "
            "path=excluded.path, line=excluded.line, attrs=excluded.attrs",
            (
                edge.src,
                edge.dst,
                edge.kind,
                edge.provenance,
                edge.confidence,
                edge.path,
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
            own = [row[0] for row in self.conn.execute(
                "SELECT key FROM nodes WHERE repo=? AND path=?", (repo, path)
            )]
            if own:
                placeholders = ",".join("?" for _ in own)
                self.conn.execute(
                    f"DELETE FROM edges WHERE src IN ({placeholders})", own
                )
            self.conn.execute("DELETE FROM nodes WHERE repo=? AND path=?", (repo, path))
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
            own = [row[0] for row in self.conn.execute(
                "SELECT key FROM nodes WHERE repo=? AND path=?", (repo, path)
            )]
            if own:
                placeholders = ",".join("?" for _ in own)
                self.conn.execute(f"DELETE FROM edges WHERE src IN ({placeholders})", own)
            self.conn.execute("DELETE FROM files WHERE repo=? AND path=?", (repo, path))
            self.conn.execute("DELETE FROM nodes WHERE repo=? AND path=?", (repo, path))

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

    def neighbors(self, key: str, direction: str = "out", kinds: list[str] | None = None) -> list[dict]:
        if direction not in {"out", "in", "both"}:
            raise ValueError("direction must be out, in or both")
        results: list[dict] = []
        edge_filter = ""
        values: list[object] = []
        if kinds:
            edge_filter = f" AND kind IN ({','.join('?' for _ in kinds)})"
            values = list(kinds)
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

    def walk(self, start: str, depth: int = 2, kinds: list[str] | None = None) -> list[dict]:
        """Breadth-first reachability. Returns one entry per reached node, nearest first."""
        seen = {start}
        frontier = [(start, 0)]
        results: list[dict] = []
        while frontier:
            key, level = frontier.pop(0)
            if level >= depth:
                continue
            for item in self.neighbors(key, "out", kinds):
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

    def paths(self, src: str, dst: str, max_depth: int = 4, limit: int = 20) -> list[list[str]]:
        results: list[list[str]] = []

        def visit(current: str, trail: list[str]) -> None:
            if len(results) >= limit or len(trail) > max_depth:
                return
            if current == dst:
                results.append(list(trail))
                return
            for item in self.neighbors(current, "out"):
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
        return {
            "ontology": ONTOLOGY_VERSION,
            "files": files,
            "nodes": {row["kind"]: row["n"] for row in node_rows},
            "edges": {row["kind"]: row["n"] for row in edge_rows},
        }

    def export(self) -> dict:
        nodes = [_node_row(row) for row in self.conn.execute("SELECT * FROM nodes ORDER BY key")]
        edges = [_edge_row(row) for row in self.conn.execute("SELECT * FROM edges ORDER BY src, dst, kind")]
        return {"ontology": ONTOLOGY_VERSION, "nodes": nodes, "edges": edges}


def _node_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["attrs"] = json.loads(data.get("attrs") or "{}")
    return data


def _edge_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["attrs"] = json.loads(data.get("attrs") or "{}")
    return data
