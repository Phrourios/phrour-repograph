"""History: what changed in the graph and on the network, run after run.

`graph.db` holds only the present. `history.db` (a sibling file, like `observations.db`)
keeps the past as a change log:

- `state` is the last recorded view of every node, edge and reach verdict, as a content hash.
- `record()` diffs the current store against `state`, writes the raw changes to `changes`,
  turns them into ranked `events`, and moves `state` forward. The first run is a baseline: it
  fills `state` and writes no changes.
- Observe runs become events too (a port that opened or stopped answering), so the feed is one
  timeline for code and network.

The deterministic commands never read this file. `record()` opens `graph.db` read-only.
"""

from __future__ import annotations

from .private import private_store
import hashlib
import json
import re
import sqlite3
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

HISTORY_SCHEMA_VERSION = 1

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# Reach evidence, strongest first (bridge contract 1.0). Unknown levels rank last.
EVIDENCE = ("endpoint-call", "endpoint-import", "entrypoint-call", "entrypoint-import", "imported", "test-only")
SECURITY_KINDS = ("rule", "control", "identity", "service")
PLURAL = {"class": "classes"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY,
    taken TEXT NOT NULL,
    graph_sha TEXT NOT NULL,
    nodes INTEGER NOT NULL,
    edges INTEGER NOT NULL,
    baseline INTEGER NOT NULL,
    changes INTEGER NOT NULL,
    events INTEGER NOT NULL,
    ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS state (
    what TEXT NOT NULL,
    key TEXT NOT NULL,
    kind TEXT NOT NULL,
    repo TEXT NOT NULL,
    name TEXT NOT NULL,
    path TEXT,
    owner TEXT,
    hash TEXT NOT NULL,
    info TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (what, key)
) STRICT;
CREATE TABLE IF NOT EXISTS changes (
    snapshot INTEGER NOT NULL,
    op TEXT NOT NULL,
    what TEXT NOT NULL,
    key TEXT NOT NULL,
    kind TEXT NOT NULL,
    repo TEXT NOT NULL,
    name TEXT NOT NULL,
    path TEXT,
    owner TEXT,
    info TEXT NOT NULL DEFAULT '{}',
    prev TEXT,
    hash TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS changes_snapshot ON changes(snapshot);
CREATE INDEX IF NOT EXISTS changes_key ON changes(what, key);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    snapshot INTEGER,
    run INTEGER,
    at TEXT NOT NULL,
    severity TEXT NOT NULL,
    type TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}'
) STRICT;
CREATE INDEX IF NOT EXISTS events_at ON events(at);
CREATE TABLE IF NOT EXISTS cursors (name TEXT PRIMARY KEY, event INTEGER NOT NULL) STRICT;
"""


class HistoryError(ValueError):
    """A history request that cannot be answered (bad cursor, bad range, wrong file version)."""


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def _attrs(raw) -> dict:
    try:
        value = json.loads(raw or "{}", strict=False)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _evidence_rank(level: str | None) -> int:
    return EVIDENCE.index(level) if level in EVIDENCE else len(EVIDENCE)


@dataclass
class Fact:
    what: str  # node, edge or reach
    key: str
    kind: str
    repo: str
    name: str
    path: str | None
    owner: str | None
    hash: str
    info: dict


class HistoryStore:
    def __init__(self, path: str | Path, readonly: bool = False):
        self.path = Path(path)
        if readonly:
            if not self.path.exists():
                raise FileNotFoundError(f"no such history file: {self.path}")
            private_store(self.path)
            self.conn = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
            self.conn.execute("PRAGMA query_only = ON")
            version = self.conn.execute("PRAGMA user_version").fetchone()[0]
            if version != HISTORY_SCHEMA_VERSION:
                self.conn.close()
                raise HistoryError(f"{self.path} is history schema {version}, this tool reads {HISTORY_SCHEMA_VERSION}")
        else:
            private_store(self.path)
            self.conn = sqlite3.connect(self.path, timeout=30)
            version = self.conn.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, HISTORY_SCHEMA_VERSION):
                self.conn.close()
                raise HistoryError(
                    f"{self.path} is history schema {version}, this tool writes {HISTORY_SCHEMA_VERSION};"
                    " move the file away to start a new history"
                )
            self.conn.execute("PRAGMA journal_mode = WAL")
            self.conn.executescript(SCHEMA)
            self.conn.execute("PRAGMA user_version = %d" % HISTORY_SCHEMA_VERSION)
            self.conn.commit()
        self.conn.row_factory = sqlite3.Row

    def close(self) -> None:
        self.conn.close()

    # ---------- reading ----------

    def latest_event_id(self) -> int:
        return self.conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]

    def snapshots(self, limit: int = 50) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM snapshots ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def events(
        self,
        *,
        after: int = 0,
        since: str | None = None,
        min_severity: str = "info",
        repo: str | None = None,
        types: list[str] | None = None,
        subjects: list[str] | None = None,
        limit: int = 200,
    ) -> list[dict]:
        if min_severity not in SEVERITY_RANK:
            raise HistoryError(f"unknown severity {min_severity!r}; one of {', '.join(SEVERITIES)}")
        allowed = SEVERITIES[: SEVERITY_RANK[min_severity] + 1]
        sql = ["SELECT * FROM events WHERE id > ?", f"AND severity IN ({','.join('?' * len(allowed))})"]
        args: list = [after, *allowed]
        if since:
            sql.append("AND at >= ?")
            args.append(since)
        if repo:
            sql.append("AND repo = ?")
            args.append(repo)
        if types:
            sql.append(f"AND type IN ({','.join('?' * len(types))})")
            args.extend(types)
        if subjects:
            marks = ",".join("?" * len(subjects))
            sql.append(f"AND (subject IN ({marks}) OR owner IN ({marks}) OR repo IN ({marks}))")
            args.extend(subjects * 3)
        sql.append("ORDER BY id DESC LIMIT ?")
        args.append(limit)
        rows = self.conn.execute(" ".join(sql), args).fetchall()
        return [_event_row(row) for row in rows]

    def snapshot_changes(self, snapshot: int, repo: str | None = None, limit: int = 500) -> dict:
        row = self.conn.execute("SELECT * FROM snapshots WHERE id = ?", (snapshot,)).fetchone()
        if row is None:
            raise HistoryError(f"no snapshot {snapshot}")
        sql = "SELECT op, what, key, kind, repo, name, path, owner, info FROM changes WHERE snapshot = ?"
        args: list = [snapshot]
        if repo:
            sql += " AND repo = ?"
            args.append(repo)
        total = self.conn.execute(sql.replace("op, what, key, kind, repo, name, path, owner, info", "COUNT(*)"), args)
        total = total.fetchone()[0]
        rows = self.conn.execute(sql + " ORDER BY what, op, key LIMIT ?", [*args, limit]).fetchall()
        return {
            "snapshot": dict(row),
            "total": total,
            "changes": [{**dict(r), "info": _attrs(r["info"])} for r in rows],
        }

    def last_changed_files(self, repo: str) -> dict:
        """The newest snapshot that added or changed files in `repo`, and those files.

        Deleted files are left out: they are no longer in the graph, so they have no blast radius.
        A snapshot that only deleted files is skipped for an older one."""
        where = "repo = ? AND op != '-' AND path IS NOT NULL AND path != ''"
        row = self.conn.execute(
            f"SELECT c.snapshot, s.taken FROM changes c JOIN snapshots s ON s.id = c.snapshot WHERE c.{where.replace(' AND ', ' AND c.')}"
            " ORDER BY c.snapshot DESC LIMIT 1", (repo,),
        ).fetchone()
        if row is None:
            return {"snapshot": None, "taken": None, "files": []}
        files = [r[0] for r in self.conn.execute(
            f"SELECT DISTINCT path FROM changes WHERE snapshot = ? AND {where} ORDER BY path LIMIT 200", (row[0], repo),
        )]
        return {"snapshot": row[0], "taken": row[1], "files": files}

    def recent_owners(self, since: str) -> dict[str, dict]:
        """Atlas owner keys touched since `since`, with counts per op: the atlas change overlay."""
        rows = self.conn.execute(
            "SELECT c.owner, c.op, COUNT(*) FROM changes c JOIN snapshots s ON s.id = c.snapshot"
            " WHERE s.taken >= ? AND c.owner IS NOT NULL GROUP BY c.owner, c.op",
            (since,),
        ).fetchall()
        out: dict[str, dict] = defaultdict(lambda: {"+": 0, "-": 0, "~": 0})
        for owner, op, count in rows:
            out[owner][op] += count
        return dict(out)

    def diff(self, start: int, end: int, limit: int = 5000) -> dict:
        """The net change between the state after snapshot `start` and after snapshot `end`."""
        if start >= end:
            raise HistoryError("diff needs FROM < TO")
        ids = {r[0] for r in self.conn.execute("SELECT id FROM snapshots WHERE id IN (?, ?)", (start, end))}
        if ids != {start, end}:
            raise HistoryError(f"unknown snapshot in {start}..{end}")
        rows = self.conn.execute(
            "SELECT snapshot, op, what, key, kind, repo, name, path, prev, hash FROM changes"
            " WHERE snapshot > ? AND snapshot <= ? ORDER BY what, key, snapshot, op",
            (start, end),
        ).fetchall()
        per_key: dict[tuple[str, str], list] = defaultdict(list)
        for row in rows:
            per_key[(row["what"], row["key"])].append(row)
        net = []
        for (what, key), seq in sorted(per_key.items()):
            existed = seq[0]["op"] != "+"
            exists = seq[-1]["op"] != "-"
            if not existed and exists:
                op = "+"
            elif existed and not exists:
                op = "-"
            elif existed and exists:
                if seq[0]["prev"] == seq[-1]["hash"]:
                    continue  # changed and changed back
                op = "~"
            else:
                continue  # added and removed inside the range
            last = seq[-1]
            net.append({"op": op, "what": what, "key": key, "kind": last["kind"], "repo": last["repo"],
                        "name": last["name"], "path": last["path"]})
        counts = Counter((item["what"], item["op"]) for item in net)
        return {
            "from": start,
            "to": end,
            "summary": {f"{what}{op}": n for (what, op), n in sorted(counts.items())},
            "total": len(net),
            "changes": net[:limit],
            "truncated": len(net) > limit,
        }

    # ---------- cursors (who has seen what) ----------

    def cursor(self, name: str) -> int | None:
        row = self.conn.execute("SELECT event FROM cursors WHERE name = ?", (name,)).fetchone()
        return None if row is None else row[0]

    def set_cursor(self, name: str, event: int) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            raise HistoryError("a cursor name is 1 to 64 letters, digits, dot, dash or underscore")
        self.conn.execute(
            "INSERT INTO cursors(name, event) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET event = excluded.event",
            (name, event),
        )
        self.conn.commit()


def _event_row(row) -> dict:
    item = dict(row)
    item["detail"] = _attrs(item["detail"])
    return item


# ---------- collecting the current facts ----------


def collect_facts(graph) -> list[Fact]:
    """Every node, edge and reach verdict of the store, hashed. Line numbers are left out of the
    hash: moving a function down a file is not a change a reviewer needs to see."""
    from phrour_repograph.ui.atlas import fold_index

    graph_conn = graph.conn
    nodes, edges, owner = fold_index(graph_conn)
    facts: list[Fact] = []
    for key, node in nodes.items():
        attrs = _attrs(node["attrs"])
        attrs.pop("line", None)
        facts.append(Fact(
            "node", key, node["kind"], node["repo"], node["name"], node["path"], owner(key),
            _digest(node["kind"], node["name"], node["repo"], node["path"], attrs),
            {"line": node["line"]} if node["line"] else {},
        ))
    rows = graph_conn.execute("SELECT src, dst, kind, provenance, confidence, path, attrs FROM edges").fetchall()
    for src, dst, kind, provenance, confidence, path, attrs in rows:
        src_node = nodes.get(src) or {}
        dst_node = nodes.get(dst) or {}
        facts.append(Fact(
            "edge", f"{src}|{dst}|{kind}|{path}", kind, src_node.get("repo") or dst_node.get("repo") or "",
            f"{src_node.get('name', src)} -> {dst_node.get('name', dst)}", path or None, owner(src),
            _digest(provenance, round(confidence, 3), _attrs(attrs)),
            {"src": src, "dst": dst, "provenance": provenance},
        ))
    facts.extend(_reach_facts(graph, nodes))
    return facts


def _reach_facts(graph, nodes: dict) -> list[Fact]:
    from phrour_repograph.bridge import BridgeError, build_reach

    repos = sorted({
        nodes[src]["repo"]
        for (src,) in graph.conn.execute(
            "SELECT DISTINCT e.src FROM edges e JOIN nodes d ON d.key = e.dst WHERE d.kind = 'dependency'"
        )
        if src in nodes and nodes[src]["repo"]
    })
    if not repos:
        return []
    facts = []
    for repo in repos:
        try:
            # History compares verdicts, not documents: skip the whole-store content hash.
            doc = build_reach(graph, repo, store_sha256="not-computed")
        except BridgeError:
            continue
        for package in doc["packages"]:
            info = {"evidence": package["evidence"], "chains": package["chains_total"],
                    "importers": len(package["importers"]) if isinstance(package["importers"], list)
                    else package["importers"]}
            facts.append(Fact(
                "reach", f"{repo}|{package['key']}", "reach", repo, package["name"], None, package["key"],
                _digest(package["evidence"], package["chains_total"]), info,
            ))
    return facts


# ---------- recording ----------


def diff_facts(old: dict, new: dict) -> list[tuple[str, object]]:
    """Raw changes between two fact maps keyed by (what, key): ("+", fact), ("~", fact) or
    ("-", old row). An old row is anything with ["hash"] (a sqlite Row or a dict)."""
    changes: list[tuple[str, object]] = []
    for ident, fact in new.items():
        before = old.get(ident)
        if before is None:
            changes.append(("+", fact))
        elif before["hash"] != fact.hash:
            changes.append(("~", fact))
    for ident, before in old.items():
        if ident not in new:
            changes.append(("-", before))
    return changes


def fact_row(fact: Fact) -> dict:
    """A fact in the shape of a `state` row, for use as the old side of `diff_facts`."""
    return {"what": fact.what, "key": fact.key, "kind": fact.kind, "repo": fact.repo, "name": fact.name,
            "path": fact.path, "owner": fact.owner, "hash": fact.hash,
            "info": json.dumps(fact.info, sort_keys=True)}


def rank_changes(changes, old: dict, new: dict) -> list[dict]:
    """Public name for the event ranking that `record` uses."""
    return _code_events(changes, old, new)



def record(graph_path: str | Path, store: HistoryStore, *, observations: str | Path | None = None,
           now: str | None = None) -> dict:
    """Diff the store against the last recorded state; write changes and events. Returns a summary."""
    started = time.monotonic()
    now = now or _now()
    from phrour_repograph.graph import Graph

    graph = Graph.open_readonly(graph_path)
    try:
        facts = collect_facts(graph)
    finally:
        graph.close()
    sha = _digest(sorted((f.what, f.key, f.hash) for f in facts))

    conn = store.conn
    baseline = conn.execute("SELECT COUNT(*) FROM state").fetchone()[0] == 0 and \
        conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 0
    old = {(r["what"], r["key"]): r for r in conn.execute("SELECT * FROM state")}
    new = {(f.what, f.key): f for f in facts}

    changes = diff_facts(old, new)

    summary = {"snapshot": None, "baseline": baseline, "changes": 0 if baseline else len(changes),
               "events": 0, "observe_events": 0}
    with conn:
        if baseline or changes:
            events = [] if baseline else _code_events(changes, old, new)
            n_nodes = sum(1 for f in facts if f.what == "node")
            n_edges = sum(1 for f in facts if f.what == "edge")
            cur = conn.execute(
                "INSERT INTO snapshots(taken, graph_sha, nodes, edges, baseline, changes, events, ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                (now, sha, n_nodes, n_edges, int(baseline), summary["changes"], len(events)),
            )
            snap = cur.lastrowid
            summary["snapshot"] = snap
            if not baseline:
                conn.executemany(
                    "INSERT INTO changes(snapshot, op, what, key, kind, repo, name, path, owner, info, prev, hash)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(snap, op, *_row_of(item), *_hashes(op, item, old)) for op, item in changes],
                )
            # Feeds read newest id first: insert the least severe first so the worst leads.
            for event in reversed(events):
                insert_event(conn, event, snapshot=snap, at=now)
            summary["events"] = len(events)
            conn.execute("DELETE FROM state")
            conn.executemany(
                "INSERT INTO state(what, key, kind, repo, name, path, owner, hash, info) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(f.what, f.key, f.kind, f.repo, f.name, f.path, f.owner, f.hash, json.dumps(f.info, sort_keys=True))
                 for f in facts],
            )
        if observations is not None and Path(observations).exists():
            summary["observe_events"] = _observe_events(conn, Path(observations))
        ms = int((time.monotonic() - started) * 1000)
        if summary["snapshot"] is not None:
            conn.execute("UPDATE snapshots SET ms = ? WHERE id = ?", (ms, summary["snapshot"]))
        conn.execute("INSERT INTO meta(key, value) VALUES ('checked', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (now,))
    summary["ms"] = ms
    summary["facts"] = len(facts)
    return summary


def _row_of(item) -> tuple:
    if isinstance(item, Fact):
        return (item.what, item.key, item.kind, item.repo, item.name, item.path, item.owner,
                json.dumps(item.info, sort_keys=True))
    return (item["what"], item["key"], item["kind"], item["repo"], item["name"], item["path"], item["owner"],
            item["info"])


def _hashes(op: str, item, old) -> tuple[str | None, str | None]:
    """(hash before, hash after) for one change row."""
    if op == "-":
        return item["hash"], None
    before = old.get((item.what, item.key))
    return (before["hash"] if before is not None else None), item.hash


def insert_event(conn, event: dict, *, snapshot=None, run=None, at: str | None = None) -> None:
    """Write one ranked event to the `events` table. `at` defaults to now.

    Public so the Photophore bridge can add observed drift to the same feed without
    repeating this SQL.
    """
    conn.execute(
        "INSERT INTO events(snapshot, run, at, severity, type, repo, subject, owner, title, detail)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (snapshot, run, event.get("at") or at or _now(), event["severity"], event["type"],
         event.get("repo", ""), event.get("subject", ""), event.get("owner") or "", event["title"],
         json.dumps(event.get("detail", {}), sort_keys=True)),
    )


def _get(item, field):
    return getattr(item, field) if isinstance(item, Fact) else item[field]


def _info(item) -> dict:
    return item.info if isinstance(item, Fact) else _attrs(item["info"])


def _short_repo(repo: str) -> str:
    return repo.rsplit("/", 1)[-1] if repo else "store"


def _code_events(changes, old, new) -> list[dict]:
    """Rank raw changes into the events a person reads. Order: most severe first, then by subject."""
    events: list[dict] = []
    per_repo: dict[str, Counter] = defaultdict(Counter)
    vulns_added = []
    for op, item in changes:
        what, kind, repo, name = _get(item, "what"), _get(item, "kind"), _get(item, "repo"), _get(item, "name")
        key, owner = _get(item, "key"), _get(item, "owner")
        where = _get(item, "path")
        if what == "edge":
            per_repo[repo][f"edge{op}"] += 1
            continue
        if what == "reach":
            events.extend(_reach_event(op, item, old, repo))
            continue
        per_repo[repo][f"{kind}{op}"] += 1
        base = {"repo": repo, "subject": key, "owner": owner, "detail": {"path": where, "kind": kind}}
        if kind == "endpoint" and op in "+-":
            events.append({**base, "severity": "high" if op == "+" else "medium", "type": f"endpoint.{_verb(op)}",
                           "title": f"{'New' if op == '+' else 'Removed'} endpoint {name} in {_short_repo(repo)}"})
        elif kind == "dependency" and op in "+-":
            events.append({**base, "severity": "medium" if op == "+" else "low", "type": f"dependency.{_verb(op)}",
                           "title": f"{'New' if op == '+' else 'Dropped'} third-party package {name}"})
        elif kind == "vulnerability" and op == "+":
            vulns_added.append(item)
        elif kind in SECURITY_KINDS and op in "+-":
            events.append({**base, "severity": "medium" if op == "+" else "low", "type": f"security.{_verb(op)}",
                           "title": f"{'New' if op == '+' else 'Removed'} {kind} {name} in {_short_repo(repo)}"})
        elif kind == "repository" and op == "+":
            events.append({**base, "severity": "medium", "type": "repository.added",
                           "title": f"New repository in the store: {name}"})
    events.extend(_vulnerability_events(vulns_added, new))
    for repo, counts in per_repo.items():
        touched = {k: v for k, v in counts.items() if not k.startswith("edge")}
        if not touched and not counts:
            continue
        parts = []
        for label in ("module", "function", "class", "test", "file", "doc"):
            plus, minus, mod = counts.get(f"{label}+", 0), counts.get(f"{label}-", 0), counts.get(f"{label}~", 0)
            if plus or minus or mod:
                bits = [f"+{plus}" if plus else "", f"-{minus}" if minus else "", f"~{mod}" if mod else ""]
                parts.append(f"{PLURAL.get(label, label + 's')} {' '.join(b for b in bits if b)}")
        if not parts:
            edges = counts.get("edge+", 0) + counts.get("edge-", 0)
            if not edges:
                continue
            parts.append(f"{edges} link change(s)")
        events.append({"repo": repo, "severity": "info", "type": "code.changed", "subject": "",
                       "title": f"{_short_repo(repo)}: {', '.join(parts)}",
                       "detail": {"counts": dict(sorted(counts.items()))}})
    events.sort(key=lambda e: (SEVERITY_RANK[e["severity"]], e["type"], e.get("subject", ""), e["title"]))
    return events


def _verb(op: str) -> str:
    return {"+": "added", "-": "removed", "~": "changed"}[op]


def _reach_event(op, item, old, repo) -> list[dict]:
    info = _info(item)
    name = _get(item, "name")
    dep = _get(item, "owner")
    base = {"repo": repo, "subject": dep, "owner": dep}
    if op == "-":
        return []  # the dependency.removed event says it
    level = info.get("evidence")
    if op == "+":
        if _evidence_rank(level) <= 1:
            return [{**base, "severity": "high", "type": "reach.new",
                     "title": f"{name} is reachable from an endpoint in {_short_repo(repo)} ({level})",
                     "detail": {"evidence": level, "chains": info.get("chains")}}]
        return []
    before = _attrs(old[("reach", _get(item, "key"))]["info"]).get("evidence")
    if _evidence_rank(level) < _evidence_rank(before):
        severity = "high" if _evidence_rank(level) <= 1 else "medium"
        return [{**base, "severity": severity, "type": "reach.escalated",
                 "title": f"{name} moved closer to the edge in {_short_repo(repo)}: {before} -> {level}",
                 "detail": {"from": before, "to": level, "chains": info.get("chains")}}]
    if _evidence_rank(level) > _evidence_rank(before):
        return [{**base, "severity": "low", "type": "reach.reduced",
                 "title": f"{name} moved away from the edge in {_short_repo(repo)}: {before} -> {level}",
                 "detail": {"from": before, "to": level}}]
    return []


def _vulnerability_events(vulns, new) -> list[dict]:
    """A new advisory is high; critical when it affects a package an endpoint reaches."""
    reach_by_dep: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for (what, _key), fact in new.items():
        if what == "reach":
            reach_by_dep[fact.owner].append((fact.repo, fact.info.get("evidence")))
    affects: dict[str, list[str]] = defaultdict(list)
    for (what, _key), fact in new.items():
        if what == "edge" and fact.kind == "affects":
            affects[fact.info.get("src")].append(fact.info.get("dst"))
    events = []
    for item in vulns:
        key, name = _get(item, "key"), _get(item, "name")
        deps = sorted(set(affects.get(key, [])))
        worst = min((_evidence_rank(level) for dep in deps for _repo, level in reach_by_dep.get(dep, [])),
                    default=len(EVIDENCE))
        severity = "critical" if worst <= 1 else "high"
        hit = [dep.rsplit(":", 1)[-1] for dep in deps]
        events.append({"repo": "", "subject": key, "owner": key, "severity": severity, "type": "advisory.new",
                       "title": f"New advisory {name}" + (f" on {', '.join(hit)}" if hit else "")
                       + (" (reachable from an endpoint)" if severity == "critical" else ""),
                       "detail": {"packages": deps, "evidence": EVIDENCE[worst] if worst < len(EVIDENCE) else None}})
    return events


def _observe_events(conn, observations: Path) -> int:
    """Turn new observe runs into port and host events. Returns the number of events written."""
    last = conn.execute("SELECT value FROM meta WHERE key = 'observe_run'").fetchone()
    last_run = int(last[0]) if last else None
    obs = sqlite3.connect(observations.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        obs.row_factory = sqlite3.Row
        runs = obs.execute(
            "SELECT id, finished FROM runs WHERE finished IS NOT NULL AND id > ? ORDER BY id",
            (last_run if last_run is not None else -1,),
        ).fetchall()
        if not runs:
            return 0
        if last_run is None:
            # First contact: remember where we are, report nothing from before history began.
            conn.execute("INSERT INTO meta(key, value) VALUES ('observe_run', ?)", (str(runs[-1]["id"]),))
            return 0
        prev = {
            (r["target"], r["port"]): r["state"]
            for r in obs.execute("SELECT target, port, state FROM observations WHERE run_id = ?", (last_run,))
        }
        written = 0
        for run in runs:
            rows = obs.execute(
                "SELECT target, name, node, address, port, state, latency_ms FROM observations WHERE run_id = ?"
                " ORDER BY target, port",
                (run["id"],),
            ).fetchall()
            per_host: dict[str, dict] = defaultdict(lambda: {"opened": [], "closed": [], "new": [], "name": "",
                                                             "node": "", "address": "", "states": []})
            for row in rows:
                ident = (row["target"], row["port"])
                host = per_host[row["target"]]
                host.update(name=row["name"] or row["target"], node=row["node"] or "", address=row["address"] or "")
                host["states"].append(row["state"])
                before = prev.get(ident)
                if row["state"] == "denied" or before == "denied":
                    pass
                elif before is None:
                    host["new"].append(row["port"])
                elif before != "open" and row["state"] == "open":
                    host["opened"].append(row["port"])
                elif before == "open" and row["state"] != "open":
                    host["closed"].append(row["port"])
                prev[ident] = row["state"]
            for target, host in sorted(per_host.items()):
                label = host["name"]
                base = {"repo": "", "subject": host["node"] or f"host:{target}", "owner": host["node"],
                        "detail": {"address": host["address"], "target": target}}
                up = any(s == "open" for s in host["states"])
                if host["closed"] and not up:
                    insert_event(conn, {**base, "severity": "high", "type": "host.down",
                                         "title": f"{label} stopped answering (ports {_ports(host['closed'])})",
                                         "detail": {**base["detail"], "ports": host["closed"]}},
                                  run=run["id"], at=run["finished"])
                    written += 1
                elif host["closed"]:
                    insert_event(conn, {**base, "severity": "medium", "type": "port.closed",
                                         "title": f"{label}: port {_ports(host['closed'])} stopped answering",
                                         "detail": {**base["detail"], "ports": host["closed"]}},
                                  run=run["id"], at=run["finished"])
                    written += 1
                if host["opened"]:
                    # A port that was closed and now answers is the change a SOC wants first.
                    back = len(host["opened"]) == len(host["states"])
                    insert_event(conn, {**base, "severity": "medium" if back else "high",
                                         "type": "host.up" if back else "port.opened",
                                         "title": f"{label} answers again" if back
                                         else f"{label}: port {_ports(host['opened'])} now answers",
                                         "detail": {**base["detail"], "ports": host["opened"]}},
                                  run=run["id"], at=run["finished"])
                    written += 1
                if host["new"]:
                    insert_event(conn, {**base, "severity": "info", "type": "target.new",
                                         "title": f"Now watching {label} (ports {_ports(host['new'])})",
                                         "detail": {**base["detail"], "ports": host["new"]}},
                                  run=run["id"], at=run["finished"])
                    written += 1
            last_run = run["id"]
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('observe_run', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(last_run),),
        )
        return written
    finally:
        obs.close()


def _ports(ports: list[int]) -> str:
    return ", ".join(str(p) for p in sorted(ports))


# ---------- time windows for the CLI ----------


def parse_since(text: str | None) -> str | None:
    """'24h', '7d', '90m' or an ISO time -> an ISO UTC time; None stays None."""
    if not text:
        return None
    match = re.fullmatch(r"(\d+)([mhd])", text)
    if match:
        seconds = int(match.group(1)) * {"m": 60, "h": 3600, "d": 86400}[match.group(2)]
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - seconds))
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?Z?)?", text):
        return text
    raise HistoryError(f"--since takes 90m, 24h, 7d or an ISO time, not {text!r}")
