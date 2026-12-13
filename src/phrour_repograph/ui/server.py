"""`serve-ui`: a local, read-only web view over one graph store.

Standard library only. The server:

- binds a loopback address and refuses any other (publish it with `tailscale serve`);
- answers GET and HEAD only, and checks the Host header against an allowlist, so a page on
  another origin cannot reach it through DNS rebinding;
- opens `graph.db`, `observations.db` and `vectors.db` read-only for every request, so nothing
  it serves can change the store;
- sends a strict Content-Security-Policy and no CORS headers.

Every JSON answer is sorted and carries no wall clock, except `/api/map` and `/api/pulse`, which
report the observation time recorded by the last `observe` run. `/api/pulse` answers opaque
tokens built from file stat data, so the page can poll it every few seconds for the live view.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
import ipaddress
import json
import os
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from phrour_repograph.graph import Graph
from phrour_repograph.impact import HIGHLIGHT_KINDS, analyze, is_security_highlight

MAX_LIMIT = 500
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/graph.js": ("graph.js", "text/javascript; charset=utf-8"),
          "/hub.js": ("hub.js", "text/javascript; charset=utf-8"),
          "/icon.svg": ("icon.svg", "image/svg+xml"),
          "/app.css": ("app.css", "text/css; charset=utf-8"),
          "/sw.js": ("sw.js", "text/javascript; charset=utf-8"),
          "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
          "/icon-192.png": ("icon-192.png", "image/png"),
          "/icon-512.png": ("icon-512.png", "image/png"),
          "/icon-maskable.png": ("icon-maskable.png", "image/png"),
          "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
          "/screenshots/brief-wide.png": ("screenshots/brief-wide.png", "image/png"),
          "/screenshots/brief-narrow.png": ("screenshots/brief-narrow.png", "image/png")}


class UsageError(ValueError):
    """A bad request parameter. Answered with 400 and the message."""


def check_bind(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        if host == "localhost":
            return "127.0.0.1"
        raise UsageError(f"serve-ui binds a loopback IP only, got {host!r}") from exc
    if not ip.is_loopback:
        raise UsageError(f"serve-ui binds a loopback IP only, got {host}; publish with `tailscale serve`")
    return host


def _int(params: dict, name: str, default: int, low: int, high: int) -> int:
    raw = params.get(name, [str(default)])[0]
    try:
        value = int(raw)
    except ValueError as exc:
        raise UsageError(f"{name} must be an integer") from exc
    if not low <= value <= high:
        raise UsageError(f"{name} must be {low} to {high}")
    return value


MAX_IMPACT_FILES = 200
MAX_REVIEW_JOBS = 2  # one running, one waiting
GIT_ROUTES = {"review", "refs"}  # run git: same-origin GET only
REF_RE = re.compile(r"^(?!-)[A-Za-z0-9._/@^~+-]{1,200}$")  # a branch, tag or sha; never an option


def _str(params: dict, name: str, required: bool = False, limit: int = 2000) -> str | None:
    value = (params.get(name) or [None])[0]
    if value is not None:
        value = value.strip()
    if required and not value:
        raise UsageError(f"{name} is required")
    if value and len(value) > limit:
        raise UsageError(f"{name} is too long")
    return value or None


def _summary(node: dict | None) -> dict | None:
    if node is None:
        return None
    return {k: node.get(k) for k in ("key", "kind", "name", "repo", "path", "line")} | {
        "security": is_security_highlight(node)
    }


class BusyError(Exception):
    """A limit was reached; the client should retry later (HTTP 429)."""


class App:
    """The JSON API. Each call opens the stores read-only and closes them."""

    def __init__(self, db: str | Path, observations: str | Path | None = None, vectors: str | Path | None = None):
        self.db = Path(db)
        base = self.db.parent
        self.observations = Path(observations) if observations else base / "observations.db"
        self.vectors = Path(vectors) if vectors else base / "vectors.db"
        self.history = base / "history.db"
        self._atlas_cache: dict[tuple, dict] = {}
        self._reach_cache: dict[str, tuple[str, dict]] = {}  # repo -> (newest indexed_at, summary)
        self._jobs: dict[tuple, dict] = {}  # review jobs, newest last
        self._jobs_lock = threading.Lock()
        self._review_slot = threading.Semaphore(1)  # one review indexes at a time
        self._posture_lock = threading.Lock()  # one fold at a time: the warm-up and a page share it

    def _graph(self) -> Graph:
        return Graph.open_readonly(self.db)

    def _fingerprint(self, path: Path) -> str | None:
        """An opaque token that changes when the file (or its WAL) changes. Stat only, no read."""
        parts = []
        for item in (path, path.with_name(path.name + "-wal")):
            try:
                st = item.stat()
            except OSError:
                continue
            parts.append(f"{item.name}:{st.st_mtime_ns}:{st.st_size}")
        if not parts:
            return None
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

    def api_pulse(self, params: dict) -> dict:
        """Cheap change detection for the live view: tokens, not content."""
        run = None
        if self.observations.exists():
            from phrour_repograph.observe import ObservationStore

            store = ObservationStore(self.observations, readonly=True)
            try:
                row = store.conn.execute(
                    "SELECT id, finished FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1"
                ).fetchone()
            finally:
                store.close()
            run = {"id": row[0], "finished": row[1]} if row else None
        latest = None
        if self.history.exists():
            store = self._history()
            try:
                latest = store.latest_event_id()
            finally:
                store.close()
        return {"graph": self._fingerprint(self.db), "vectors": self._fingerprint(self.vectors), "run": run,
                "event": latest}

    def _history(self):
        from phrour_repograph.history import HistoryError, HistoryStore

        try:
            return HistoryStore(self.history, readonly=True)
        except HistoryError as exc:
            raise UsageError(str(exc)) from exc

    def api_changes(self, params: dict) -> dict:
        """The ranked change feed. `after` is an event id; `watch` (repeatable) keeps only events on
        those node keys, their atlas owners or those repositories."""
        from phrour_repograph.history import SEVERITIES, HistoryError, parse_since

        if not self.history.exists():
            return {"recording": False, "events": [], "newest": 0, "snapshots": []}
        severity = _str(params, "severity") or "info"
        if severity not in SEVERITIES:
            raise UsageError(f"severity must be one of {', '.join(SEVERITIES)}")
        watch = [w for w in params.get("watch", []) if w][:200]
        if any(len(w) > 2000 for w in watch):
            raise UsageError("watch is too long")
        store = self._history()
        try:
            events = store.events(
                after=_int(params, "after", 0, 0, 2**62),
                since=parse_since(_str(params, "since")),
                min_severity=severity,
                repo=_str(params, "repo"),
                subjects=watch or None,
                limit=_int(params, "limit", 200, 1, 1000),
            )
            return {"recording": True, "events": events, "newest": store.latest_event_id(),
                    "snapshots": store.snapshots(limit=_int(params, "snapshots", 30, 0, 500)),
                    "checked": (store.conn.execute("SELECT value FROM meta WHERE key='checked'").fetchone()
                                or [None])[0]}
        except HistoryError as exc:
            raise UsageError(str(exc)) from exc
        finally:
            store.close()

    def api_snapshot(self, params: dict) -> dict:
        """The raw node, edge and reach changes of one snapshot."""
        from phrour_repograph.history import HistoryError

        if not self.history.exists():
            raise UsageError("no history.db; run: phrour-repograph record")
        store = self._history()
        try:
            return store.snapshot_changes(_int(params, "id", 0, 1, 2**62), repo=_str(params, "repo"),
                                          limit=_int(params, "limit", 300, 1, 2000))
        except HistoryError as exc:
            raise UsageError(str(exc)) from exc
        finally:
            store.close()

    def api_recent(self, params: dict) -> dict:
        """Atlas node keys changed in the last `hours`, with +/-/~ counts: the atlas change overlay."""
        hours = _int(params, "hours", 24, 1, 24 * 90)
        if not self.history.exists():
            return {"hours": hours, "owners": {}}
        from phrour_repograph.history import parse_since

        store = self._history()
        try:
            return {"hours": hours, "owners": store.recent_owners(parse_since(f"{hours}h"))}
        finally:
            store.close()

    def api_lastchange(self, params: dict) -> dict:
        """The files the newest recorded change to one repository touched: the Impact shortcut."""
        repo = _str(params, "repo", required=True)
        if not self.history.exists():
            return {"snapshot": None, "taken": None, "files": []}
        store = self._history()
        try:
            return store.last_changed_files(repo)
        finally:
            store.close()

    def api_atlas(self, params: dict) -> dict:
        """The whole store folded to modules and security kinds (see `ui/atlas.py`)."""
        from phrour_repograph.ui.atlas import build_atlas

        repo = _str(params, "repo")
        cache_key = (self._fingerprint(self.db), repo)
        cached = self._atlas_cache.get(cache_key)
        if cached is not None:
            return cached
        graph = self._graph()
        try:
            data = build_atlas(graph.conn, repo)
        finally:
            graph.close()
        self._atlas_cache = {cache_key: data}
        return data

    def api_observed(self, params: dict) -> dict:
        """What Photophore imports put in the store: the same summary as `observed --json`."""
        from phrour_repograph.photophore_bridge import observed_report

        graph = self._graph()
        try:
            return observed_report(graph.conn)
        finally:
            graph.close()

    def api_reach(self, params: dict) -> dict:
        """The bridge reach document for one repository: endpoint-to-dependency chains."""
        from phrour_repograph.bridge import BridgeError, build_reach

        repo = _str(params, "repo", required=True)
        depth = _int(params, "depth", 8, 1, 12)
        graph = self._graph()
        try:
            try:
                return build_reach(graph, repo, max_depth=depth)
            except BridgeError as exc:
                raise UsageError(str(exc)) from exc
        finally:
            graph.close()

    def handle(self, route: str, params: dict) -> dict | list:
        handler = getattr(self, "api_" + route.replace("-", "_"), None)
        if handler is None:
            raise LookupError(route)
        return handler(params)

    def api_stats(self, params: dict) -> dict:
        graph = self._graph()
        try:
            stats = graph.stats()
            stats["tool_version"] = graph.meta_value("tool_version")
        finally:
            graph.close()
        stats["layers"] = {
            "observations": self.observations.exists(),
            "vectors": self.vectors.exists(),
        }
        stats["store_sha256"] = _file_sha(self.db)
        return stats

    def api_search(self, params: dict) -> dict:
        text = _str(params, "q", required=True)
        limit = _int(params, "limit", 40, 1, MAX_LIMIT)
        mode = _str(params, "mode") or "text"
        graph = self._graph()
        try:
            if mode == "semantic":
                from phrour_repograph.vectors import VectorError, VectorStore

                try:
                    store = VectorStore(self.vectors, readonly=True)
                except VectorError as exc:
                    raise UsageError(str(exc)) from exc
                try:
                    hits = store.search(text, limit=limit)
                except VectorError as exc:
                    raise UsageError(str(exc)) from exc
                finally:
                    store.close()
                results = []
                for hit in hits:
                    node = graph.get(hit["key"])
                    if node:
                        results.append(_summary(node) | {"score": hit["score"], "label": "ranked"})
                return {"mode": "semantic", "results": results}
            if mode != "text":
                raise UsageError("mode must be text or semantic")
            if graph.fts_enabled:
                nodes = graph.search_text(text, limit=limit)
            else:
                nodes = graph.query(name=text, limit=limit)
            return {"mode": "text", "results": [_summary(node) for node in nodes]}
        finally:
            graph.close()

    def api_node(self, params: dict) -> dict:
        key = _str(params, "key", required=True)
        graph = self._graph()
        try:
            node = graph.get(key)
            if node is None:
                raise UsageError(f"unknown node: {key}")
            out_edges = graph.neighbors(key, "out")
            in_edges = graph.neighbors(key, "in")
        finally:
            graph.close()

        def edges(items: list[dict]) -> list[dict]:
            rows = []
            for item in items:
                edge = item.get("edge") or {}
                rows.append({
                    "kind": edge.get("kind"),
                    "provenance": edge.get("provenance"),
                    "confidence": edge.get("confidence"),
                    "node": _summary(item.get("node")) or {"key": item.get("key")},
                })
            return sorted(rows, key=lambda r: (r["kind"] or "", r["node"].get("key") or ""))

        return {"node": node | {"security": is_security_highlight(node)}, "out": edges(out_edges), "in": edges(in_edges)}

    def api_neighborhood(self, params: dict) -> dict:
        """Nodes and edges within `depth` of `key`, both directions, capped at `limit` nodes."""
        key = _str(params, "key", required=True)
        depth = _int(params, "depth", 1, 1, 3)
        limit = _int(params, "limit", 150, 10, MAX_LIMIT)
        graph = self._graph()
        try:
            root = graph.get(key)
            if root is None:
                raise UsageError(f"unknown node: {key}")
            nodes = {key: root}
            edges: set[tuple[str, str, str, str]] = set()
            frontier = [key]
            for _ in range(depth):
                nxt = []
                for current in sorted(frontier):
                    for direction in ("out", "in"):
                        for item in graph.neighbors(current, direction):
                            other = item.get("node")
                            edge = item.get("edge") or {}
                            if other is None:
                                continue
                            if other["key"] not in nodes:
                                if len(nodes) >= limit:
                                    continue
                                nodes[other["key"]] = other
                                nxt.append(other["key"])
                            edges.add((edge.get("src"), edge.get("dst"), edge.get("kind"), edge.get("provenance")))
                frontier = nxt
        finally:
            graph.close()
        return {
            "root": key,
            "truncated": len(nodes) >= limit,
            "nodes": [_summary(nodes[k]) for k in sorted(nodes)],
            "edges": [
                {"src": s, "dst": d, "kind": k, "provenance": p}
                for s, d, k, p in sorted(e for e in edges if e[0] in nodes and e[1] in nodes)
            ],
        }

    def api_paths(self, params: dict) -> dict:
        src = _str(params, "src", required=True)
        dst = _str(params, "dst", required=True)
        depth = _int(params, "depth", 4, 1, 6)
        graph = self._graph()
        try:
            found = graph.paths(src, dst, max_depth=depth, limit=20)
        finally:
            graph.close()
        return {"src": src, "dst": dst, "paths": found}

    def api_impact(self, params: dict) -> dict:
        repo = _str(params, "repo", required=True)
        # A change set can name many files: a longer limit here, and a cap on the count.
        raw = _str(params, "files", required=True, limit=30000) or ""
        files = [item for item in raw.replace("\n", ",").split(",") if item.strip()]
        if len(files) > MAX_IMPACT_FILES:
            raise UsageError(f"at most {MAX_IMPACT_FILES} files per walk; got {len(files)}")
        depth = _int(params, "depth", 2, 1, 5)
        graph = self._graph()
        try:
            result = analyze(graph, repo, [item.strip() for item in files], depth=depth)
        finally:
            graph.close()
        data = result.as_dict()
        data["highlighted"] = list(result.highlighted)
        return data

    def api_lens(self, params: dict) -> dict:
        repo = _str(params, "repo")
        limit = _int(params, "limit", 200, 1, MAX_LIMIT)
        graph = self._graph()
        try:
            groups = {}
            for kind in sorted(HIGHLIGHT_KINDS):
                items = graph.query(kind=kind, repo=repo, limit=limit)
                if items:
                    groups[kind] = [_summary(node) for node in sorted(items, key=lambda n: (n["name"], n["key"]))]
        finally:
            graph.close()
        return {"repo": repo, "groups": groups}

    def api_advisories(self, params: dict) -> dict:
        """Vulnerability nodes and what they affect (filled by `import-findings`).

        `affects` stays the node summary list. `facts` carries the ExploitGraph answer per
        affected dependency: the classification, the code evidence level and where it came from.
        """
        graph = self._graph()
        try:
            rows = []
            for node in graph.query(kind="vulnerability", limit=MAX_LIMIT):
                affects = []
                facts = {}
                for item in graph.neighbors(node["key"], "out", kinds=["affects"]):
                    affected = item.get("node")
                    if not affected:
                        continue
                    affects.append(_summary(affected))
                    attrs = (item.get("edge") or {}).get("attrs") or {}
                    facts[affected["key"]] = {
                        key: attrs.get(key)
                        for key in (
                            "classification",
                            "code_evidence",
                            "installed_version",
                            "services",
                            "source",
                            "source_file",
                            "engine_version",
                            "record_id",
                        )
                        if attrs.get(key) is not None
                    }
                rows.append({"node": _summary(node), "attrs": node.get("attrs") or {}, "affects": affects, "facts": facts})
        finally:
            graph.close()
        return {"advisories": sorted(rows, key=lambda r: r["node"]["key"])}

    def api_map(self, params: dict) -> dict:
        """Graph hosts and services, joined with the newest `observe` run.

        `source` names who owns the network answer: `photophore` when the store holds an imported
        inventory, `observe` when only our own probes are here, `none` while neither has run.
        Photophore wins, because `up` freezes `observe` while its inventory is present.
        """
        from phrour_repograph.observe import ObservationStore, host_status
        from phrour_repograph.photophore_bridge import has_observed_inventory

        samples = _int(params, "history", 24, 0, 200)
        graph = self._graph()
        try:
            assets = []
            for kind in ("host", "service", "container"):
                for node in graph.query(kind=kind, limit=MAX_LIMIT):
                    ports = []
                    for item in graph.neighbors(node["key"], "out", kinds=["exposes"]):
                        other = item.get("node")
                        if other and other.get("kind") == "port":
                            ports.append(other["name"])
                    assets.append(_summary(node) | {"ports": sorted(ports)})
            photophore = has_observed_inventory(graph.conn)
        finally:
            graph.close()
        live: dict = {"run": None, "hosts": []}
        if self.observations.exists():
            store = ObservationStore(self.observations, readonly=True)
            try:
                latest = store.latest()
                hosts = host_status(latest["observations"])
                for host in hosts:
                    for port in host.get("ports", []):
                        rows = store.history(host["target"], port["port"], samples) if samples else []
                        # Oldest first; [state, latency_ms] pairs keep the answer small.
                        port["history"] = [[r["state"], r["latency_ms"]] for r in reversed(rows)]
                runs = store.conn.execute(
                    "SELECT COUNT(*) FROM runs WHERE finished IS NOT NULL"
                ).fetchone()[0]
            finally:
                store.close()
            live = {"run": latest["run"], "hosts": hosts, "runs": runs}
        if photophore:
            source = "photophore"
        elif live.get("run") is not None or live.get("runs"):
            source = "observe"
        else:
            source = "none"
        return {"assets": sorted(assets, key=lambda a: a["key"]), "live": live, "source": source}

    # ---------- posture: the whole store as one exposure picture ----------
    def _repo_reach(self, graph: Graph, repo: str) -> dict | None:
        """One repository's reach, folded to what the radar draws. Cached per repository on its
        newest indexed_at, so a save in one repository recomputes only that one."""
        from phrour_repograph.bridge import BridgeError, build_reach

        stamp = graph.conn.execute("SELECT MAX(indexed_at) FROM files WHERE repo = ?", (repo,)).fetchone()[0] or ""
        hit = self._reach_cache.get(repo)
        if hit and hit[0] == stamp:
            return hit[1]
        try:
            doc = build_reach(graph, repo, max_depth=8)
        except BridgeError:
            return None
        chains: dict[str, int] = {}
        for start in doc.get("starts", []):
            for chain in start.get("chains", []) or []:
                chains[chain.get("package", "")] = chains.get(chain.get("package", ""), 0) + 1
        summary = {
            "repo": repo,
            "starts": len(doc.get("starts", [])),
            "packages": [
                {"key": p["key"], "name": p["name"], "evidence": p.get("evidence") or "not-imported",
                 "uses": len(p.get("uses") or []), "importers": len(p.get("importers") or [])}
                for p in doc.get("packages", [])
            ],
        }
        self._reach_cache[repo] = (stamp, summary)
        return summary

    def api_posture(self, params: dict) -> dict:
        """Per repository: entry points and each package's closest evidence to them; advisories on
        those packages; host status; event counts for the last 24 hours. Read-only.

        The fold is serialized: while the start-up warm-up runs, a page request waits for it and
        then reads the cache, instead of folding every repository a second time."""
        with self._posture_lock:
            return self._posture(params)

    def _posture(self, params: dict) -> dict:
        from phrour_repograph.history import parse_since
        from phrour_repograph.observe import ObservationStore, host_status

        started = time.monotonic()
        graph = self._graph()
        try:
            repos = [r for r in graph.stats()["repos"] if r]
            only = _str(params, "repo")
            rows = [row for repo in repos if not only or repo == only
                    if (row := self._repo_reach(graph, repo)) is not None]
            vulnerable: dict[str, list[str]] = {}
            for node in graph.query(kind="vulnerability", limit=MAX_LIMIT):
                for item in graph.neighbors(node["key"], "out", kinds=["affects"]):
                    if item.get("node"):
                        vulnerable.setdefault(item["node"]["key"], []).append(node["name"])
        finally:
            graph.close()
        hosts = {"up": 0, "down": 0, "total": 0, "down_names": []}
        if self.observations.exists():
            store = ObservationStore(self.observations, readonly=True)
            try:
                for host in host_status(store.latest()["observations"]):
                    hosts["total"] += 1
                    # Anything but "up" (no-answer, denied, unknown) is a host that did not answer.
                    if host["status"] == "up":
                        hosts["up"] += 1
                    else:
                        hosts["down"] += 1
                        hosts["down_names"].append(host.get("name") or host["target"])
            finally:
                store.close()
        events = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        if self.history.exists():
            hist = self._history()
            try:
                for event in hist.events(since=parse_since("24h"), limit=1000):
                    events[event["severity"]] = events.get(event["severity"], 0) + 1
            finally:
                hist.close()
        for row in rows:
            for package in row["packages"]:
                package["advisories"] = vulnerable.get(package["key"], [])
        return {"repos": rows, "hosts": hosts, "events_24h": events,
                "ms": int((time.monotonic() - started) * 1000)}

    # ---------- review from the page ----------
    def _git_root(self, repo: str) -> Path:
        graph = self._graph()
        try:
            roots = graph.repo_roots(repo)
        finally:
            graph.close()
        for root in roots:
            if (Path(root) / ".git").exists():
                return Path(root)
        raise UsageError(f"{repo} has no git working tree on this machine")

    def api_refs(self, params: dict) -> dict:
        """Branches of one repository, newest commit first, for the review pickers. Runs read-only git."""
        import subprocess

        repo = _str(params, "repo", required=True)
        root = self._git_root(repo)
        fmt = "%(refname:short)%09%(committerdate:iso-strict)%09%(subject)"
        out = subprocess.run(
            ["git", "-C", str(root), "for-each-ref", "--sort=-committerdate", "--count=60", f"--format={fmt}",
             "refs/heads", "refs/remotes"], capture_output=True, text=True, check=False,
        )
        if out.returncode != 0:
            raise UsageError("git for-each-ref failed: " + out.stderr.strip()[:200])
        current = subprocess.run(["git", "-C", str(root), "branch", "--show-current"],
                                 capture_output=True, text=True, check=False).stdout.strip()
        refs = []
        for line in out.stdout.splitlines():
            name, when, subject = (line.split("\t", 2) + ["", ""])[:3]
            if name.endswith("/HEAD") or name == "origin":
                continue
            refs.append({"name": name, "date": when, "subject": subject[:120]})
        default = next((r["name"] for r in refs if r["name"] in ("origin/main", "main", "origin/master", "master")), None)
        return {"repo": repo, "current": current, "default": default, "refs": refs}

    def api_review(self, params: dict) -> dict:
        """Start or poll a `review` of BASE...HEAD. The first call starts a job; later calls with the
        same commits return its state. It indexes two commits in a temporary folder and caches
        the base store under the user cache; it never writes the graph or the work tree.

        Jobs are keyed on the resolved commits, so a push to a branch gives a new review. At most
        MAX_REVIEW_JOBS jobs wait or run at once; another new job is refused (BusyError, 429)."""
        from phrour_repograph.review import ReviewError, _resolve

        repo = _str(params, "repo", required=True)
        base = _str(params, "base", required=True)
        head = _str(params, "head") or "HEAD"
        for ref in (base, head):
            if not REF_RE.match(ref) or ".." in ref:
                raise UsageError(f"not a plain git ref: {ref!r}")
        merge_base = (_str(params, "mode") or "pr") == "pr"
        root = self._git_root(repo)
        try:
            base_sha, head_sha = _resolve(root, base + ("..." if merge_base else ""), head)
        except ReviewError as exc:
            raise UsageError(str(exc)) from exc
        key = (repo, base_sha, head_sha)
        with self._jobs_lock:
            job = self._jobs.get(key)
            if job is None or (job["state"] in ("done", "error") and _str(params, "rerun") == "1"):
                busy = sum(1 for j in self._jobs.values() if j["state"] in ("queued", "running"))
                if busy >= MAX_REVIEW_JOBS:
                    raise BusyError("a review is already running; try again when it finishes")
                job = {"state": "queued", "started": time.time(), "repo": repo, "base": base, "head": head,
                       "base_sha": base_sha, "head_sha": head_sha}
                self._jobs.pop(key, None)  # a re-run moves to the newest end of the list
                self._jobs[key] = job
                # Drop the oldest finished jobs; a waiting or running job is never dropped.
                for old in [k for k, j in self._jobs.items() if j["state"] in ("done", "error")][:max(0, len(self._jobs) - 12)]:
                    del self._jobs[old]
                threading.Thread(target=self._run_review, args=(key, job, root), daemon=True).start()
            view = dict(job)  # copied under the lock: the worker replaces the job, never edits it in place
        view["elapsed"] = round(time.time() - view["started"], 1)
        return view

    def _finish(self, key: tuple, job: dict, **changes) -> dict:
        new = {**job, **changes}
        with self._jobs_lock:
            if self._jobs.get(key) is job:
                self._jobs[key] = new
        return new

    def _run_review(self, key: tuple, job: dict, root: Path) -> None:
        from phrour_repograph.review import ReviewError, default_cache, run_review, to_markdown
        from phrour_repograph.trust import TrustConfigError, load_trust

        with self._review_slot:
            job = self._finish(key, job, state="running")
            try:
                # The resolved commits, so the answer matches the key even if a branch moves meanwhile.
                review = run_review(root, job["base_sha"], job["head_sha"],
                                    trust=load_trust(None, []), repo=job["repo"], cache=default_cache())
                self._finish(key, job, state="done", result=review.to_dict(), markdown=to_markdown(review))
            except (ReviewError, TrustConfigError, ValueError, OSError) as exc:
                self._finish(key, job, state="error", error=str(exc)[:500])
            except Exception as exc:  # noqa: BLE001 - the page gets a message, the log gets the detail
                sys.stderr.write(f"serve-ui: review failed: {exc!r}\n")
                self._finish(key, job, state="error", error="review failed, see the server log")

    def api_repos(self, params: dict) -> dict:
        graph = self._graph()
        try:
            return {"repos": graph.stats()["repos"]}
        finally:
            graph.close()


def _warm(app: App) -> None:
    try:
        app.api_posture({})
    except Exception as exc:  # noqa: BLE001 - a cold cache is not an error
        sys.stderr.write(f"serve-ui: posture warm-up skipped: {exc!r}\n")


def _file_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _static(name: str) -> bytes:
    return resources.files("phrour_repograph.ui").joinpath(name).read_bytes()


def make_handler(app: App, allowed_hosts: set[str]):
    class Handler(BaseHTTPRequestHandler):
        server_version = "phrour-repograph-ui"
        sys_version = ""

        def log_message(self, fmt, *args):  # stderr only, one line per request
            line = fmt % args
            # An open page polls /api/pulse every 5 s; log it only when it is not a plain 200.
            if "/api/pulse" in line and " 200 " in line:
                return
            sys.stderr.write("serve-ui: " + line + "\n")

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host.startswith("["):
                name = host.split("]")[0] + "]"
            else:
                name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            return name in allowed_hosts

        def _send(self, status: int, body: bytes, ctype: str, head: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _json(self, status: int, data, head: bool = False) -> None:
            body = json.dumps(data, sort_keys=True, default=str).encode()
            self._send(status, body, "application/json", head)

        def do_HEAD(self):
            self._dispatch(head=True)

        def do_GET(self):
            self._dispatch(head=False)

        def _dispatch(self, head: bool) -> None:
            if not self._host_ok():
                self._json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "host not allowed"}, head)
                return
            parts = urlsplit(self.path)
            if parts.path in STATIC:
                name, ctype = STATIC[parts.path]
                self._send(HTTPStatus.OK, _static(name), ctype, head)
                return
            if not parts.path.startswith("/api/"):
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"}, head)
                return
            try:
                params = parse_qs(parts.query, keep_blank_values=False, max_num_fields=20)
            except ValueError:
                self._json(HTTPStatus.BAD_REQUEST, {"error": "too many query fields"}, head)
                return
            route = parts.path[len("/api/"):]
            if route in GIT_ROUTES:
                # These run git. A HEAD request, a request another site made the browser send
                # (an <img> or a link), and a request with no fetch metadata at all must not
                # start work. "none" is the user opening the URL from the address bar.
                site = self.headers.get("Sec-Fetch-Site")
                if head or site not in ("same-origin", "none"):
                    self._json(HTTPStatus.FORBIDDEN, {"error": "same-origin GET only"}, head)
                    return
            try:
                data = app.handle(route, params)
            except BusyError as exc:
                self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)}, head)
            except LookupError:
                self._json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"}, head)
            except (UsageError, ValueError) as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)}, head)
            except Exception as exc:  # noqa: BLE001 - never leak a traceback to the page
                sys.stderr.write(f"serve-ui: error on {parts.path}: {exc!r}\n")
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error, see server log"}, head)
            else:
                self._json(HTTPStatus.OK, data, head)

        def _refuse(self):
            self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "read-only: GET and HEAD only"})

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    return Handler


def build_server(db: str | Path, host: str = "127.0.0.1", port: int = 8765,
                 allow_hosts: list[str] | None = None, observations=None, vectors=None) -> ThreadingHTTPServer:
    bind = check_bind(host)
    if not Path(db).exists():
        raise UsageError(f"no such database: {db}; run: phrour-repograph index")
    Graph.open_readonly(db).close()  # fail now on a bad or foreign store
    app = App(db, observations, vectors)
    allowed = {"localhost", "127.0.0.1", "[::1]"} | {h.strip().lower() for h in (allow_hosts or []) if h.strip()}
    server = ThreadingHTTPServer((bind, port), make_handler(app, allowed))
    # The radar's first answer folds every repository (seconds on a large store): start it now.
    threading.Thread(target=_warm, args=(app,), daemon=True).start()
    server.daemon_threads = True
    return server


def serve(db, host="127.0.0.1", port=8765, allow_hosts=None, observations=None, vectors=None) -> int:
    server = build_server(db, host, port, allow_hosts, observations, vectors)
    bound = server.server_address
    sys.stderr.write(f"serve-ui: http://{bound[0]}:{bound[1]}/ (read-only, pid {os.getpid()})\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
