"""Change intelligence: which nodes a change touches and what depends on them.

The analysis is static. It reads the indexed graph and the git working tree. It never executes
the code it analyses.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .graph import Graph
from .select_tests import select as select_tests

# Kinds that matter to a security reviewer when a change reaches them.
# A change that reaches an endpoint reaches the network: endpoints highlight.
HIGHLIGHT_KINDS = {"rule", "control", "identity", "vulnerability", "service", "endpoint"}

# Edges that point from a definition to the thing it defines. Walking them backwards adds noise
# (a changed function would reach its own file), so the walk ignores them in the reverse
# direction.
DEFINITION_EDGES = {"defines", "contains"}


@dataclass
class Impact:
    """One change impact result. Plain data so it serialises without helpers."""

    repo: str
    changed_files: list[str] = field(default_factory=list)
    changed_nodes: list[dict] = field(default_factory=list)
    affected: list[dict] = field(default_factory=list)
    tests: list[dict] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)
    blockers: list[dict] = field(default_factory=list)
    risk: dict = field(default_factory=dict)
    depth: int = 2
    min_confidence: float = 0.0
    stale_days: int = 30

    def as_dict(self) -> dict:
        return {
            "repo": self.repo,
            "depth": self.depth,
            "min_confidence": self.min_confidence,
            "changed_files": list(self.changed_files),
            "changed_nodes": list(self.changed_nodes),
            "affected": list(self.affected),
            "tests": list(self.tests),
            "unknowns": list(self.unknowns),
            "blockers": list(self.blockers),
            "risk": dict(self.risk),
            "stale_days": self.stale_days,
        }

    @property
    def highlighted(self) -> list[dict]:
        """Affected nodes a security reviewer must look at."""
        return [item for item in self.affected if item.get("security")]


def changed_files_from_git(root: str | Path, since: str = "HEAD") -> list[str]:
    """Return repo-relative paths changed between `since` and HEAD.

    Read-only: it runs `git diff --name-only <since>...HEAD` and nothing else.
    """
    root = Path(root).resolve()
    command = ["git", "-C", str(root), "diff", "--name-only", f"{since}...HEAD"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:  # pragma: no cover - git is present in the lab
        raise RuntimeError("git is not installed or not on PATH") from exc
    if result.returncode != 0:
        message = (result.stderr or result.stdout).strip() or "git diff failed"
        raise RuntimeError(f"git diff failed for {root} since {since}: {message}")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def is_security_highlight(node: dict) -> bool:
    """True when a node is a security-relevant endpoint or control."""
    kind = node.get("kind")
    if kind in HIGHLIGHT_KINDS:
        return True
    if kind == "function" and (node.get("attrs") or {}).get("entrypoint"):
        return True
    return False


def _node_summary(node: dict) -> dict:
    return {
        "key": node["key"],
        "kind": node["kind"],
        "name": node["name"],
        "path": node.get("path"),
        "line": node.get("line"),
        "security": is_security_highlight(node),
    }


def _walk_both(graph: Graph, start: str, depth: int, min_confidence: float = 0.0) -> list[dict]:
    """Breadth-first reachability in both directions, nearest first, with the full key path.

    Outgoing edges are always followed. Incoming edges are followed except for the definition
    edges, because those only lead back to a file that already contains the start node.
    """
    seen = {start}
    # weak: how many inferred edges the path has used; confidence: the lowest on the path.
    queue: list[tuple[str, list[str], int, float]] = [(start, [start], 0, 1.0)]
    found: list[dict] = []
    while queue:
        key, trail, weak, confidence = queue.pop(0)
        level = len(trail) - 1
        if level >= depth:
            continue
        for item in graph.neighbors(key, "both", min_confidence=min_confidence):
            edge = item["edge"]
            direction = item["direction"]
            if direction == "in" and edge["kind"] in DEFINITION_EDGES:
                continue
            target = item["node"]
            if target is None or target["key"] in seen:
                continue
            seen.add(target["key"])
            next_trail = trail + [target["key"]]
            next_weak = weak + (1 if edge.get("provenance") == "inferred" else 0)
            next_conf = min(confidence, float(edge.get("confidence") or 0.0))
            found.append(
                {
                    "node": target,
                    "depth": len(next_trail) - 1,
                    "via": next_trail,
                    "edge": edge,
                    "direction": direction,
                    "inferred_hops": next_weak,
                    "confidence": next_conf,
                }
            )
            queue.append((target["key"], next_trail, next_weak, next_conf))
    return found


def analyze(
    graph: Graph,
    repo: str,
    files: list[str],
    depth: int = 2,
    *,
    with_tests: bool = True,
    min_confidence: float = 0.0,
    stale_days: int = 30,
    now: datetime | None = None,
) -> Impact:
    """Analyse one change set against an indexed repo.

    `files` are repo-relative paths. The result lists the nodes in those files, every node
    reachable within `depth`, the tests that reach a changed node, and what could not be seen.
    Edges below `min_confidence` are not followed.
    """
    if depth < 1:
        raise ValueError("depth must be at least 1")
    if not 0.0 <= min_confidence <= 1.0:
        raise ValueError("min_confidence must be between 0 and 1")
    if stale_days < 0:
        raise ValueError("stale_days cannot be negative")
    impact = Impact(repo=repo, depth=depth, min_confidence=min_confidence)
    impact.changed_files = sorted({_normalise(path) for path in files if _normalise(path)})

    changed_nodes: list[dict] = []
    changed_keys: list[str] = []
    for path in impact.changed_files:
        nodes = graph.query(repo=repo, path=path, limit=10000)
        if not nodes:
            impact.unknowns.append(
                f"no indexed nodes for {path}; the file may be unsupported or not indexed yet"
            )
            continue
        for node in nodes:
            changed_nodes.append(_node_summary(node))
            changed_keys.append(node["key"])
    impact.changed_nodes = sorted(changed_nodes, key=lambda item: item["key"])

    seen_affected: set[str] = set(changed_keys)
    affected: list[dict] = []
    inferred_edges: set[tuple[str, str, str]] = set()
    for start in visible_changed_keys(impact):
        for hit in _walk_both(graph, start, depth, min_confidence):
            node = hit["node"]
            if node["key"] in seen_affected:
                continue
            seen_affected.add(node["key"])
            entry = _node_summary(node)
            entry["depth"] = hit["depth"]
            entry["via"] = hit["via"]
            entry["edge"] = hit["edge"]["kind"]
            entry["direction"] = hit["direction"]
            entry["inferred_hops"] = hit["inferred_hops"]
            entry["confidence"] = round(hit["confidence"], 2)
            affected.append(entry)
            if hit["edge"]["provenance"] == "inferred":
                inferred_edges.add((hit["edge"]["src"], hit["edge"]["dst"], hit["edge"]["kind"]))

    impact.affected = sorted(affected, key=lambda item: (item["depth"], item["key"]))
    if inferred_edges:
        impact.unknowns.append(
            f"{len(inferred_edges)} inferred edges appear in the impact paths; "
            "call resolution is partial and some dependents may be missing"
        )

    if with_tests and changed_keys:
        impact.tests = select_tests(graph, changed_keys)
    impact.stale_days = stale_days
    _judge(impact, graph, affected, inferred_edges, stale_days, now)
    return impact


def _file_ages(graph: Graph, repo: str, paths: list[str], now: datetime | None) -> dict[str, int]:
    """Days since each file was indexed. Missing files and unreadable timestamps are left out."""
    ages: dict[str, int] = {}
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    for start in range(0, len(paths), 500):
        chunk = paths[start:start + 500]
        marks = ",".join("?" * len(chunk))
        rows = graph.conn.execute(
            f"SELECT path, indexed_at FROM files WHERE repo = ? AND path IN ({marks})", (repo, *chunk),
        )
        for path, stamp in rows:
            try:
                seen = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            except (AttributeError, ValueError):
                continue
            ages[path] = max(0, (moment - seen.astimezone(timezone.utc)).days)
    return ages


# A security node reached along an inferred call is a blocker: the reviewer must confirm the call
# before the reach can be trusted. A plain module or function on an inferred edge is only a caveat.
STRONG_SECURITY = {"rule", "vulnerability", "endpoint", "control", "identity"}


def _judge(impact: Impact, graph: Graph, affected: list[dict], inferred_edges: set, stale_days: int,
           now: datetime | None) -> None:
    """Blockers (what must be proven first) and one risk level that states its reason.

    The idea comes from the BlastRadius project (docs/blastradius-alignment.md): a reach is only
    as good as its weakest evidence and its oldest input, and that must be said, not implied."""
    paths = sorted({p for p in impact.changed_files if p} | {n.get("path") for n in affected if n.get("path")})
    ages = _file_ages(graph, impact.repo, paths, now)
    stale = sorted(((p, d) for p, d in ages.items() if d >= stale_days), key=lambda item: -item[1])

    blockers: list[dict] = []
    for node in affected:
        if not node.get("security") or not node.get("inferred_hops"):
            continue
        hops = node["inferred_hops"]
        strong = node.get("kind") in STRONG_SECURITY
        blockers.append({
            "kind": "inferred-path",
            "severity": "high" if strong else "medium",
            "key": node["key"],
            "text": (f"The path to {node['name'] or node['key']} ({node.get('kind')}) uses {hops} inferred "
                     f"edge(s), with confidence {node.get('confidence')}. Call resolution is partial: "
                     "confirm the call before you rely on this reach."),
        })
    for path, days in stale[:5]:
        blockers.append({
            "kind": "stale-index", "severity": "medium", "key": path,
            "text": f"{path} was indexed {days} day(s) ago; re-index before trusting this reach.",
        })
    if len(stale) > 5:
        blockers.append({
            "kind": "stale-index", "severity": "medium",
            "text": f"{len(stale) - 5} more file(s) in this reach are older than {stale_days} days.",
        })

    high = [b for b in blockers if b["severity"] == "high"]
    if high:
        level = "high"
        reason = high[0]["text"]
    elif blockers:
        level = "medium"
        stale_n = sum(1 for b in blockers if b["kind"] == "stale-index")
        if stale_n:
            reason = f"{stale_n} file location(s) are older than {stale_days} days."
        else:
            reason = f"{len(blockers)} security node(s) are reached only through inferred edges."
    elif inferred_edges:
        level = "medium"
        reason = f"{len(inferred_edges)} inferred edge(s) sit on the reachable paths."
    else:
        level = "low"
        reason = "No weak evidence on the reachable paths."
    impact.blockers = blockers
    impact.risk = {
        "level": level, "reason": reason,
        "counts": {"blockers": len(blockers), "high": len(high), "stale_files": len(stale),
                   "inferred_edges": len(inferred_edges), "affected": len(affected)},
    }


def visible_changed_keys(impact: Impact) -> list[str]:
    """Keys of the nodes that sit in a changed file."""
    return [item["key"] for item in impact.changed_nodes]


def _normalise(path: str | Path) -> str:
    text = str(path).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")
