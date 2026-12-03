"""Change intelligence: which nodes a change touches and what depends on them.

The analysis is static. It reads the indexed graph and the git working tree. It never executes
the code it analyses.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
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
    depth: int = 2
    min_confidence: float = 0.0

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
    queue: list[tuple[str, list[str]]] = [(start, [start])]
    found: list[dict] = []
    while queue:
        key, trail = queue.pop(0)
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
            found.append(
                {
                    "node": target,
                    "depth": len(next_trail) - 1,
                    "via": next_trail,
                    "edge": edge,
                    "direction": direction,
                }
            )
            queue.append((target["key"], next_trail))
    return found


def analyze(
    graph: Graph,
    repo: str,
    files: list[str],
    depth: int = 2,
    *,
    with_tests: bool = True,
    min_confidence: float = 0.0,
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
    return impact


def visible_changed_keys(impact: Impact) -> list[str]:
    """Keys of the nodes that sit in a changed file."""
    return [item["key"] for item in impact.changed_nodes]


def _normalise(path: str | Path) -> str:
    text = str(path).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")
