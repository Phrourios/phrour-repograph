"""The atlas: the whole store folded to a graph a screen can draw.

A store holds tens of thousands of nodes (files, functions, tests, docs). The atlas keeps the
nodes a reviewer navigates by (repositories, modules, dependencies, endpoints, rules and the
other security kinds) and folds every other node into the module that defines it. Each edge
between two folded nodes becomes one weighted atlas edge per kind, so 2,000 function calls
between two modules draw as one `calls` edge with weight 2,000.

Read-only and deterministic: the same store gives byte-identical JSON. No edge is invented:
an atlas edge exists only when at least one store edge exists between members of its two ends,
and it is `observed` when at least one of those store edges is observed.
"""

from __future__ import annotations

import json
from collections import defaultdict

from phrour_repograph.impact import is_security_highlight

# Kinds that stay as their own atlas node. Everything else folds into its defining module.
KEEP_KINDS = frozenset({
    "repository", "module", "dependency", "endpoint", "rule", "technique", "image",
    "vulnerability", "service", "host", "container", "port", "identity", "control",
})
# Kinds folded into a module and counted on it.
COUNTED = ("function", "class", "test")
# Structural edges: shown as membership, not as atlas edges.
STRUCTURAL = frozenset({"contains", "defines"})


def _attrs(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw or "{}", strict=False)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def fold_index(conn):
    """Load the store and return (nodes, edges, owner): owner(key) is the atlas node a key folds into."""
    nodes: dict[str, dict] = {}
    for key, kind, name, node_repo, path, line, attrs in conn.execute(
        "SELECT key, kind, name, repo, path, line, attrs FROM nodes ORDER BY key"
    ):
        nodes[key] = {"key": key, "kind": kind, "name": name, "repo": node_repo, "path": path,
                      "line": line, "attrs": attrs}

    # parent[x] = the node that defines x (module, class or file); file -> module it defines.
    parent: dict[str, str] = {}
    file_module: dict[str, str] = {}
    edges = conn.execute(
        "SELECT src, dst, kind, provenance FROM edges ORDER BY src, dst, kind, path"
    ).fetchall()
    for src, dst, kind, _prov in edges:
        if kind != "defines" or src not in nodes or dst not in nodes:
            continue
        if nodes[src]["kind"] == "file" and nodes[dst]["kind"] == "module":
            file_module.setdefault(src, dst)
        parent.setdefault(dst, src)

    repo_key = {n["repo"]: k for k, n in nodes.items() if n["kind"] == "repository"}
    owner_cache: dict[str, str | None] = {}

    def owner(key: str) -> str | None:
        if key in owner_cache:
            return owner_cache[key]
        seen = []
        current: str | None = key
        result: str | None = None
        while current is not None and current not in seen and len(seen) < 32:
            seen.append(current)
            node = nodes.get(current)
            if node is None:
                break
            if node["kind"] in KEEP_KINDS:
                result = current
                break
            if node["kind"] == "file":
                result = file_module.get(current) or repo_key.get(node["repo"])
                break
            current = parent.get(current)
        for item in seen:
            owner_cache[item] = result
        return result

    return nodes, edges, owner


def build_atlas(conn, repo: str | None = None) -> dict:
    """Fold the store behind `conn` (a read-only sqlite3 connection) into the atlas."""
    nodes, edges, owner = fold_index(conn)
    repo_key = {n["repo"]: k for k, n in nodes.items() if n["kind"] == "repository"}

    def in_scope(key: str) -> bool:
        node = nodes[key]
        # Shared kinds (dependencies, techniques) have no repo of their own: keep them when
        # an edge from the selected repo reaches them.
        return repo is None or node["repo"] == repo or node["repo"] == ""

    counts: dict[str, dict[str, int]] = defaultdict(lambda: {kind: 0 for kind in COUNTED})
    for key, node in nodes.items():
        if node["kind"] in COUNTED:
            own = owner(key)
            if own is not None:
                counts[own][node["kind"]] += 1

    folded: dict[tuple[str, str, str], dict] = {}
    for src, dst, kind, prov in edges:
        if src not in nodes or dst not in nodes:
            continue
        if kind in STRUCTURAL and nodes[dst]["kind"] not in KEEP_KINDS - {"module"}:
            continue
        a, b = owner(src), owner(dst)
        if a is None or b is None or a == b:
            continue
        if repo is not None and nodes[a]["repo"] != repo and nodes[b]["repo"] != repo:
            continue
        item = folded.setdefault((a, b, kind), {"weight": 0, "observed": 0})
        item["weight"] += 1
        if prov == "observed":
            item["observed"] += 1

    used: set[str] = set()
    out_edges = []
    for (a, b, kind), item in sorted(folded.items()):
        if not (in_scope(a) or in_scope(b)):
            continue
        used.update((a, b))
        out_edges.append({
            "src": a, "dst": b, "kind": kind, "weight": item["weight"],
            "provenance": "observed" if item["observed"] else "inferred",
        })

    # Membership: every kept node of a repository hangs off that repository.
    for key in sorted(nodes):
        node = nodes[key]
        if node["kind"] not in KEEP_KINDS or node["kind"] == "repository":
            continue
        if repo is not None and node["repo"] != repo:
            continue
        home = repo_key.get(node["repo"])
        if home is None:
            continue
        used.update((home, key))
        out_edges.append({"src": home, "dst": key, "kind": "member", "weight": 1, "provenance": "observed"})

    if repo is not None and repo in repo_key:
        used.add(repo_key[repo])

    degree: dict[str, int] = defaultdict(int)
    for edge in out_edges:
        degree[edge["src"]] += 1
        degree[edge["dst"]] += 1

    out_nodes = []
    for key in sorted(used):
        node = nodes[key]
        attrs = _attrs(node["attrs"])
        size = counts.get(key, {kind: 0 for kind in COUNTED})
        entry = {
            "key": key, "kind": node["kind"], "name": node["name"], "repo": node["repo"],
            "path": node["path"], "line": node["line"],
            "security": is_security_highlight(node | {"attrs": attrs}),
            "functions": size["function"], "classes": size["class"], "tests": size["test"],
            "degree": degree[key],
        }
        if node["kind"] == "vulnerability":
            entry["level"] = attrs.get("level")
        out_nodes.append(entry)

    kinds: dict[str, int] = defaultdict(int)
    for edge in out_edges:
        kinds[edge["kind"]] += 1
    return {
        "repo": repo,
        "nodes": out_nodes,
        "edges": sorted(out_edges, key=lambda e: (e["src"], e["dst"], e["kind"])),
        "edge_kinds": dict(sorted(kinds.items())),
        "folded": sum(1 for n in nodes.values() if n["kind"] not in KEEP_KINDS),
    }
