"""Pick the tests that reach a changed node.

The python indexer links each test node to the modules it imports with a `tests` edge. Tests do
not point at individual functions, so this module walks forward from every test and keeps the
tests that reach a changed key within a bounded depth. Each selection carries the key chain that
justifies it.
"""

from __future__ import annotations

from .graph import Graph


def _walk_from(graph: Graph, test_key: str, targets: set[str], max_depth: int) -> tuple[str, list[str]] | None:
    """Return (changed_key, chain) for the nearest target reached from one test, or None."""
    seen = {test_key}
    queue: list[tuple[str, list[str]]] = [(test_key, [test_key])]
    while queue:
        key, chain = queue.pop(0)
        if len(chain) - 1 >= max_depth:
            continue
        for item in graph.neighbors(key, "out"):
            node = item["node"]
            if node is None or node["key"] in seen:
                continue
            next_chain = chain + [node["key"]]
            if node["key"] in targets:
                return node["key"], next_chain
            seen.add(node["key"])
            queue.append((node["key"], next_chain))
    return None


def select(graph: Graph, changed_keys: list[str], max_depth: int = 3) -> list[dict]:
    """Return the tests that reach any changed key through outgoing edges.

    Result items hold the test key and name, the test file path, the changed key it reaches,
    the distance and the full key chain. Sorted by test key.
    """
    if max_depth < 1:
        raise ValueError("max_depth must be at least 1")
    targets = set(changed_keys)
    if not targets:
        return []
    # Tests reach modules, not individual symbols. A changed file or symbol therefore counts as
    # reached when a test imports the module that holds it.
    for key in list(targets):
        node = graph.get(key)
        if not node or not node.get("path") or not node.get("repo"):
            continue
        file_key = f"file:{node['repo']}:{node['path']}"
        targets.add(file_key)
        for item in graph.neighbors(file_key, "out"):
            target = item["node"]
            if target is not None and target["kind"] == "module":
                targets.add(target["key"])
    selected: list[dict] = []
    for test in graph.query(kind="test", limit=100000):
        hit = _walk_from(graph, test["key"], targets, max_depth)
        if hit is None:
            continue
        changed_key, chain = hit
        selected.append(
            {
                "key": test["key"],
                "name": test["name"],
                "path": test.get("path"),
                "line": test.get("line"),
                "changed": changed_key,
                "depth": len(chain) - 1,
                "chain": chain,
            }
        )
    return sorted(selected, key=lambda item: item["key"])
