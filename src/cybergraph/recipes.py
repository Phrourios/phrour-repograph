"""Deterministic query recipes over the graph.

Each recipe answers one recurring review question from stored edges only. No model, no ranking,
no network: the same graph gives the same answer every time. Every result carries the keys it was
derived from, so a reader can replay it.
"""

from __future__ import annotations

from .graph import Graph
from .select_tests import select

MAX_NODES = 1_000_000
TEST_PREFIXES = ("tests/", "test/", "test_", "tests_")


def _summary(node: dict) -> dict:
    return {
        "key": node["key"],
        "kind": node["kind"],
        "name": node["name"],
        "repo": node.get("repo"),
        "path": node.get("path"),
        "line": node.get("line"),
    }


def technique_key(technique: str) -> str:
    """Accept `T1059`, `TA0001` or a full key and return the graph key."""
    value = technique.strip()
    if value.startswith("technique:"):
        return value
    return f"technique:MITRE:{value}"


def detections(graph: Graph, technique: str) -> dict:
    """Return the rules that declare a `detects` edge to one technique."""
    key = technique_key(technique)
    node = graph.get(key)
    rules = []
    for item in graph.neighbors(key, "in", kinds=["detects"]):
        rule = item["node"]
        if rule is None or rule["kind"] != "rule":
            continue
        entry = _summary(rule)
        attrs = rule.get("attrs") or {}
        entry["tags"] = attrs.get("tags", [])
        entry["format"] = attrs.get("format")
        rules.append(entry)
    rules.sort(key=lambda item: item["key"])
    return {"technique": key, "known": node is not None, "rules": rules}


def tests_for(graph: Graph, key: str, max_depth: int = 3) -> dict:
    """Return the tests whose outgoing walk reaches one key."""
    node = graph.get(key)
    if node is None:
        return {"key": key, "known": False, "tests": []}
    tests = select(graph, [key], max_depth=max_depth)
    return {"key": key, "known": True, "tests": tests}


def uncovered(graph: Graph, limit: int = 100) -> dict:
    """Return modules that no test imports, as a static lower bound on coverage.

    A module counts as imported by a test when a `tests` edge from a test node reaches it. This
    cannot see calls through attributes, fixtures or dynamic imports, so an entry is a question
    for a reviewer, not proof that no test exercises the module.
    """
    modules = graph.query(kind="module", limit=MAX_NODES)
    items = []
    for module in modules:
        path = module.get("path") or ""
        if path.startswith(TEST_PREFIXES):
            continue
        if path.endswith(("__init__.py", "__main__.py")):
            continue
        importers = [
            item
            for item in graph.neighbors(module["key"], "in", kinds=["tests"])
            if item["node"] is not None and item["node"]["kind"] == "test"
        ]
        if importers:
            continue
        functions = [
            item
            for item in graph.neighbors(module["key"], "out", kinds=["defines"])
            if item["node"] is not None and item["node"]["kind"] in {"function", "class"}
        ]
        entry = _summary(module)
        entry["functions"] = len(functions)
        items.append(entry)
    items.sort(key=lambda item: (item.get("path") or "", item["key"]))
    shown = items[: max(0, limit)]
    return {
        "modules": len(modules),
        "uncovered": len(items),
        "shown": len(shown),
        "items": shown,
    }
