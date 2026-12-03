"""Every edge carries a provenance and a confidence, and the filters honour them."""

from __future__ import annotations

import json

import pytest

from phrour_repograph.graph import Graph
from phrour_repograph.impact import analyze
from phrour_repograph.index import index_repository

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))


@pytest.fixture()
def demo(tmp_path):
    root = tmp_path / "demo"
    root.mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "auth.py").write_text(
        "def login(user):\n    return user == 'admin'\n\n\ndef gate(user):\n    return login(user)\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_auth.py").write_text(
        "import auth\n\n\ndef test_gate():\n    assert auth.gate('admin')\n",
        encoding="utf-8",
    )
    (root / "docker-compose.yml").write_text(
        "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - '8080:80'\n",
        encoding="utf-8",
    )
    (root / "infra.tf").write_text(
        'resource "aws_instance" "web" {\n  ami = "ami-123"\n}\n\n'
        'resource "aws_security_group" "edge" {\n  vpc_id = "vpc-1"\n}\n\n'
        'resource "aws_instance" "other" {\n  vpc = aws_security_group.edge.id\n}\n',
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        "# Demo\n\nSee [the compose file](docker-compose.yml) and the prose mention of\nauth.py here.\n",
        encoding="utf-8",
    )
    store = Graph(tmp_path / "graph.db")
    index_repository(store, root, now="2026-12-03T00:00:00Z")
    yield store, root
    store.close()


def _edges(graph: Graph) -> list[dict]:
    rows = graph.conn.execute("SELECT src, dst, kind, provenance, confidence, attrs FROM edges").fetchall()
    return [dict(row) for row in rows]


def test_every_edge_carries_provenance_and_confidence(demo):
    graph, _ = demo
    edges = _edges(graph)
    assert edges
    for edge in edges:
        assert edge["provenance"] in {"observed", "inferred"}
        assert 0.0 < edge["confidence"] <= 1.0
        if edge["provenance"] == "inferred":
            assert edge["confidence"] < 1.0
            attrs = json.loads(edge["attrs"])
            assert attrs.get("heuristic") or attrs.get("recipe"), (
                f"unlabelled inference: {edge['kind']} {edge['src']} -> {edge['dst']}"
            )
        else:
            assert edge["confidence"] == 1.0


def test_heuristic_sources_are_labelled(demo):
    graph, _ = demo
    edges = _edges(graph)
    tests_edges = [e for e in edges if e["kind"] == "tests"]
    assert tests_edges
    module_level = [e for e in tests_edges if json.loads(e["attrs"]).get("heuristic")]
    symbol_level = [e for e in tests_edges if json.loads(e["attrs"]).get("recipe") == "TS-SYM-1"]
    assert module_level and symbol_level, "both granularities of tests edge must exist"
    for edge in module_level:
        assert edge["confidence"] == 0.8
        assert json.loads(edge["attrs"])["heuristic"] == "test-file-imports-module"
    for edge in symbol_level:
        assert edge["confidence"] >= 0.9
    tf_refs = [
        e
        for e in edges
        if e["kind"] == "references" and "aws_security_group.edge" in json.loads(e["attrs"]).get("terraform_reference", "")
    ]
    assert tf_refs, "terraform reference edge missing"
    documents = [e for e in edges if e["kind"] == "documents"]
    by_source = {json.loads(e["attrs"])["source"]: e for e in documents}
    assert by_source["link"]["confidence"] == 1.0
    assert by_source["path"]["confidence"] == 0.5
    assert json.loads(by_source["path"]["attrs"])["heuristic"] == "bare-path-mention"


def test_min_confidence_drops_edges_on_walk(demo):
    graph, _ = demo
    test_key = "symbol:demo:tests/test_auth.py#test_gate"
    loose = graph.walk(test_key, depth=1)
    # Two neighbours, each reached by its strongest edge: the symbol-level tests edge (0.95)
    # and the module-level tests edge (0.8) beating the 0.6 attribute reference to the module.
    assert sorted(item["edge"]["confidence"] for item in loose) == [0.8, 0.95]
    tight = graph.walk(test_key, depth=1, min_confidence=0.95)
    assert [item["edge"]["attrs"]["recipe"] for item in tight] == ["TS-SYM-1"]
    module_key = "module:demo:tests.test_auth"
    assert len(graph.walk(module_key, depth=2, min_confidence=0.95)) <= len(
        graph.walk(module_key, depth=2)
    )


def test_min_confidence_on_impact_and_cli(demo, capsys):
    graph, root = demo
    loose = analyze(graph, "demo", ["auth.py"], depth=2)
    tight = analyze(graph, "demo", ["auth.py"], depth=2, min_confidence=0.95)
    assert len(tight.affected) <= len(loose.affected)
    assert tight.as_dict()["min_confidence"] == 0.95
    with pytest.raises(ValueError):
        analyze(graph, "demo", ["auth.py"], min_confidence=1.5)


def test_min_confidence_rejects_bad_values(demo):
    graph, _ = demo
    with pytest.raises(ValueError):
        graph.neighbors("repo:demo", min_confidence=2.0)


def test_confidence_is_stable_across_runs(demo, tmp_path):
    graph, root = demo
    first = json.dumps(graph.export(), sort_keys=True)
    index_repository(graph, root, now="2026-12-03T00:00:00Z", force=True)
    second = json.dumps(graph.export(), sort_keys=True)
    assert first == second
