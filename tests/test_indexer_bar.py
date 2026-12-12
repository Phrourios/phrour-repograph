"""Indexer test bar (0.2.0 milestone 2).

Every indexer family has a positive fixture that pins the exact node kinds, edge kinds,
provenance and confidence it must emit, and a negative fixture that pins it to zero false
edges. Values are measured from `index_repository` runs, not from the README.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402

CORE = """def helper(x):
    return x


class Box:
    def open(self):
        return 1


helper(1)
"""
APP = """import pkg.core as core
from pkg.core import helper


def run():
    return core.Box()
"""
TEST_CORE = """from pkg.core import helper


def test_helper():
    assert helper(1) == 1
"""
NUMPYISH = """import numpy as np


def calc():
    return np.array([1])
"""
DOCKERFILE = "# a comment with FROM evil:latest and EXPOSE 6667\n# that must not become edges\n"
COMPOSE_LIKE = """services:
  api:
    image: ghcr.io/org/api:1
"""
NOT_COMPOSE = "services:\n  api:\n    image: ghcr.io/org/api:1\n"
PLAIN_YAML = "alpha: 1\nbeta:\n  - two\n"
TF = """resource "aws_instance" "web" {
  ami = "ami-1"
}
resource "aws_lb" "front" {
  name = "front"
  depends_on = [aws_instance.web]
}
"""
SIGMA_DETECTS = """title: Detect Shell
logsource:
  product: linux
detection:
  selection:
    EventID: 1
  condition: selection
tags:
  - attack.t1059
"""
SIGMA_NO_DETECTION = """title: Not Yet A Detector
logsource:
  product: linux
fields:
  - a
"""
GUIDE = "See pkg/core.py for the helper.\n\n```\nnot-a-real-file.py\n```\n\n"
GUIDE_URLS = "Read https://example.com/pkg/core.py and docs/../escape.py for context.\n"


def build(tmp_path: Path, files: dict[str, str], name: str = "demo") -> Graph:
    root = tmp_path / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    graph = Graph(tmp_path / f"{name}.db")
    index_repository(graph, root, now="2026-12-03T00:00:00Z")
    return graph


def edges(graph: Graph, kind: str) -> list[tuple[str, str, str, float]]:
    rows = graph.conn.execute(
        "SELECT src, dst, provenance, confidence FROM edges WHERE kind = ?"
        " ORDER BY src, dst",
        (kind,),
    ).fetchall()
    return [(r[0], r[1], r[2], r[3]) for r in rows]


def node_keys(graph: Graph, kind: str) -> set[str]:
    return {r[0] for r in graph.conn.execute("SELECT key FROM nodes WHERE kind = ?", (kind,))}


# -- python family ---------------------------------------------------------------


def test_python_positive_symbols_and_tests(tmp_path):
    graph = build(tmp_path, {
        "pkg/core.py": CORE,
        "pkg/app.py": APP,
        "tests/test_core.py": TEST_CORE,
    })
    try:
        assert {
            "module:demo:pkg.core",
            "module:demo:pkg.app",
            "module:demo:tests.test_core",
        } <= node_keys(graph, "module")
        assert "symbol:demo:pkg/core.py#helper" in node_keys(graph, "function")
        assert "symbol:demo:pkg/core.py#Box" in node_keys(graph, "class")
        assert "symbol:demo:pkg/core.py#Box.open" in node_keys(graph, "function")
        assert "symbol:demo:tests/test_core.py#test_helper" in node_keys(graph, "test")
        assert (
            "module:demo:pkg.core",
            "symbol:demo:pkg/core.py#helper",
            "observed",
            1.0,
        ) in edges(graph, "defines")
        assert (
            "symbol:demo:tests/test_core.py#test_helper",
            "module:demo:pkg.core",
            "inferred",
            0.8,
        ) in edges(graph, "tests")
        assert (
            "module:demo:pkg.app",
            "module:demo:pkg.core",
            "observed",
            1.0,
        ) in edges(graph, "imports")
    finally:
        graph.close()


def test_python_positive_calls_and_attribute_use(tmp_path):
    graph = build(tmp_path, {"pkg/core.py": CORE, "pkg/app.py": APP})
    try:
        assert (
            "module:demo:pkg.core",
            "symbol:demo:pkg/core.py#helper",
            "observed",
            1.0,
        ) in edges(graph, "calls")
        assert (
            "symbol:demo:pkg/app.py#run",
            "module:demo:pkg.core",
            "inferred",
            0.6,
        ) in edges(graph, "references")
        assert (
            "module:demo:pkg.app",
            "module:demo:pkg.core",
            "observed",
            1.0,
        ) in edges(graph, "references")
    finally:
        graph.close()


def test_python_syntax_error_emits_no_module_or_symbols(tmp_path):
    graph = build(tmp_path, {"bad.py": "def broken(\n"})
    try:
        paths = {
            r[0]
            for r in graph.conn.execute(
                "SELECT path FROM nodes WHERE kind IN ('module','function','class','test')"
            )
        }
        assert "bad.py" not in paths
        out = graph.conn.execute(
            "SELECT 1 FROM edges WHERE src = 'file:demo:bad.py'"
        ).fetchall()
        assert out == []
        assert graph.file_record("demo", "bad.py") is not None
    finally:
        graph.close()


def test_python_attribute_through_unknown_alias_emits_nothing(tmp_path):
    graph = build(tmp_path, {"calc.py": NUMPYISH})
    try:
        # Nothing in the graph is guessed as the target. Since the ExploitGraph bridge
        # (2026-12-11) the use lands on the third-party node only, inferred below 1.0.
        assert edges(graph, "references") == [
            ("symbol:demo:calc.py#calc", "dependency:pypi:numpy", "inferred", 0.6)
        ]
    finally:
        graph.close()


# -- infrastructure family --------------------------------------------------------


def test_dockerfile_positive(tmp_path):
    graph = build(tmp_path, {"Dockerfile": "FROM python:3.12-slim AS build\nEXPOSE 8443\n"})
    try:
        assert "image:demo:Dockerfile" in node_keys(graph, "image")
        assert (
            "image:demo:Dockerfile",
            "port:demo:8443/tcp",
            "observed",
            1.0,
        ) in edges(graph, "exposes")
        assert (
            "image:demo:Dockerfile",
            "dependency:demo:image:python:3.12-slim",
            "observed",
            1.0,
        ) in edges(graph, "references")
    finally:
        graph.close()


def test_dockerfile_comments_emit_no_edges(tmp_path):
    graph = build(tmp_path, {"Dockerfile": DOCKERFILE})
    try:
        assert edges(graph, "exposes") == []
        assert edges(graph, "references") == []
    finally:
        graph.close()


def test_compose_positive(tmp_path):
    graph = build(tmp_path, {"docker-compose.yaml": COMPOSE_LIKE})
    try:
        assert "service:demo:api" in node_keys(graph, "service")
        assert (
            "service:demo:api",
            "image:demo:ghcr.io/org/api:1",
            "observed",
            1.0,
        ) in edges(graph, "references")
    finally:
        graph.close()


def test_compose_content_under_foreign_name_emits_no_services(tmp_path):
    graph = build(tmp_path, {"other.yml": NOT_COMPOSE})
    try:
        assert node_keys(graph, "service") == set()
    finally:
        graph.close()


def test_k8s_service_positive(tmp_path):
    graph = build(tmp_path, {
        "k8s/app.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n"
        "spec:\n  ports:\n    - port: 80\n      targetPort: 8000\n",
    })
    try:
        assert "service:demo:default/Service/web" in node_keys(graph, "service")
        assert (
            "service:demo:default/Service/web",
            "port:demo:80/tcp",
            "observed",
            1.0,
        ) in edges(graph, "exposes")
    finally:
        graph.close()


def test_plain_yaml_emits_no_infrastructure(tmp_path):
    graph = build(tmp_path, {"data.yml": PLAIN_YAML})
    try:
        assert node_keys(graph, "service") == set()
        assert node_keys(graph, "port") == set()
        assert edges(graph, "exposes") == []
    finally:
        graph.close()


def test_terraform_positive(tmp_path):
    graph = build(tmp_path, {"main.tf": TF})
    try:
        assert "host:demo:tf:aws_instance.web" in node_keys(graph, "host")
        assert "service:demo:tf:aws_lb.front" in node_keys(graph, "service")
        assert (
            "service:demo:tf:aws_lb.front",
            "host:demo:tf:aws_instance.web",
            "observed",
            1.0,
        ) in edges(graph, "depends_on")
        assert (
            "service:demo:tf:aws_lb.front",
            "host:demo:tf:aws_instance.web",
            "observed",
            1.0,
        ) in edges(graph, "references")
    finally:
        graph.close()


# -- rule family -------------------------------------------------------------------


def test_sigma_rule_detects_technique(tmp_path):
    graph = build(tmp_path, {"rules/detect.yml": SIGMA_DETECTS})
    try:
        assert "rule:demo:rules/detect.yml" in node_keys(graph, "rule")
        assert (
            "rule:demo:rules/detect.yml",
            "technique:MITRE:T1059",
            "observed",
            1.0,
        ) in edges(graph, "detects")
    finally:
        graph.close()


def test_sigma_rule_without_detection_detects_nothing(tmp_path):
    graph = build(tmp_path, {"rules/fields.yml": SIGMA_NO_DETECTION})
    try:
        assert edges(graph, "detects") == []
        assert node_keys(graph, "technique") == set()
    finally:
        graph.close()


def test_plain_yaml_is_not_a_rule(tmp_path):
    graph = build(tmp_path, {"data/config.yml": PLAIN_YAML})
    try:
        assert node_keys(graph, "rule") == set()
    finally:
        graph.close()


# -- document family ---------------------------------------------------------------


def test_document_mention_is_weak_and_inferred(tmp_path):
    graph = build(tmp_path, {
        "pkg/core.py": CORE,
        "docs/guide.md": GUIDE,
    })
    try:
        assert (
            "doc:demo:docs/guide.md",
            "file:demo:pkg/core.py",
            "inferred",
            0.5,
        ) in edges(graph, "documents")
        referenced = {e[1] for e in edges(graph, "documents")}
        assert not any("not-a-real-file" in key for key in referenced)
    finally:
        graph.close()


def test_urls_and_escaping_paths_are_not_documents(tmp_path):
    graph = build(tmp_path, {"docs/links.md": GUIDE_URLS})
    try:
        assert edges(graph, "documents") == []
    finally:
        graph.close()
