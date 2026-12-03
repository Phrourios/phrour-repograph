"""Cross-module call resolution (0.2.0 milestone 3).

Covers the import-binding resolution pass: recipe edges, confidence tiers, re-export
chains, shadowing, relative imports, and the roadmap check - at `--min-confidence 0.9`
a changed unreferenced function must stop selecting tests that only import a sibling.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402
from phrour_repograph.select_tests import select  # noqa: E402

UTILS = """def fn_a(x):
    return x


def fn_b(y):
    return y * 2


def unused_fn(z):
    return z
"""
CALLER = """from utils import fn_b


def compute(v):
    return fn_b(v)
"""
TEST_B = """from utils import fn_b


def test_fn_b():
    assert fn_b(2) == 4
"""
TEST_A = """from utils import fn_a


def test_fn_a():
    assert fn_a(1) == 1
"""


def build(tmp_path: Path, files: dict[str, str], name: str = "demo") -> Graph:
    root = tmp_path / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    graph = Graph(tmp_path / f"{name}.db")
    index_repository(graph, root, now="2026-12-03T00:00:00Z")
    return graph


def edge(graph: Graph, src: str, dst: str, kind: str) -> dict | None:
    row = graph.conn.execute(
        "SELECT * FROM edges WHERE src=? AND dst=? AND kind=?", (src, dst, kind)
    ).fetchone()
    return dict(row) if row else None


def test_from_import_call_materialises_symbol_edge(tmp_path):
    graph = build(tmp_path, {"utils.py": UTILS, "caller.py": CALLER})
    try:
        e = edge(graph, "symbol:demo:caller.py#compute", "symbol:demo:utils.py#fn_b", "calls")
        assert e is not None, "PY-IMP-1 edge missing"
        assert e["provenance"] == "inferred"
        assert e["confidence"] == 0.95
        assert '"recipe": "PY-IMP-1"' in e["attrs"] or '"recipe":"PY-IMP-1"' in e["attrs"].replace(" ", "")
        assert '"hops":0' in e["attrs"].replace(" ", "")
    finally:
        graph.close()


def test_attribute_call_materialises_symbol_edge(tmp_path):
    graph = build(tmp_path, {
        "utils.py": UTILS,
        "caller.py": "import utils\n\n\ndef go():\n    return utils.fn_a(1)\n",
    })
    try:
        e = edge(graph, "symbol:demo:caller.py#go", "symbol:demo:utils.py#fn_a", "calls")
        assert e is not None and '"recipe": "PY-ATT-1"' in e["attrs"]
        assert e["confidence"] == 0.95
        # The conservative module-level reference stays for coarse walks.
        assert edge(graph, "symbol:demo:caller.py#go", "module:demo:utils", "references")["confidence"] == 0.6
    finally:
        graph.close()


def test_unknown_attribute_gets_no_symbol_edge(tmp_path):
    graph = build(tmp_path, {
        "utils.py": UTILS,
        "caller.py": "import utils\n\n\ndef go():\n    return utils.missing_fn(1)\n",
    })
    try:
        rows = graph.conn.execute("SELECT 1 FROM edges WHERE dst LIKE '%#missing_fn%'").fetchall()
        assert rows == []
        assert edge(graph, "symbol:demo:caller.py#go", "module:demo:utils", "references") is not None
    finally:
        graph.close()


def test_shadowed_alias_gets_no_symbol_edge(tmp_path):
    graph = build(tmp_path, {
        "utils.py": UTILS,
        "caller.py": "from utils import fn_b\n\nfn_b = None  # module-level rebinding\n\n\ndef go():\n    return fn_b\n",
    })
    try:
        assert edge(graph, "module:demo:caller", "symbol:demo:utils.py#fn_b", "calls") is None
        # The literal import still records the binding reference edge.
        assert edge(graph, "module:demo:caller", "module:demo:utils", "references") is not None
    finally:
        graph.close()


def test_relative_import_resolves(tmp_path):
    graph = build(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/impl.py": "def make():\n    return 1\n",
        "pkg/service.py": "from .impl import make\n\n\ndef start():\n    return make()\n",
    })
    try:
        e = edge(graph, "symbol:demo:pkg/service.py#start", "symbol:demo:pkg/impl.py#make", "calls")
        assert e is not None and e["confidence"] == 0.95
    finally:
        graph.close()


def test_reexport_chain_resolves_with_hop_discount(tmp_path):
    graph = build(tmp_path, {
        "pkg/__init__.py": "from .impl import make\n",
        "pkg/impl.py": "def make():\n    return 1\n",
        "app.py": "from pkg import make\n\nresult = make()\n",
    })
    try:
        e = edge(graph, "module:demo:app", "symbol:demo:pkg/impl.py#make", "calls")
        assert e is not None, "facade re-export must resolve one hop"
        assert e["confidence"] == 0.90 and '"hops": 1' in e["attrs"]
    finally:
        graph.close()


def test_star_import_emits_no_symbol_edges(tmp_path):
    graph = build(tmp_path, {
        "utils.py": UTILS,
        "caller.py": "from utils import *\n\n\nresult = fn_a(1)\n",
    })
    try:
        rows = graph.conn.execute(
            "SELECT 1 FROM edges WHERE json_extract(attrs, '$.recipe') = 'PY-IMP-1'"
        ).fetchall()
        assert rows == []
    finally:
        graph.close()


def test_resolution_is_idempotent_across_reruns(tmp_path):
    root = tmp_path / "demo"
    root.mkdir()
    for rel, text in {"utils.py": UTILS, "caller.py": CALLER}.items():
        (root / rel).write_text(text, encoding="utf-8")
    graph = Graph(tmp_path / "demo.db")
    try:
        index_repository(graph, root, now="2026-12-03T00:00:00Z")
        before = graph.conn.execute(
            "SELECT src, dst, confidence FROM edges WHERE json_extract(attrs, '$.recipe') IS NOT NULL ORDER BY src, dst"
        ).fetchall()
        index_repository(graph, root, now="2026-12-03T00:00:00Z")
        after = graph.conn.execute(
            "SELECT src, dst, confidence FROM edges WHERE json_extract(attrs, '$.recipe') IS NOT NULL ORDER BY src, dst"
        ).fetchall()
        assert before == after and before
    finally:
        graph.close()


# -- the roadmap check -----------------------------------------------------------


def _selection_repo(tmp_path: Path) -> tuple[Graph, Path]:
    root = tmp_path / "demo"
    for rel, text in {
        "utils.py": UTILS,
        "caller.py": CALLER,
        "tests/test_b.py": TEST_B,
        "tests/test_a.py": TEST_A,
    }.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    graph = Graph(tmp_path / "demo.db")
    index_repository(graph, root, now="2026-12-03T00:00:00Z")
    return graph, root


def test_roadmap_check_min_confidence_narrows_selection(tmp_path):
    graph, _root = _selection_repo(tmp_path)
    try:
        changed = ["symbol:demo:utils.py#unused_fn"]
        loose = select(graph, changed)
        assert {item["name"] for item in loose} == {"test_fn_b", "test_fn_a"}, (
            "module granularity still selects every test of the module"
        )
        tight = select(graph, changed, min_confidence=0.9)
        assert tight == [], "an unreferenced function must select nothing at 0.9"

        changed_b = ["symbol:demo:utils.py#fn_b"]
        tight_b = select(graph, changed_b, min_confidence=0.9)
        assert {item["name"] for item in tight_b} == {"test_fn_b"}
        chain = tight_b[0]["chain"]
        assert chain[-1] == "symbol:demo:utils.py#fn_b"
        assert len(chain) <= 3, "symbol edges must shorten the chain"
    finally:
        graph.close()


def test_min_confidence_rejects_bad_values(tmp_path):
    graph, _root = _selection_repo(tmp_path)
    try:
        with pytest.raises(ValueError):
            select(graph, ["symbol:demo:utils.py#fn_b"], min_confidence=1.5)
    finally:
        graph.close()


def test_removal_prunes_materialised_edges(tmp_path):
    graph, root = _selection_repo(tmp_path)
    try:
        assert edge(graph, "symbol:demo:tests/test_b.py#test_fn_b", "symbol:demo:utils.py#fn_b", "tests")
        (root / "utils.py").write_text("def only():\n    return 0\n", encoding="utf-8")
        index_repository(graph, root, now="2026-12-03T00:00:01Z")
        rows = graph.conn.execute(
            "SELECT 1 FROM edges WHERE json_extract(attrs, '$.recipe') IN ('PY-IMP-1', 'TS-SYM-1')"
        ).fetchall()
        assert rows == [], "materialised edges for removed symbols must not survive a re-index"
    finally:
        graph.close()
