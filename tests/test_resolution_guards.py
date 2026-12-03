"""Resolution guards from the 0.2.0 adversarial review (Gemini case matrix).

Every test pins one row: what must NOT appear (noise guards) and what must appear
(miss guards) once scope, TYPE_CHECKING quarantine, ambiguity, decorators, match
patterns, first-class references and module-name collisions reach the resolver.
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


def build(tmp_path: Path, files: dict[str, str], name: str = "demo") -> Graph:
    root = tmp_path / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    graph = Graph(tmp_path / f"{name}.db")
    index_repository(graph, root, now="2026-12-03T00:00:00Z")
    return graph


def materialised(graph: Graph) -> list[dict]:
    rows = graph.conn.execute(
        "SELECT src, dst, kind, confidence, attrs FROM edges "
        "WHERE json_extract(attrs, '$.recipe') IS NOT NULL"
    ).fetchall()
    return [dict(r) for r in rows]


def has(graph: Graph, src: str, dst: str, kind: str) -> bool:
    return (
        graph.conn.execute(
            "SELECT 1 FROM edges WHERE src=? AND dst=? AND kind=? "
            "AND json_extract(attrs, '$.recipe') IS NOT NULL",
            (src, dst, kind),
        ).fetchone()
        is not None
    )


# 4b: a parameter shadows the import at the call site; no symbol edge may fire.
def test_parameter_shadow_blocks_symbol_edge(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def client():\n    return 1\n",
            "caller.py": (
                "from mod import client\n\n\n"
                "def run(client):\n"
                "    return client()\n"
            ),
        },
    )
    assert not has(
        graph, "symbol:demo:caller.py#run", "symbol:demo:mod.py#client", "calls"
    ), "parameter shadow leaked a 0.95 call edge"


# 4b: a local assignment shadows the same way.
def test_local_assignment_shadow_blocks_symbol_edge(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def go():\n    return 1\n",
            "caller.py": (
                "from mod import go\n\n\n"
                "def work():\n"
                "    go = lambda: 2\n"
                "    return go()\n"
            ),
        },
    )
    assert not has(graph, "symbol:demo:caller.py#work", "symbol:demo:mod.py#go", "calls")


# 6b: a function-scoped import binds only inside its def.
def test_function_scoped_import_resolves_in_that_def_only(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def go():\n    return 1\n",
            "caller.py": (
                "def main():\n"
                "    from mod import go\n"
                "    return go()\n\n\n"
                "def elsewhere():\n"
                "    return go()\n"
            ),
        },
    )
    assert has(graph, "symbol:demo:caller.py#main", "symbol:demo:mod.py#go", "calls")
    assert not has(graph, "symbol:demo:caller.py#elsewhere", "symbol:demo:mod.py#go", "calls")


# 6c: TYPE_CHECKING imports never execute; they bind nothing anywhere.
def test_type_checking_import_binds_nothing(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "class Helper:\n    pass\n",
            "caller.py": (
                "from typing import TYPE_CHECKING\n\n"
                "if TYPE_CHECKING:\n"
                "    from mod import Helper\n\n\n"
                "def build(h):\n"
                "    return h\n\n\n"
                "def use():\n"
                "    return Helper()\n"
            ),
        },
    )
    rows = [r for r in materialised(graph) if r["dst"] == "symbol:demo:mod.py#Helper"]
    assert rows == [], f"TYPE_CHECKING import materialised {rows}"


# 7c: a decorator executes; the import that supplies it is a real cross-module call.
def test_bare_decorator_materialises_call_edge(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def deco(f):\n    return f\n",
            "caller.py": (
                "from mod import deco\n\n\n"
                "@deco\n"
                "def handler():\n"
                "    return 1\n"
            ),
        },
    )
    assert has(graph, "module:demo:caller", "symbol:demo:mod.py#deco", "calls")


def test_module_attribute_decorator_materialises_call_edge(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def deco(f):\n    return f\n",
            "caller.py": (
                "import mod\n\n\n"
                "@mod.deco\n"
                "def handler():\n"
                "    return 1\n"
            ),
        },
    )
    assert has(graph, "module:demo:caller", "symbol:demo:mod.py#deco", "calls")


# 7b: a first-class reference is not a call, but editing the definition must reach it.
def test_first_class_reference_materialises_reference_edge(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def cb():\n    return 1\n",
            "caller.py": (
                "from mod import cb\n\n\n"
                "def register():\n"
                "    return [cb]\n"
            ),
        },
    )
    e = next(
        (
            r
            for r in materialised(graph)
            if r["src"] == "symbol:demo:caller.py#register"
            and r["dst"] == "symbol:demo:mod.py#cb"
        ),
        None,
    )
    assert e is not None, "first-class use got no edge"
    assert e["kind"] == "references" and e["confidence"] == 0.90
    assert "PY-REF-1" in e["attrs"]


def test_module_attribute_first_class_materialises(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def cb():\n    return 1\n",
            "caller.py": (
                "import mod\n\n\n"
                "def run(xs):\n"
                "    return list(map(mod.cb, xs))\n"
            ),
        },
    )
    assert has(graph, "symbol:demo:caller.py#run", "symbol:demo:mod.py#cb", "references")


# 12b: a match class pattern executes an isinstance check against the class.
def test_match_class_materialises_call_edge(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "class Boom(Exception):\n    pass\n",
            "caller.py": (
                "from mod import Boom\n\n\n"
                "def classify(exc):\n"
                "    match exc:\n"
                "        case Boom():\n"
                "            return 'boom'\n"
                "        case _:\n"
                "            return None\n"
            ),
        },
    )
    assert has(graph, "symbol:demo:caller.py#classify", "symbol:demo:mod.py#Boom", "calls")


# 6a: an alias bound twice at module scope is ambiguous; neither target may win.
def test_try_except_fallback_import_stays_ambiguous(tmp_path):
    graph = build(
        tmp_path,
        {
            "fast.py": "def parse(s):\n    return s\n",
            "slow.py": "def parse(s):\n    return s[::-1]\n",
            "caller.py": (
                "try:\n"
                "    from fast import parse\n"
                "except ImportError:\n"
                "    from slow import parse\n\n\n"
                "def use(s):\n"
                "    return parse(s)\n"
            ),
        },
    )
    rows = [r for r in materialised(graph) if "parse" in r["dst"]]
    assert rows == [], f"ambiguous fallback resolved to {rows}"
    n_imports = graph.conn.execute(
        "SELECT count(*) FROM edges WHERE kind='imports' AND src='module:demo:caller'"
    ).fetchone()[0]
    assert n_imports == 2, "the literal import facts must survive"


# 5b: a relative import past the package root is invalid Python: bind nothing.
def test_relative_import_past_root_binds_nothing(tmp_path):
    graph = build(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/a.py": (
                "from ...utils import thing\n\n\n"
                "def use():\n"
                "    return thing()\n"
            ),
            "utils.py": "def thing():\n    return 1\n",
        },
    )
    assert not has(graph, "symbol:demo:pkg/a.py#use", "symbol:demo:utils.py#thing", "calls")


# 10a: two files claiming one dotted name poison every symbol edge through that name.
def test_colliding_module_names_materialise_nothing(tmp_path):
    graph = build(
        tmp_path,
        {
            "src/thing.py": "def go():\n    return 1\n",
            "lib/thing.py": "def go():\n    return 2\n",
            "caller.py": (
                "from thing import go\n\n\n"
                "def use():\n"
                "    return go()\n"
            ),
        },
    )
    rows = [r for r in materialised(graph) if "thing.py" in r["dst"]]
    assert rows == [], f"collision resolved anyway: {rows}"
    n_imports = graph.conn.execute(
        "SELECT count(*) FROM edges WHERE kind='imports' AND src='module:demo:caller'"
    ).fetchone()[0]
    assert n_imports >= 1, "the literal import fact must stay"


# Q2: hop confidence is flat 0.90, not decaying, and the chain cap is five.
def _chain(n: int) -> dict[str, str]:
    files = {"m0.py": "def target():\n    return 0\n"}
    for i in range(1, n):
        files[f"m{i}.py"] = f"from m{i - 1} import target\n"
    files["caller.py"] = (
        f"from m{n - 1} import target\n\n\n"
        "def use():\n"
        "    return target()\n"
    )
    return files


def test_four_hop_facade_resolves_at_flat_090(tmp_path):
    graph = build(tmp_path, _chain(4))
    rows = [r for r in materialised(graph) if r["dst"] == "symbol:demo:m0.py#target"]
    assert len(rows) == 1 and rows[0]["confidence"] == 0.90, rows


def test_seven_hop_chain_gets_no_edge(tmp_path):
    graph = build(tmp_path, _chain(7))
    rows = [r for r in materialised(graph) if r["dst"] == "symbol:demo:m0.py#target"]
    assert rows == []


# TS-IMP-1: a test that binds a symbol is pinned to it even when the call sits in a fixture.
def test_test_file_binding_selects_at_nine(tmp_path):
    graph = build(
        tmp_path,
        {
            "utils.py": "def helper():\n    return 1\n\n\ndef other():\n    return 2\n",
            "tests/test_x.py": (
                "from utils import helper\n\n\n"
                "def _setup():\n"
                "    return helper()\n\n\n"
                "def test_x():\n"
                "    assert _setup() == 1\n"
            ),
        },
    )
    assert has(graph, "symbol:demo:tests/test_x.py#test_x", "symbol:demo:utils.py#helper", "tests")
    assert not has(
        graph, "symbol:demo:tests/test_x.py#test_x", "symbol:demo:utils.py#other", "tests"
    )
    picked = select(
        graph,
        ["symbol:demo:utils.py#helper"],
        min_confidence=0.9,
    )
    assert any(t["key"] == "symbol:demo:tests/test_x.py#test_x" for t in picked)


def test_unbound_symbol_does_not_select_at_nine(tmp_path):
    graph = build(
        tmp_path,
        {
            "utils.py": "def helper():\n    return 1\n\n\ndef other():\n    return 2\n",
            "tests/test_x.py": (
                "from utils import helper\n\n\n"
                "def _setup():\n"
                "    return helper()\n\n\n"
                "def test_x():\n"
                "    assert _setup() == 1\n"
            ),
        },
    )
    picked = select(graph, ["symbol:demo:utils.py#other"], min_confidence=0.9)
    assert picked == [], "an unrelated symbol must not drag the test in at CI confidence"


# 11b: f-string interiors are calls.
def test_fstring_interior_call_resolves(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def name():\n    return 'x'\n",
            "caller.py": (
                "from mod import name\n\n\n"
                "def greet():\n"
                "    return f'hi {name()}'\n"
            ),
        },
    )
    assert has(graph, "symbol:demo:caller.py#greet", "symbol:demo:mod.py#name", "calls")


# 9a: calling a classmethod on an imported class touches the class symbol itself.
def test_class_attribute_call_targets_the_class(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "class C:\n    @staticmethod\n    def static():\n        return 1\n",
            "caller.py": (
                "from mod import C\n\n\n"
                "def use():\n"
                "    return C.static()\n"
            ),
        },
    )
    assert has(graph, "symbol:demo:caller.py#use", "symbol:demo:mod.py#C", "calls")


# 1a: `from pkg import name` where name is both a submodule and a package attribute binds
# the submodule per our module-first rule; either way NO symbol edge is guessed.
def test_dual_module_and_attribute_binding_stays_module_level(tmp_path):
    graph = build(
        tmp_path,
        {
            "pkg/__init__.py": "def name():\n    return 'pkg'\n",
            "pkg/name.py": "def name():\n    return 'sub'\n",
            "caller.py": (
                "from pkg import name\n\n\n"
                "def use():\n"
                "    return name()\n"
            ),
        },
    )
    rows = [r for r in materialised(graph) if "#name" in r["dst"]]
    assert rows == [], f"symbol guess through a dual binding: {rows}"


# 12a: PEP 695 type-alias bodies never execute.
@pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 695 syntax needs 3.12")
def test_type_alias_body_binds_nothing(tmp_path):
    graph = build(
        tmp_path,
        {
            "mod.py": "def Bound():\n    return 1\n\n\ndef Elem():\n    return 2\n",
            "caller.py": (
                "from mod import Bound, Elem\n\n\n"
                "type Vector[B: Bound] = list[Elem]\n"
            ),
        },
    )
    rows = [r for r in materialised(graph) if r["dst"].endswith(("#Bound", "#Elem"))]
    assert rows == [], f"type-alias names materialised: {rows}"
