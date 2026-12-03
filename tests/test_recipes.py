"""End-to-end tests for the query recipes, workspace indexing and the CLI wiring.

Every test builds a small repository under `tmp_path`, runs the real indexer, and asks the graph
through the recipe functions. No network, no wall-clock, no fixed paths.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph import recipes  # noqa: E402
from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository, index_workspace, repo_identity  # noqa: E402

SIGMA = """title: Suspicious PowerShell Download
id: 8f2a1c1e-1111-4a2b-9c3d-000000000001
status: test
level: high
logsource:
    product: windows
    service: powershell
detection:
    selection:
        EventID: 4104
    condition: selection
tags:
    - attack.execution
    - attack.t1071.001
"""

CORE = """def parse(value):
    return value.strip()
"""

TEST_CORE = """from app import core


def test_parse():
    assert core.parse(" x ") == "x"
"""

ORPHAN = """def unused(value):
    return value + 1
"""


def build(tmp_path: Path, files: dict[str, str], name: str = "demo") -> tuple[Graph, Path]:
    root = tmp_path / name
    for relative, text in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    graph = Graph(tmp_path / f"{name}.db")
    index_repository(graph, root)
    return graph, root


def test_detections_returns_rule_for_technique(tmp_path):
    graph, _root = build(tmp_path, {"rules/win.yml": SIGMA, "app/main.py": CORE})
    data = recipes.detections(graph, "T1071.001")
    assert data["known"] is True
    assert data["technique"] == "technique:MITRE:T1071.001"
    assert len(data["rules"]) == 1
    assert data["rules"][0]["path"] == "rules/win.yml"
    assert "attack.t1071.001" in data["rules"][0]["tags"]
    graph.close()


def test_detections_full_key_and_unknown(tmp_path):
    graph, _root = build(tmp_path, {"rules/win.yml": SIGMA})
    assert recipes.detections(graph, "technique:MITRE:T1071.001")["rules"]
    unknown = recipes.detections(graph, "T9999")
    assert unknown["known"] is False
    assert unknown["rules"] == []
    graph.close()


def test_tests_for_file_reaches_importing_test(tmp_path):
    graph, _root = build(
        tmp_path,
        {"app/__init__.py": "", "app/core.py": CORE, "tests/test_core.py": TEST_CORE},
    )
    data = recipes.tests_for(graph, "file:demo:app/core.py")
    assert data["known"] is True
    assert len(data["tests"]) == 1
    assert data["tests"][0]["name"] == "test_parse"
    assert "module:demo:app.core" in data["tests"][0]["chain"]
    graph.close()


def test_tests_for_unknown_key(tmp_path):
    graph, _root = build(tmp_path, {"app/core.py": CORE})
    data = recipes.tests_for(graph, "file:demo:app/missing.py")
    assert data["known"] is False
    assert data["tests"] == []
    graph.close()


def test_uncovered_lists_only_modules_without_a_test(tmp_path):
    graph, _root = build(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/core.py": CORE,
            "app/orphan.py": ORPHAN,
            "app/__main__.py": "",
            "tests/test_core.py": TEST_CORE,
        },
    )
    data = recipes.uncovered(graph)
    keys = {item["key"] for item in data["items"]}
    assert "module:demo:app.orphan" in keys
    assert "module:demo:app.core" not in keys
    assert "module:demo:app.__init__" not in keys
    assert "module:demo:app.__main__" not in keys
    assert data["uncovered"] == len(data["items"])
    graph.close()


def test_workspace_indexes_nested_repositories_separately(tmp_path):
    root = tmp_path / "ws"
    (root / ".git").mkdir(parents=True)
    (root / "README.md").write_text("# workspace\n", encoding="utf-8")
    child = root / "child"
    (child / ".git").mkdir(parents=True)
    (child / "pkg").mkdir()
    (child / "pkg" / "mod.py").write_text(CORE, encoding="utf-8")
    graph = Graph(tmp_path / "ws.db")
    summaries = index_workspace(graph, root)
    ws_name, child_name = repo_identity(root), repo_identity(child)
    by_repo = {item["repo"]: item for item in summaries}
    assert set(by_repo) == {ws_name, child_name}
    assert by_repo[ws_name]["files"] == 1
    assert by_repo[child_name]["files"] == 1
    assert graph.query(kind="module", repo=ws_name) == []
    assert [node["name"] for node in graph.query(kind="module", repo=child_name)] == ["pkg.mod"]
    graph.close()


def test_cli_prints_json_for_detections_and_uncovered(tmp_path, capsys):
    repo = tmp_path / "demo"
    for relative, text in {"rules/win.yml": SIGMA, "app/core.py": CORE}.items():
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    db = str(tmp_path / "cli.db")
    assert main(["--db", db, "index", str(repo), "--json"]) == 0
    capsys.readouterr()
    assert main(["--db", db, "detections", "T1071.001", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["rules"][0]["path"] == "rules/win.yml"
    assert main(["--db", db, "uncovered", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert "module:demo:app.core" in {item["key"] for item in report["items"]}
