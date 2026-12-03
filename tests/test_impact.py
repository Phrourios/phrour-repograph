"""Impact analysis and test selection tests. Offline, tmp_path only.

The fixture builds a real throwaway git repository so `changed_files_from_git` runs against
working git, and the rest of the tests use the indexed graph.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import repo_identity as _repo_identity  # noqa: E402
from phrour_repograph.impact import (  # noqa: E402
    Impact,
    analyze,
    changed_files_from_git,
    is_security_highlight,
)
from phrour_repograph.index import index_repository  # noqa: E402
from phrour_repograph.model import Edge, Node  # noqa: E402
from phrour_repograph.report import build_record, dataset_sha256, write_record  # noqa: E402
from phrour_repograph.select_tests import select  # noqa: E402

# The Security Evidence Format 1.0 validator, vendored at vendor/sef (PROVENANCE.md).
# It is stdlib-only, so this end-to-end check needs no extra packages.
VALIDATOR = Path(__file__).resolve().parents[1] / "vendor" / "sef" / "validators" / "validate.py"

AUTH = """\
def login(token):
    return token == "ok"
"""

API = """\
import auth


def handle(request):
    return auth.login(request)
"""

TEST_AUTH = """\
import auth


def test_login():
    assert auth.login("ok")
"""


def write(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def commit(root: Path, message: str) -> None:
    git(root, "add", "-A")
    git(
        root,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        message,
    )


def identity(root: Path) -> str:
    return _repo_identity(root)


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    root = tmp_path / "demo"
    root.mkdir()
    write(root, "auth.py", AUTH)
    write(root, "api.py", API)
    write(root, "tests/test_auth.py", TEST_AUTH)
    git(root, "init", "-q")
    commit(root, "initial")
    return root


@pytest.fixture()
def graph(tmp_path: Path, repo: Path) -> Graph:
    store = Graph(tmp_path / "graph.db")
    index_repository(store, repo)
    yield store
    store.close()


def test_changed_files_from_git_lists_the_changed_path(repo: Path) -> None:
    write(repo, "auth.py", AUTH + "\n\ndef logout(token):\n    return token\n")
    commit(repo, "change auth")
    assert changed_files_from_git(repo, "HEAD~1") == ["auth.py"]


def test_change_to_auth_reaches_api_module(graph: Graph, repo: Path) -> None:
    impact = analyze(graph, identity(repo), ["auth.py"])
    keys = {item["key"] for item in impact.affected}
    assert f"module:{identity(repo)}:api" in keys
    assert all(item["depth"] >= 1 for item in impact.affected)


def test_change_to_auth_selects_its_test(graph: Graph, repo: Path) -> None:
    node = graph.query(repo=identity(repo), path="auth.py", kind="module")[0]
    selected = select(graph, [node["key"]])
    assert [item["name"] for item in selected] == ["test_login"]
    assert selected[0]["chain"][0] == selected[0]["key"]
    assert selected[0]["changed"] == node["key"]


def test_test_selection_carries_the_justifying_chain(graph: Graph, repo: Path) -> None:
    node = graph.query(repo=identity(repo), path="auth.py", kind="module")[0]
    selected = select(graph, [node["key"]], max_depth=1)
    assert selected
    chain = selected[0]["chain"]
    assert chain[-1] == node["key"]
    assert chain[0].startswith("symbol:")


def test_impact_lists_changed_nodes_and_serialises(graph: Graph, repo: Path) -> None:
    impact = analyze(graph, identity(repo), ["auth.py"])
    assert impact.changed_files == ["auth.py"]
    assert any(item["kind"] == "module" for item in impact.changed_nodes)
    data = impact.as_dict()
    assert json.loads(json.dumps(data))["repo"] == identity(repo)


def test_unindexed_file_is_reported_as_unknown(graph: Graph, repo: Path) -> None:
    impact = analyze(graph, identity(repo), ["missing.py"])
    assert impact.affected == []
    assert any("missing.py" in text for text in impact.unknowns)


def test_security_highlight_rules() -> None:
    assert is_security_highlight({"kind": "vulnerability", "attrs": {}})
    assert is_security_highlight({"kind": "function", "attrs": {"entrypoint": True}})
    assert not is_security_highlight({"kind": "function", "attrs": {}})


def test_highlighted_nodes_drive_findings(graph: Graph, repo: Path) -> None:
    graph.upsert_node(
        Node(
            kind="vulnerability",
            key=f"vuln:{identity(repo)}:auth-bypass",
            name="auth bypass",
            repo=identity(repo),
            path="api.py",
            line=1,
        )
    )
    graph.upsert_edge(
        Edge(src=f"module:{identity(repo)}:api", dst=f"vuln:{identity(repo)}:auth-bypass", kind="affects")
    )
    impact = analyze(graph, identity(repo), ["auth.py"])
    assert [item["kind"] for item in impact.highlighted] == ["vulnerability"]
    record = build_record(graph, identity(repo), impact, since="HEAD~1")
    assert len(record["findings"]) == 1
    finding = record["findings"][0]
    assert finding["status"] == "requires_review"
    assert finding["evidence"]
    evidence_ids = {item["id"] for item in record["evidence"]}
    assert set(finding["evidence"]) <= evidence_ids


def test_empty_impact_produces_no_finding(graph: Graph, repo: Path) -> None:
    impact = analyze(graph, identity(repo), ["missing.py"])
    record = build_record(graph, identity(repo), impact, since="HEAD~1")
    assert len(record["findings"]) == 1
    assert record["findings"][0]["status"] == "no_finding"
    assert record["limitations"]


def test_subject_hash_covers_the_indexed_files(graph: Graph, repo: Path) -> None:
    first = dataset_sha256(graph, identity(repo))
    assert len(first) == 64
    write(repo, "extra.py", "def helper():\n    return 1\n")
    index_repository(graph, repo, force=True)
    assert dataset_sha256(graph, identity(repo)) != first


def test_record_validates_with_sef_validator(tmp_path: Path, graph: Graph, repo: Path) -> None:
    if not VALIDATOR.is_file():
        pytest.fail(
            "vendor/sef is missing files: restore the vendored schema per vendor/sef/PROVENANCE.md",
            pytrace=False,
        )
    graph.upsert_node(
        Node(
            kind="control",
            key=f"control:{identity(repo)}:mfa",
            name="mfa",
            repo=identity(repo),
            path="api.py",
            line=1,
        )
    )
    graph.upsert_edge(
        Edge(src=f"module:{identity(repo)}:api", dst=f"vuln:{identity(repo)}:auth-bypass", kind="affects")
    )
    impact = analyze(graph, identity(repo), ["auth.py"])
    record = build_record(graph, identity(repo), impact, since="HEAD~1")
    target = write_record(tmp_path / "impact.sef.json", record)
    result = subprocess.run(
        [sys.executable, str(VALIDATOR), str(target)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_impact_dataclass_defaults() -> None:
    impact = Impact(repo="demo")
    assert impact.as_dict()["changed_files"] == []
    assert impact.highlighted == []
