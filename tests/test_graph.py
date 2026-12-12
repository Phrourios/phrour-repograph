"""Graph store and Python indexer tests. Offline, tmp_path only."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402
from phrour_repograph.model import Edge, Node, file_key  # noqa: E402


@pytest.fixture()
def graph(tmp_path: Path) -> Graph:
    store = Graph(tmp_path / "graph.db")
    yield store
    store.close()


def write(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_node_and_edge_validation() -> None:
    with pytest.raises(ValueError):
        Node(kind="nonsense", key="x", name="x")
    with pytest.raises(ValueError):
        Edge(src="a", dst="b", kind="nonsense")
    with pytest.raises(ValueError):
        Edge(src="a", dst="b", kind="calls", confidence=2)


def test_upsert_query_and_neighbors(graph: Graph) -> None:
    a = Node(kind="function", key="symbol:r:a.py#a", name="a", repo="r", path="a.py")
    b = Node(kind="function", key="symbol:r:b.py#b", name="b", repo="r", path="b.py")
    graph.upsert_node(a)
    graph.upsert_node(b)
    graph.upsert_edge(Edge(src=a.key, dst=b.key, kind="calls", path="a.py"))
    graph.upsert_edge(Edge(src=a.key, dst=b.key, kind="calls", path="a.py"))  # idempotent

    assert graph.get(a.key)["name"] == "a"
    assert [row["name"] for row in graph.query(kind="function")] == ["a", "b"]
    assert [row["name"] for row in graph.query(name="a")] == ["a"]
    neighbors = graph.neighbors(a.key)
    assert len(neighbors) == 1
    assert neighbors[0]["node"]["key"] == b.key
    assert graph.neighbors(b.key, "in")[0]["node"]["key"] == a.key
    assert graph.walk(a.key, depth=2)[0]["depth"] == 1
    assert graph.paths(a.key, b.key) == [[a.key, b.key]]
    assert graph.stats()["nodes"]["function"] == 2


def test_replace_file_drops_stale_nodes(graph: Graph) -> None:
    node = Node(kind="function", key="k", name="old", repo="r", path="a.py")
    graph.replace_file("r", "a.py", "h1", 10, "python", [node], [], "2026-11-28T00:00:00Z")
    graph.replace_file("r", "a.py", "h2", 10, "python", [], [], "2026-11-28T00:00:00Z")
    assert graph.get("k") is None
    assert graph.file_record("r", "a.py")["sha256"] == "h2"


def test_prune_removes_orphan_edges(graph: Graph) -> None:
    graph.upsert_edge(Edge(src="missing-a", dst="missing-b", kind="calls"))
    assert graph.prune() == 1
    assert graph.export()["edges"] == []


def make_repo(root: Path) -> Path:
    write(root, "app/__init__.py", "")
    write(
        root,
        "app/auth.py",
        "def login(user):\n    return check(user)\n\n"
        "def check(user):\n    return user == 'admin'\n",
    )
    write(
        root,
        "app/api.py",
        "from app.auth import login\n\n"
        "def handle():\n    return login('x')\n",
    )
    write(
        root,
        "tests/test_api.py",
        "from app.api import handle\n\n"
        "def test_handle():\n    assert handle() is not None\n",
    )
    write(root, ".env", "AWS_SECRET_ACCESS_KEY=super-secret-value\n")
    return root


def test_index_repository_end_to_end(graph: Graph, tmp_path: Path) -> None:
    root = make_repo(tmp_path / "demo")
    summary = index_repository(graph, root)
    assert summary.files == 4
    assert summary.skipped_secret == 1
    assert summary.indexed == 4

    modules = {row["key"] for row in graph.query(kind="module")}
    assert "module:demo:app.auth" in modules
    assert "module:demo:app.api" in modules

    functions = {row["name"] for row in graph.query(kind="function")}
    assert {"login", "check", "handle"} <= functions

    tests = graph.query(kind="test")
    assert [row["name"] for row in tests] == ["test_handle"]
    test_edges = graph.neighbors(tests[0]["key"], "out", ["tests"])
    assert test_edges and test_edges[0]["node"]["key"] == "module:demo:app.api"

    imports = graph.neighbors("module:demo:app.api", "out", ["imports"])
    assert imports[0]["node"]["key"] == "module:demo:app.auth"

    assert all("super-secret-value" not in str(node) for node in graph.export()["nodes"])


def test_incremental_index_skips_unchanged(graph: Graph, tmp_path: Path) -> None:
    root = make_repo(tmp_path / "demo")
    first = index_repository(graph, root, now="2026-11-28T00:00:00Z")
    second = index_repository(graph, root, now="2026-11-28T00:00:00Z")
    assert first.indexed == 4
    assert second.indexed == 0 and second.unchanged == 4

    write(root, "app/auth.py", "def login(user):\n    return True\n")
    third = index_repository(graph, root, now="2026-11-28T00:00:00Z")
    assert third.indexed == 1 and third.unchanged == 3


def test_deleted_file_removes_its_nodes(graph: Graph, tmp_path: Path) -> None:
    root = make_repo(tmp_path / "demo")
    index_repository(graph, root)
    (root / "app" / "api.py").unlink()
    index_repository(graph, root)
    assert graph.query(path="app/api.py") == []
    assert graph.get(file_key("demo", "app/api.py")) is None


def test_replace_file_keeps_edges_of_another_repository_with_the_same_path(tmp_path):
    """A relative path is not unique across repositories; edge deletion must be repo-scoped."""
    graph = Graph(tmp_path / "graph.db")
    path = "tests/test_same.py"

    def add(repo: str) -> None:
        nodes = [
            Node("file", f"file:{repo}:{path}", "test_same.py", repo=repo, path=path),
            Node("module", f"module:{repo}:tests.test_same", "tests.test_same", repo=repo, path=path),
            Node("test", f"symbol:{repo}:{path}#t", "t", repo=repo, path=path),
        ]
        edges = [
            Edge(f"file:{repo}:{path}", f"module:{repo}:tests.test_same", "defines", path=path),
            Edge(f"symbol:{repo}:{path}#t", f"module:{repo}:tests.test_same", "tests", path=path),
        ]
        graph.replace_file(repo, path, "0" * 64, 1, "python", nodes, edges, "2026-11-28T00:00:00Z")

    add("one")
    add("two")
    assert graph.neighbors("symbol:one:tests/test_same.py#t", "out", kinds=["tests"])
    assert graph.neighbors("symbol:two:tests/test_same.py#t", "out", kinds=["tests"])
    assert graph.file_record("one", path)["sha256"] == "0" * 64
    graph.close()


def test_open_readonly_refuses_an_uncheckpointed_wal_in_a_read_only_folder(tmp_path: Path) -> None:
    """immutable=1 ignores a -wal; a read-only folder cannot apply it, so the open must fail."""
    import os

    from phrour_repograph.graph import UncheckpointedStore

    if not hasattr(os, "geteuid"):
        pytest.skip("folder modes are POSIX only; Windows ignores them")
    if os.geteuid() == 0:
        pytest.skip("root ignores the folder mode")
    db = tmp_path / "db" / "graph.db"
    db.parent.mkdir()
    writer = Graph(db)
    writer.upsert_node(Node(kind="function", key="symbol:r:a.py#a", name="a", repo="r", path="a.py"))
    writer.conn.commit()
    ro = tmp_path / "ro"
    ro.mkdir()
    shutil.copyfile(db, ro / "graph.db")
    shutil.copyfile(Path(str(db) + "-wal"), ro / "graph.db-wal")
    writer.close()
    os.chmod(ro, 0o500)
    try:
        with pytest.raises(UncheckpointedStore):
            Graph.open_readonly(ro / "graph.db")
    finally:
        os.chmod(ro, 0o700)
