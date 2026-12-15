"""Store hardening: STRICT tables, version refusal, hostile-file rejection, FTS, journaling."""

from __future__ import annotations

import pathlib
import sqlite3

import pytest

from phrour_repograph.graph import (
    CURRENT_SCHEMA_VERSION,
    Graph,
    StoreVersionError,
    UntrustedDatabaseError,
)
from phrour_repograph.model import Edge, Node


def _seed(graph: Graph) -> None:
    graph.upsert_node(Node(kind="function", key="symbol:r:a.py#login", name="login", repo="r", path="a.py", line=3))
    graph.upsert_node(
        Node(kind="module", key="module:r:a", name="a", repo="r", path="a.py", line=1, attrs={"doc": "auth helpers"})
    )
    graph.upsert_edge(Edge(src="module:r:a", dst="symbol:r:a.py#login", kind="defines", path="a.py", line=3))
    graph.conn.commit()


def test_core_tables_are_strict(tmp_path):
    graph = Graph(tmp_path / "g.db")
    rows = {row["name"]: row for row in graph.conn.execute("PRAGMA table_list")}
    for table in ("nodes", "edges", "files", "meta"):
        assert rows[table]["strict"] == 1, f"{table} is not STRICT"
    graph.close()


def test_user_version_matches_ontology(tmp_path):
    path = tmp_path / "g.db"
    Graph(path).close()
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == CURRENT_SCHEMA_VERSION
    assert conn.execute("SELECT value FROM meta WHERE key='tool_version'").fetchone()[0]
    conn.close()


def test_newer_store_is_refused(tmp_path):
    path = tmp_path / "g.db"
    Graph(path).close()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version=99")
    conn.commit()
    conn.close()
    with pytest.raises(StoreVersionError):
        Graph(path)


def test_legacy_unversioned_store_is_refused(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE edges(a TEXT);")
    conn.commit()
    conn.close()
    with pytest.raises(StoreVersionError):
        Graph(path)


def test_open_readonly_blocks_writes(tmp_path):
    path = tmp_path / "g.db"
    graph = Graph(path)
    _seed(graph)
    graph.close()
    reader = Graph.open_readonly(path)
    with pytest.raises(sqlite3.OperationalError):
        reader.conn.execute("INSERT INTO meta(key, value) VALUES('x','y')")
    assert reader.get("symbol:r:a.py#login")["name"] == "login"
    reader.close()


def test_hostile_view_and_table_fail_closed(tmp_path):
    path = tmp_path / "evil.db"
    Graph(path).close()
    conn = sqlite3.connect(path)
    conn.executescript("CREATE VIEW sneak AS SELECT 1; CREATE TABLE evil(x TEXT);")
    conn.commit()
    conn.close()
    with pytest.raises(UntrustedDatabaseError):
        Graph.open_readonly(path)


def test_hostile_trigger_fails_closed(tmp_path):
    path = tmp_path / "trigger.db"
    Graph(path).close()
    conn = sqlite3.connect(path)
    conn.execute("CREATE TRIGGER boom AFTER INSERT ON meta BEGIN DELETE FROM edges; END")
    conn.commit()
    conn.close()
    with pytest.raises(UntrustedDatabaseError):
        Graph.open_readonly(path)


def test_foreign_fts_trigger_name_fails_closed(tmp_path):
    path = tmp_path / "fakefts.db"
    Graph(path).close()
    conn = sqlite3.connect(path)
    conn.execute("CREATE TRIGGER nodes_fts_zz AFTER INSERT ON meta BEGIN DELETE FROM edges; END")
    conn.commit()
    conn.close()
    with pytest.raises(UntrustedDatabaseError):
        Graph.open_readonly(path)


def test_fts_search_ranks_are_stable(tmp_path):
    graph = Graph(tmp_path / "g.db")
    _seed(graph)
    first = [node["key"] for node in graph.search_text("login")]
    second = [node["key"] for node in graph.search_text("login")]
    assert first == second
    assert "symbol:r:a.py#login" in first
    # attrs text is searchable, quoted tokens cannot break the FTS grammar
    assert "module:r:a" in [node["key"] for node in graph.search_text('"auth helpers"')]
    assert graph.search_text('AND OR " "') == []
    graph.close()


def test_fts_tracks_updates_and_deletes(tmp_path):
    graph = Graph(tmp_path / "g.db")
    _seed(graph)
    graph.upsert_node(
        Node(kind="function", key="symbol:r:a.py#login", name="login_v2", repo="r", path="a.py", line=3)
    )
    graph.conn.commit()
    keys = [node["key"] for node in graph.search_text("login_v2")]
    assert keys == ["symbol:r:a.py#login"]
    graph.remove_file("r", "a.py")
    assert graph.search_text("login_v2") == []
    graph.close()


def test_vacuum_into_is_single_file(tmp_path):
    graph = Graph(tmp_path / "g.db")
    _seed(graph)
    copy = graph.vacuum_into(tmp_path / "export.db")
    graph.close()
    assert copy.exists()
    assert not (tmp_path / "export.db-wal").exists()
    assert not (tmp_path / "export.db-shm").exists()
    reader = Graph.open_readonly(copy)
    assert reader.get("symbol:r:a.py#login")["name"] == "login"
    reader.close()


def test_network_fs_linux_mounts_parser(monkeypatch, tmp_path):
    from phrour_repograph import graph as graph_module

    fake = tmp_path / "proc-mounts"
    fake.write_text(
        "/dev/sda1 / ext4 rw 0 0\n"
        "server:/share /mnt/share nfs4 rw 0 0\n"
        "/dev/nvme0n1 /home xfs rw 0 0\n",
        encoding="utf-8",
    )
    real_open = open

    def patched_open(target, *args, **kwargs):
        if str(target) == "/proc/mounts":
            return real_open(fake, *args, **kwargs)
        return real_open(target, *args, **kwargs)

    monkeypatch.setattr("builtins.open", patched_open)
    assert graph_module._network_fs_linux("/mnt/share/db/graph.db") is True
    assert graph_module._network_fs_linux("/home/user/graph.db") is False
    assert graph_module._network_fs_linux("/mnt/sharex/graph.db") is False  # prefix, not mount


def test_network_fs_windows_drive_type(monkeypatch):
    from phrour_repograph import graph as graph_module

    monkeypatch.setattr(
        graph_module,
        "_win_get_drive_type",
        # Real winbase.h values: DRIVE_FIXED = 3 (local disk), DRIVE_REMOTE = 4 (mapped drive, UNC).
        lambda drive: 4 if drive in ("V:\\", "\\\\nas\\share\\") else 3,
    )
    assert graph_module._network_fs_windows(pathlib.Path("V:\\graphs\\g.db")) is True
    assert graph_module._network_fs_windows(pathlib.Path("C:\\users\\t\\g.db")) is False
    assert graph_module._network_fs_windows(pathlib.Path("\\\\nas\\share\\graphs\\g.db")) is True


def test_network_fs_darwin_mount_parser(monkeypatch):
    from phrour_repograph import graph as graph_module

    monkeypatch.setattr(
        graph_module,
        "_darwin_mount_lines",
        lambda: [
            "server:/share on /Volumes/share (nfs, nodev, nosuid, mounted by t)",
            "/dev/disk3s1s1 on / (apfs, sealed, local, read-only)",
        ],
    )
    assert graph_module._network_fs_darwin("/Volumes/share/g.db") is True
    assert graph_module._network_fs_darwin("/Users/t/g.db") is False


def test_journal_mode_follows_network_flag(monkeypatch, tmp_path):
    from phrour_repograph import graph as graph_module

    monkeypatch.setattr(graph_module, "_is_network_fs", lambda p: str(p).startswith(str(tmp_path / "nas")))
    assert graph_module._journal_mode(tmp_path / "nas" / "g.db") == "DELETE"
    assert graph_module._journal_mode(tmp_path / "g.db") == "WAL"


def test_two_repos_same_relative_path_do_not_collide(tmp_path):
    graph = Graph(tmp_path / "g.db")
    for repo in ("alpha", "beta"):
        graph.upsert_node(Node(kind="function", key=f"symbol:{repo}:tests/test_x.py#t", name="t", repo=repo, path="tests/test_x.py", line=1))
    graph.conn.commit()
    assert len(graph.query(path="tests/test_x.py")) == 2
    graph.remove_file("alpha", "tests/test_x.py")
    remaining = graph.query(path="tests/test_x.py")
    assert [node["repo"] for node in remaining] == ["beta"]
    graph.close()


def test_older_store_is_refused(tmp_path):
    path = tmp_path / "g.db"
    Graph(path).close()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version=1")  # a 0.1.x store, before ontology 0.2
    conn.commit()
    conn.close()
    with pytest.raises(StoreVersionError):
        Graph(path)


def test_stats_lists_repositories(tmp_path):
    from phrour_repograph.index import index_repository

    root = tmp_path / "solo"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "m.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    graph = Graph(tmp_path / "g.db")
    summary = index_repository(graph, root)
    stats = graph.stats()
    assert set(stats["repos"]) == {summary.repo}
    entry = stats["repos"][summary.repo]
    assert entry["files"] == 1 and entry["nodes"] > 0
    graph.close()
