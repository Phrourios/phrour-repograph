"""`up`: one command from a folder to a live UI, and a clean stop."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

from phrour_repograph.cli import main
from phrour_repograph.graph import Graph
from phrour_repograph.history import HistoryStore
from phrour_repograph.storelock import writer_lock
from phrour_repograph.up import Up, UpOptions, bind_free_port, default_store, is_workspace, run_up


@pytest.fixture(autouse=True)
def _private_data_dir(tmp_path_factory, monkeypatch):
    # The default store must never land in the real per-user data dir during a test.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path_factory.mktemp("xdg-data")))
    if sys.platform == "win32":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path_factory.mktemp("local-app-data")))


def make_repo(root: Path) -> Path:
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (root / "pkg" / "core.py").write_text("def fetch(url):\n    return url\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_core.py").write_text(
        "from pkg.core import fetch\n\n\ndef test_fetch():\n    assert fetch('x')\n", encoding="utf-8"
    )
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def test_once_builds_graph_and_history_in_the_default_store(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path / "demo")
    assert main(["up", "--once", str(repo)]) == 0
    store = default_store()
    data_home = os.environ["LOCALAPPDATA"] if sys.platform == "win32" else os.environ["XDG_DATA_HOME"]
    assert store.parents[2] == Path(data_home)
    assert f"store: {store}" in capsys.readouterr().out
    assert store.exists() and (store.parent / "history.db").exists()
    graph = Graph.open_readonly(store)
    try:
        assert graph.stats()["files"] >= 3
    finally:
        graph.close()


def test_once_with_db_flag(tmp_path, capsys):
    repo = make_repo(tmp_path / "demo")
    db = tmp_path / "s" / "graph.db"
    assert main(["up", "--db", str(db), "--once", str(repo)]) == 0
    assert db.exists() and (db.parent / "history.db").exists()
    # the global --db works too
    db2 = tmp_path / "t" / "graph.db"
    assert main(["--db", str(db2), "up", "--once", str(repo)]) == 0
    assert db2.exists()


def test_default_store_per_platform():
    env = {"HOME": "/h", "XDG_DATA_HOME": "/x", "LOCALAPPDATA": "C:/L"}
    assert default_store(env, "linux") == Path("/x/phrour-repograph/store/graph.db")
    assert default_store({"HOME": "/h"}, "linux") == Path("/h/.local/share/phrour-repograph/store/graph.db")
    assert default_store(env, "darwin") == Path("/h/Library/Application Support/phrour-repograph/store/graph.db")
    assert default_store(env, "win32") == Path("C:/L/phrour-repograph/store/graph.db")


def test_workspace_detection(tmp_path, capsys):
    space = tmp_path / "space"
    make_repo(space / "one")
    make_repo(space / "two")
    (space / "notes").mkdir()
    assert is_workspace(space)
    assert not is_workspace(space / "one")
    assert not is_workspace(space / "notes")
    db = tmp_path / "graph.db"
    assert main(["up", "--db", str(db), "--once", str(space)]) == 0
    graph = Graph.open_readonly(db)
    try:
        repos = {row[0] for row in graph.conn.execute("SELECT DISTINCT repo FROM files")}
    finally:
        graph.close()
    assert len(repos) == 2
    assert all(name.startswith(("one", "two")) for name in repos)


def test_port_fallback_when_taken():
    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    held.listen(1)
    taken = held.getsockname()[1]
    tried = []

    def make(port):
        tried.append(port)
        sock = socket.socket()
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            sock.close()
            raise
        return sock

    try:
        sock = bind_free_port(make, taken)
        try:
            assert sock.getsockname()[1] != taken
            assert tried[0] == taken and len(tried) >= 2
        finally:
            sock.close()
    finally:
        held.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="systemd user units are Linux only")
def test_print_service(tmp_path, capsys):
    repo = make_repo(tmp_path / "demo")
    db = tmp_path / "graph.db"
    assert main(["up", "--db", str(db), "--port", "9000", "--print-service", str(repo)]) == 0
    unit = capsys.readouterr().out
    assert "[Service]" in unit and "[Install]" in unit and "WantedBy=default.target" in unit
    exec_line = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
    assert " up --db " in exec_line and str(db) in exec_line and "--port 9000" in exec_line
    assert exec_line.endswith(str(repo))
    assert "--print-service" not in exec_line
    assert not db.exists()  # printed only: nothing indexed, nothing installed


def _get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310 - loopback test server
        return response.read().decode("utf-8", "replace")


def test_run_serves_and_stops_cleanly(tmp_path):
    repo = make_repo(tmp_path / "demo")
    db = tmp_path / "store" / "graph.db"
    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    held.listen(1)
    taken = held.getsockname()[1]
    stop = threading.Event()
    box: dict = {}

    options = UpOptions(db=db, paths=[repo], port=taken, record_every=0.2, interval=0.1, debounce=0.05)
    thread = threading.Thread(
        target=lambda: box.setdefault("code", run_up(options, stop=stop, on_start=lambda up: box.setdefault("up", up)))
    )
    thread.start()
    try:
        for _ in range(200):
            if "up" in box:
                break
            threading.Event().wait(0.05)
        up: Up = box["up"]
        assert up.ready.wait(60)
        assert up.url and f":{taken}/" not in up.url  # port fallback in the live path
        page = _get(up.url)
        assert "<html" in page.lower()
        assert '"files"' in _get(up.url + "api/stats")
        # a file save reaches the graph through the watcher
        (repo / "pkg" / "extra.py").write_text("def extra():\n    return 2\n", encoding="utf-8")
        for _ in range(100):
            graph = Graph.open_readonly(db)
            try:
                found = graph.query(name="extra", kind="function")
            finally:
                graph.close()
            if found:
                break
            threading.Event().wait(0.1)
        assert found
    finally:
        stop.set()
        thread.join(30)
        held.close()
    assert not thread.is_alive()
    assert box["code"] == 0
    assert not any(t.name.startswith("up-") and t.is_alive() for t in threading.enumerate())
    with writer_lock(db, timeout=0):
        pass  # released: a new writer gets it at once
    with pytest.raises(OSError):
        _get(up.url)


def test_observe_runs_on_its_own_slower_schedule(tmp_path):
    up = Up(UpOptions(db=tmp_path / "graph.db", paths=[], record_every=0.01, observe_every=0.25))
    up._observe = object()
    probes, records = [], []
    up._run_observe = lambda: probes.append(1)
    up.record = lambda: records.append(1)
    worker = threading.Thread(target=up._record_loop)
    worker.start()
    threading.Event().wait(0.6)
    up.stop.set()
    worker.join(timeout=5)
    assert len(records) >= 10  # records on every tick
    assert 1 <= len(probes) <= 4  # probes only when observe is due


def test_observe_every_has_a_floor(tmp_path, capsys):
    repo = make_repo(tmp_path / "r")
    assert main(["--db", str(tmp_path / "g.db"), "up", str(repo), "--once", "--observe-every", "5"]) == 2
    assert "at least 30" in capsys.readouterr().err


def _facts(db: Path) -> tuple:
    graph = Graph.open_readonly(db)
    try:
        stats = graph.stats()
        files = sorted(tuple(row) for row in graph.conn.execute(
            "SELECT repo, path, sha256, size, indexer, indexed_at FROM files"
        ))
        return stats["nodes"], stats["edges"], files
    finally:
        graph.close()


def _counts(db: Path) -> tuple:
    store = HistoryStore(db.parent / "history.db")
    try:
        return (len(store.snapshots()), len(store.events()),
                store.conn.execute("SELECT COUNT(*) FROM changes").fetchone()[0])
    finally:
        store.close()


def test_second_once_writes_no_new_facts(tmp_path):
    repo = make_repo(tmp_path / "demo")
    db = tmp_path / "store" / "graph.db"
    assert main(["up", "--db", str(db), "--once", str(repo)]) == 0
    first = _facts(db)
    before = _counts(db)
    assert main(["up", "--db", str(db), "--once", str(repo)]) == 0
    assert _facts(db) == first  # no new node, edge or file row
    assert _counts(db) == before  # one baseline snapshot, no change or event


COMPOSE = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"127.0.0.1:8080:80\"\n"


def test_once_writes_the_declared_inventory_beside_the_store(tmp_path, capsys):
    # Photophore reads this file instead of graph.db (photophore-bridge.md, direction 1b).
    repo = make_repo(tmp_path / "demo")
    (repo / "docker-compose.yml").write_text(COMPOSE, encoding="utf-8")
    db = tmp_path / "store" / "graph.db"
    assert main(["up", "--db", str(db), "--once", str(repo)]) == 0
    target = db.parent / "declared-inventory.json"
    assert target.is_file()
    assert "declared inventory:" in capsys.readouterr().err
    assert main(["--db", str(db), "declared", "--json"]) == 0
    assert target.read_text(encoding="utf-8") == capsys.readouterr().out
    bindings = [b for r in __import__("json").loads(target.read_text())["repos"] for b in r["bindings"]]
    assert [(b["address"], b["host_port"]) for b in bindings] == [("127.0.0.1", 8080)]


def test_declared_inventory_is_rewritten_only_when_it_changes(tmp_path):
    repo = make_repo(tmp_path / "demo")
    db = tmp_path / "store" / "graph.db"
    up = Up(UpOptions(db=db, paths=[repo], once=True))
    assert up.index() == 0
    assert up.write_declared() is True
    target = db.parent / "declared-inventory.json"
    stamp = target.stat().st_mtime_ns
    assert up.write_declared() is False
    assert target.stat().st_mtime_ns == stamp
    (repo / "docker-compose.yml").write_text(COMPOSE, encoding="utf-8")
    assert up.index() == 0
    assert up.write_declared() is True
    assert not (db.parent / "declared-inventory.json.tmp").exists()


def test_declared_inventory_failure_does_not_stop_up(tmp_path, capsys):
    up = Up(UpOptions(db=tmp_path / "missing" / "graph.db", paths=[]))
    assert up.write_declared() is False
    assert "declared inventory not written" in capsys.readouterr().err
