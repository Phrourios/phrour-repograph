"""`doctor`: read-only diagnosis of a store, its folder and the observe config."""

from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import sys
import threading
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.model import Node  # noqa: E402
from phrour_repograph.storelock import writer_lock  # noqa: E402


def healthy_store(tmp_path: Path) -> Path:
    db = tmp_path / "graph.db"
    graph = Graph(db)
    graph.upsert_node(Node(kind="function", key="symbol:r:a.py#a", name="a", repo="r", path="a.py"))
    graph.conn.commit()
    graph.close()
    return db


def run_doctor(db: Path, *extra: str) -> int:
    return main(["doctor", "--db", str(db), "--json", *extra])


def captured(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def test_healthy_store_exits_zero_with_all_keys(tmp_path: Path, capsys) -> None:
    db = healthy_store(tmp_path)
    code = run_doctor(db)
    data = captured(capsys)
    assert code == 0
    assert data["exit_code"] == 0
    assert data["ok"] is True
    assert [check["name"] for check in data["checks"]] == [
        "python",
        "store",
        "sidecars",
        "lock",
        "disk",
        "observe",
        "extras",
    ]
    assert all(check["status"] == "ok" for check in data["checks"])
    store = data["checks"][1]
    assert "schema 3" in store["detail"]


def test_missing_store_exits_two(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "nope" / "graph.db"
    assert run_doctor(missing) == 2
    data = captured(capsys)
    store = next(check for check in data["checks"] if check["name"] == "store")
    assert store["status"] == "fail"
    assert "no store" in store["detail"]


def test_foreign_schema_exits_two_with_message(tmp_path: Path, capsys) -> None:
    db = tmp_path / "graph.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    assert run_doctor(db) == 2
    data = captured(capsys)
    store = next(check for check in data["checks"] if check["name"] == "store")
    assert store["status"] == "fail"
    assert "StoreVersionError" in store["detail"]
    assert "schema version 99" in store["detail"]


@pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="folder modes are POSIX only, and root ignores them")
def test_read_only_folder_with_wal_names_the_copy_remedy(tmp_path: Path, capsys) -> None:
    db = healthy_store(tmp_path)
    ro = tmp_path / "ro"
    ro.mkdir()
    writer = Graph(db)
    writer.upsert_node(Node(kind="function", key="symbol:r:b.py#b", name="b", repo="r", path="b.py"))
    writer.conn.commit()
    shutil.copyfile(db, ro / "graph.db")
    shutil.copyfile(db.with_name(db.name + "-wal"), ro / "graph.db-wal")
    writer.close()
    os.chmod(ro, 0o500)
    try:
        code = run_doctor(ro / "graph.db")
        data = captured(capsys)
    finally:
        os.chmod(ro, 0o700)
    assert code == 2
    details = " ".join(check["detail"] for check in data["checks"] if check["status"] == "fail")
    assert "copy" in details
    assert "writable folder" in details


def test_held_writer_lock_is_reported(tmp_path: Path, capsys) -> None:
    db = healthy_store(tmp_path)
    acquired = threading.Event()
    release = threading.Event()

    def hold() -> None:
        with writer_lock(db):
            acquired.set()
            release.wait(10)

    thread = threading.Thread(target=hold)
    thread.start()
    try:
        assert acquired.wait(10)
        code = run_doctor(db)
        data = captured(capsys)
    finally:
        release.set()
        thread.join(10)
    assert not thread.is_alive()
    lock = next(check for check in data["checks"] if check["name"] == "lock")
    assert lock["status"] == "warn"
    assert "held" in lock["detail"]
    assert code == 1


def test_json_is_stable(tmp_path: Path, capsys) -> None:
    db = healthy_store(tmp_path)
    assert run_doctor(db) == 0
    first = capsys.readouterr().out
    assert run_doctor(db) == 0
    second = capsys.readouterr().out
    assert first == second
    json.loads(first)


def test_doctor_leaves_mtime_and_file_list_unchanged(tmp_path: Path) -> None:
    db = healthy_store(tmp_path)
    before = sorted((path.name, path.stat().st_mtime_ns) for path in tmp_path.iterdir())
    assert run_doctor(db) == 0
    after = sorted((path.name, path.stat().st_mtime_ns) for path in tmp_path.iterdir())
    assert after == before
    assert not db.with_name(db.name + ".lock").exists()


def test_doctor_makes_no_socket_call(tmp_path: Path, monkeypatch) -> None:
    db = healthy_store(tmp_path)

    def refuse(*_args, **_kwargs):
        raise AssertionError("doctor opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert run_doctor(db) == 0
