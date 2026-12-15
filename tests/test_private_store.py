"""Stores are private to their user (2026-12-15: stores on a workstation were 0755/0644)."""

import os
import stat
import sys

import pytest

from phrour_repograph.private import private_store, set_private_umask

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes only")


def mode(p):
    return stat.S_IMODE(p.stat().st_mode)


def test_old_world_readable_store_is_tightened(tmp_path):
    store = tmp_path / "store"
    store.mkdir(mode=0o755)
    db = store / "graph.db"
    db.write_text("x")
    (store / "graph.db-wal").write_text("x")
    os.chmod(store, 0o755)
    os.chmod(db, 0o644)
    os.chmod(store / "graph.db-wal", 0o644)
    private_store(db)
    assert mode(store) == 0o700
    assert mode(db) == 0o600
    assert mode(store / "graph.db-wal") == 0o600


def test_new_store_is_private(tmp_path):
    old = os.umask(0o022)
    try:
        set_private_umask()
        db = private_store(tmp_path / "new" / "graph.db")
        db.write_text("x")
        assert mode(db.parent) == 0o700
        assert mode(db) == 0o600
    finally:
        os.umask(old)


def test_observation_and_vector_stores_are_tightened(tmp_path):
    from phrour_repograph.observe import ObservationStore
    from phrour_repograph.vectors import VectorStore

    for cls, name in ((ObservationStore, "observations.db"), (VectorStore, "vectors.db")):
        folder = tmp_path / name.split(".")[0]
        old = os.umask(0o022)
        try:
            cls(folder / name).conn.close()
        finally:
            os.umask(old)
        os.chmod(folder, 0o755)
        os.chmod(folder / name, 0o644)
        cls(folder / name, readonly=True).conn.close()
        assert mode(folder) == 0o700, name
        assert mode(folder / name) == 0o600, name


def test_new_store_file_is_private_without_the_cli_umask(tmp_path):
    old = os.umask(0o022)
    try:
        db = private_store(tmp_path / "lib" / "graph.db")
    finally:
        os.umask(old)
    assert mode(db) == 0o600
