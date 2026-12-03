"""impact --no-index stays read-only; WAL survives a concurrent indexer + reader. Offline."""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "svc"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("def run():\n    return 1\n")
    (root / "src" / "db.py").write_text("import app\n\nDB = 'sqlite'\n")
    return root


def node_count(db: str) -> int:
    graph = Graph(db)
    try:
        return graph.conn.execute("SELECT count(*) FROM nodes").fetchone()[0]
    finally:
        graph.close()


def db_bytes(db: str) -> bytes:
    return Path(db).read_bytes()


def test_impact_is_read_only_by_default(repo: Path, tmp_path: Path, capsys):
    """Acceptance: impact twice leaves the database bytes untouched."""
    db = str(tmp_path / "graph.db")
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    before = db_bytes(db)
    for _ in range(2):
        rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py", "--json"])
        assert rc in (0, 1)
        data = json.loads(capsys.readouterr().out)
        assert data["stale_index"] is False
    assert db_bytes(db) == before, "read-only analysis must not touch the database"


def test_refresh_updates_the_database(repo: Path, tmp_path: Path, capsys):
    db = str(tmp_path / "graph.db")
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    before = db_bytes(db)
    (repo / "src" / "app.py").write_text("def run():\n    return 2\n\n\ndef extra():\n    return 3\n")
    rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py", "--refresh", "--json"])
    capsys.readouterr()
    assert rc in (0, 1)
    assert db_bytes(db) != before, "--refresh must re-index"
    rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py", "--json"])
    capsys.readouterr()
    assert rc in (0, 1)


def test_stale_index_flag_and_warning(repo: Path, tmp_path: Path, capsys):
    db = str(tmp_path / "graph.db")
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    (repo / "src" / "db.py").write_text("import app\n\nDB = 'postgres'\n\nPOOL = 4\n")
    rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py", "--json"])
    captured = capsys.readouterr()
    assert rc in (0, 1)
    data = json.loads(captured.out)
    assert data["stale_index"] is True
    assert "stale" in captured.err


def test_missing_database_exits_four_with_the_fix(repo: Path, tmp_path: Path, capsys):
    db = str(tmp_path / "never.db")
    rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py"])
    assert rc == 4
    err = capsys.readouterr().err
    assert "no database" in err and "index" in err
    rc = main(["--db", db, "select-tests", str(repo), "--files", "src/app.py"])
    assert rc == 4


def test_unindexed_repository_is_named(repo: Path, tmp_path: Path, capsys):
    db = str(tmp_path / "graph.db")
    main(["--db", db, "init"])
    rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py"])
    assert rc == 4
    assert "is not indexed" in capsys.readouterr().err


def test_no_index_flag_still_works_but_warns(repo: Path, tmp_path: Path, capsys):
    import warnings as _warnings

    db = str(tmp_path / "graph.db")
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    with _warnings.catch_warnings(record=True) as caught:
        _warnings.simplefilter("always")
        rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py", "--no-index"])
    assert rc in (0, 1)
    assert any(issubclass(w.category, DeprecationWarning) for w in caught), "--no-index must warn"


def test_concurrent_indexer_and_reader_no_lock_errors(repo: Path, tmp_path: Path):
    """One thread re-indexes with changing files (writes), one reads: WAL plus
    busy_timeout=5000 must absorb it with no OperationalError on either side."""
    db = str(tmp_path / "graph.db")
    assert main(["--db", db, "init"]) == 0
    errors: list[BaseException] = []
    stop = threading.Event()
    iterations = 25

    def writer() -> None:
        graph = Graph(db)
        try:
            for i in range(iterations):
                (repo / "src" / "db.py").write_text(f"import app\n\nV = {i}\n")
                index_repository(graph, repo)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            graph.close()
            stop.set()

    def reader() -> None:
        graph = Graph(db)
        try:
            seen = 0
            while not stop.is_set() or seen < 3:
                seen += 1
                graph.conn.execute("SELECT count(*) FROM nodes").fetchone()
                graph.conn.execute("SELECT count(*) FROM edges").fetchone()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            graph.close()

    threads = [threading.Thread(target=writer), threading.Thread(target=reader)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert not any(t.is_alive() for t in threads), "thread hung: lock contention"
    assert errors == [], f"concurrent access raised: {errors!r}"
    assert node_count(db) > 0
