"""impact --no-index stays read-only; WAL survives a concurrent indexer + reader. Offline."""

from __future__ import annotations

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


def test_impact_no_index_writes_nothing(repo: Path, tmp_path: Path, capsys):
    db = str(tmp_path / "graph.db")
    assert main(["--db", db, "init"]) == 0

    rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py", "--no-index"])

    assert rc in (0, 1)
    err = capsys.readouterr().err
    assert "not in the database" in err
    assert node_count(db) == 0, "--no-index must not add nodes"


def test_impact_default_still_indexes(repo: Path, tmp_path: Path):
    db = str(tmp_path / "graph.db")
    assert main(["--db", db, "init"]) == 0
    rc = main(["--db", db, "impact", str(repo), "--files", "src/app.py"])
    assert rc in (0, 1)
    assert node_count(db) > 0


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
