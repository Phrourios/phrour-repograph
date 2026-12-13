"""`watch`: a batch leaves the store as a fresh `index --force` would, byte for byte."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from phrour_repograph.cli import main
from phrour_repograph.graph import Graph
from phrour_repograph.index import iter_files, _secret_like
from phrour_repograph.storelock import writer_lock
from phrour_repograph.trust import TrustConfig, load_trust
from phrour_repograph.watch import Watcher, scan_tree

SRC = str(Path(__file__).resolve().parents[1] / "src")

TREE = {
    "pyproject.toml": '[project]\nname = "demo"\ndependencies = ["requests"]\n',
    "src/pkg/__init__.py": "",
    "src/pkg/core.py": "import requests\n\n\ndef fetch(url):\n    return requests.get(url)\n",
    "src/pkg/api.py": "from pkg.core import fetch\nfrom . import util\n\n\ndef handler():\n    return fetch('x')\n",
    "tests/test_api.py": "from pkg.api import handler\n\n\ndef test_handler():\n    handler()\n",
    "README.md": "# Demo\n\nSee [helpers](src/pkg/util.py) and [core](src/pkg/core.py).\n",
    "docker-compose.yml": "services:\n  web:\n    image: nginx:1.25\n    ports:\n      - '8080:80'\n",
}


def write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def export(db: Path, capsys) -> str:
    capsys.readouterr()
    assert main(["--db", str(db), "export"]) == 0
    return capsys.readouterr().out


def fresh_export(tmp_path: Path, root: Path, capsys, *extra: str) -> str:
    db = tmp_path / f"fresh-{time.monotonic_ns()}.db"
    assert main(["--db", str(db), "index", "--force", *extra, str(root)]) == 0
    return export(db, capsys)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "demo"
    write(root, TREE)
    return root


def watcher(db: Path, root: Path, trust: TrustConfig | None = None, out=None) -> Watcher:
    return Watcher(str(db), [root], trust=trust or TrustConfig(), interval=0.05, debounce=0.0, out=out)


def bump(path: Path) -> None:
    """Make sure the stat key moves even on a coarse-mtime filesystem."""
    info = path.stat()
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))


def test_once_matches_fresh_force_index(tmp_path, repo, capsys):
    db = tmp_path / "g.db"
    assert main(["--db", str(db), "watch", "--once", str(repo)]) == 0
    line = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert line["event"] == "sync" and line["files_added"] == len(TREE)
    assert {"time", "repo", "files", "nodes_added", "nodes_removed", "edges_added", "edges_removed", "ms"} <= line.keys()
    assert export(db, capsys) == fresh_export(tmp_path, repo, capsys)


def test_add_change_delete_rename(tmp_path, repo, capsys):
    db = tmp_path / "g.db"
    sink = open(os.devnull, "w")
    w = watcher(db, repo, out=sink)
    try:
        w.start()
        assert w.poll() == []  # quiet tree: no batch

        # add: util.py appears; api.py (`from . import util`) and README (links it) re-resolve
        write(repo, {"src/pkg/util.py": "def helper():\n    return 2\n"})
        [record] = w.poll()
        assert record["files_added"] == 1 and record["files"] == 1
        assert export(db, capsys) == fresh_export(tmp_path, repo, capsys)

        # change
        target = repo / "src/pkg/core.py"
        target.write_text("import requests\n\n\ndef fetch(url, timeout=3):\n    return requests.get(url)\n\n\ndef extra():\n    pass\n")
        bump(target)
        [record] = w.poll()
        assert record["files_changed"] >= 1 and record["nodes_added"] >= 1
        assert export(db, capsys) == fresh_export(tmp_path, repo, capsys)

        # delete: its nodes and edges go, as `index` removes them
        (repo / "src/pkg/util.py").unlink()
        [record] = w.poll()
        assert record["files_removed"] == 1 and record["nodes_removed"] >= 1
        graph = Graph(db)
        assert graph.conn.execute("SELECT count(*) FROM nodes WHERE path = 'src/pkg/util.py'").fetchone()[0] == 0
        assert graph.conn.execute("SELECT count(*) FROM edges WHERE path = 'src/pkg/util.py'").fetchone()[0] == 0
        graph.close()
        assert export(db, capsys) == fresh_export(tmp_path, repo, capsys)

        # rename: a module others import moves; importers re-resolve in the same batch
        (repo / "src/pkg/core.py").rename(repo / "src/pkg/net.py")
        [record] = w.poll()
        assert record["files_added"] == 1 and record["files_removed"] == 1
        assert export(db, capsys) == fresh_export(tmp_path, repo, capsys)

        # a new local module shadows a third-party import: `import requests` turns local
        write(repo, {"src/requests.py": "def get(url):\n    return url\n"})
        assert len(w.poll()) == 1
        assert export(db, capsys) == fresh_export(tmp_path, repo, capsys)

        # a package __init__ goes: relative imports lose their package key
        (repo / "src/pkg/__init__.py").unlink()
        assert len(w.poll()) == 1
        assert export(db, capsys) == fresh_export(tmp_path, repo, capsys)

        # touch without a content change: one batch, nothing re-indexed
        bump(repo / "README.md")
        [record] = w.poll()
        assert record["indexed"] == 0 and record["edges_added"] == record["edges_removed"] == 0
    finally:
        w.close()
        sink.close()


def test_ignored_file_never_enters_the_graph(tmp_path, repo, capsys):
    db = tmp_path / "g.db"
    trust = load_trust(None, ["generated/**", "*.gen.py"])
    sink = open(os.devnull, "w")
    w = watcher(db, repo, trust=trust, out=sink)
    try:
        w.start()
        write(repo, {"generated/out.py": "def leaked():\n    pass\n", "src/pkg/x.gen.py": "def also():\n    pass\n"})
        assert w.poll() == []  # ignored paths are not even a change
        write(repo, {"src/pkg/real.py": "def real():\n    pass\n"})
        assert len(w.poll()) == 1
    finally:
        w.close()
        sink.close()
    text = export(db, capsys)
    assert "generated/out.py" not in text and "x.gen.py" not in text and "leaked" not in text
    assert "real.py" in text
    assert text == fresh_export(tmp_path, repo, capsys, "--ignore", "generated/**", "--ignore", "*.gen.py")


def test_scan_matches_index_walk(tmp_path, repo):
    write(repo, {"node_modules/x.js": "x", "vendor/sub/.git/HEAD": "ref", "vendor/sub/a.py": "", ".env": "S=1", "skip/me.py": ""})
    (repo / "link.py").symlink_to(repo / "src/pkg/core.py")
    ignore = load_trust(None, ["skip/**"]).ignore_set()
    walked = [p for p in iter_files(repo, ignore=ignore) if not _secret_like(p)]
    assert [entry[0] for entry in scan_tree(repo, ignore).values()] == walked


def test_burst_is_one_batch(tmp_path, repo):
    db = tmp_path / "g.db"
    lines: list[str] = []

    class Out:
        def write(self, text):
            lines.append(text)

        def flush(self):
            pass

    w = Watcher(str(db), [repo], trust=TrustConfig(), interval=0.02, debounce=0.4, out=Out())
    steps = iter(range(1000))
    real_sleep = time.sleep

    def fake_sleep(seconds):
        step = next(steps)
        if step < 5:  # five quick writes, far inside the debounce window
            write(repo, {f"src/pkg/burst{step}.py": f"V = {step}\n"})
        if step > 5 and any('"change"' in line for line in lines):
            w.stopping = True
        real_sleep(seconds)

    w._sleep = fake_sleep
    assert w.run() == 0
    changes = [json.loads(line) for line in lines if '"change"' in line]
    assert len(changes) == 1 and changes[0]["files_added"] == 5


def test_waits_for_another_writer(tmp_path, repo):
    db = tmp_path / "g.db"
    Graph(db).close()
    sink = open(os.devnull, "w")
    w = watcher(db, repo, out=sink)
    done = threading.Event()
    with writer_lock(db):
        thread = threading.Thread(target=lambda: (w.start(), w.close(), done.set()))
        thread.start()
        time.sleep(0.4)
        assert not done.is_set()  # blocked on the lock, wrote nothing
    thread.join(10)
    sink.close()
    assert done.is_set()
    graph = Graph(db)
    assert graph.conn.execute("SELECT count(*) FROM files").fetchone()[0] == len(TREE)
    graph.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize("signame", ["SIGINT", "SIGTERM"])
def test_signal_exits_zero(tmp_path, repo, signame):
    env = dict(os.environ, PYTHONPATH=SRC)
    proc = subprocess.Popen(
        [sys.executable, "-m", "phrour_repograph.cli", "--db", str(tmp_path / "g.db"), "watch", "--interval", "0.1", str(repo)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True,
    )
    try:
        first = proc.stdout.readline()  # the sync line: the loop is running
        assert json.loads(first)["event"] == "sync"
        proc.send_signal(getattr(signal, signame))
        assert proc.wait(timeout=10) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_impact_refresh_waits_for_the_writer_lock(tmp_path: Path):
    from phrour_repograph.cli import main as cli_main
    from phrour_repograph.storelock import writer_lock

    repo = tmp_path / "lockrepo"
    repo.mkdir()
    (repo / "a.py").write_text("def f():\n    return 1\n")
    db = tmp_path / "store" / "graph.db"
    assert cli_main(["--db", str(db), "index", str(repo), "--repo", "lockrepo"]) == 0
    done = []
    with writer_lock(db):
        worker = threading.Thread(target=lambda: done.append(cli_main(
            ["--db", str(db), "impact", str(repo), "--files", "a.py", "--refresh", "--json"])))
        worker.start()
        time.sleep(0.5)
        assert worker.is_alive() and not done  # blocked behind the held lock
    worker.join(timeout=20)
    assert done and done[0] in (0, 1)


def test_virtualenv_under_any_name_is_skipped(tmp_path, repo):
    # A venv named `.venv-docs` is not in SKIP_DIRS by name; its pyvenv.cfg marks it.
    write(repo, {".venv-docs/pyvenv.cfg": "home = /usr/bin\n",
                 ".venv-docs/lib/python3/site-packages/jnius/__init__.py": "import jnius\n",
                 "docs-env/pyvenv.cfg": "home = /usr/bin\n", "docs-env/x.py": ""})
    walked = [p.relative_to(repo).as_posix() for p in iter_files(repo)]
    assert not [p for p in walked if p.startswith((".venv-docs/", "docs-env/"))]
    scanned = [entry[0].relative_to(repo).as_posix() for entry in scan_tree(repo, None).values()]
    assert scanned == walked
