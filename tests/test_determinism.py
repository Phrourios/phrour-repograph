"""Determinism: same input, same bytes. NFC paths, pinned stamps, repo overrides."""

from __future__ import annotations

import json
import unicodedata
from datetime import datetime, timezone

from phrour_repograph.graph import Graph
from phrour_repograph.index import index_repository, now_iso

EPOCH_STAMP = "2023-11-14T22:13:20Z"


def make_repo(root, files: dict[str, str]):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def test_repo_override_keeps_same_named_checkouts_apart(tmp_path):
    left = tmp_path / "app"
    right = tmp_path / "clone" / "app"
    make_repo(left, {"core.py": "def a():\n    return 1\n"})
    make_repo(right, {"core.py": "def b():\n    return 2\n"})
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, left, repo="app-a", now=EPOCH_STAMP)
    index_repository(graph, right, repo="app-b", now=EPOCH_STAMP)
    keys = {row["key"] for row in graph.conn.execute("SELECT key FROM nodes WHERE kind='file'")}
    assert {"file:app-a:core.py", "file:app-b:core.py"} <= keys
    graph.close()


def test_source_date_epoch_pins_the_stamp(monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    assert now_iso() == EPOCH_STAMP == datetime.fromtimestamp(1700000000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_paths_are_normalised_to_nfc(tmp_path):
    root = tmp_path / "cafe"
    nfd_name = "caf\u0065\u0301.py"  # e + combining acute, what macOS writes
    make_repo(root, {nfd_name: "def brew():\n    return 1\n"})
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root, now=EPOCH_STAMP)
    paths = [row["path"] for row in graph.conn.execute("SELECT path FROM nodes WHERE kind='file'")]
    assert paths and all(path == unicodedata.normalize("NFC", path) for path in paths)
    graph.close()


def test_reindex_of_same_content_is_byte_identical(tmp_path):
    root = tmp_path / "det"
    make_repo(
        root,
        {
            "pkg/__init__.py": "",
            "pkg/core.py": "import json\n\n\ndef load(raw):\n    return json.loads(raw)\n",
            "pkg/api.py": "from pkg.core import load\n\n\ndef handle(raw):\n    return load(raw)\n",
            "infra/Dockerfile": "FROM python:3.12-slim\nCMD [\"python\", \"-m\", \"pkg.api\"]\n",
        },
    )
    first = Graph(tmp_path / "a.db")
    index_repository(first, root, now=EPOCH_STAMP)
    second = Graph(tmp_path / "b.db")
    index_repository(second, root, now=EPOCH_STAMP)
    index_repository(second, root, now=EPOCH_STAMP, force=True)  # re-index changes nothing
    export_a = json.dumps(first.export(), sort_keys=True)
    export_b = json.dumps(second.export(), sort_keys=True)
    assert export_a == export_b
    first.close()
    second.close()
