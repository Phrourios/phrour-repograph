"""History layer: change log, ranked events, observe transitions, cursors, net diff."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phrour_repograph import observe  # noqa: E402
from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.history import HistoryError, HistoryStore, parse_since, record  # noqa: E402

APP = '''\
from flask import Flask

import auth

app = Flask(__name__)


@app.get("/health")
def health():
    return "ok"
'''

ADMIN = '''

@app.post("/admin/login")
def admin_login():
    import yaml
    return auth.check(yaml.safe_load("x"))
'''


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP)
    (root / "auth.py").write_text("def check(token):\n    return token == 'ok'\n")
    (root / "requirements.txt").write_text("flask==3.0\n")
    return root


def _index(db: Path, repo: Path) -> None:
    assert main(["--db", str(db), "index", str(repo), "--repo", "demo"]) == 0


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _grow(repo: Path) -> None:
    with (repo / "app.py").open("a") as handle:
        handle.write(ADMIN)
    with (repo / "requirements.txt").open("a") as handle:
        handle.write("pyyaml==6\n")


def test_first_record_is_a_baseline_and_a_repeat_is_quiet(tmp_path: Path, repo: Path):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    store = HistoryStore(tmp_path / "history.db")
    first = record(db, store)
    assert first["baseline"] and first["changes"] == 0 and first["events"] == 0
    again = record(db, store)
    assert again["snapshot"] is None and again["changes"] == 0
    assert store.events() == []
    store.close()


def test_new_endpoint_and_reach_are_ranked_high(tmp_path: Path, repo: Path):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    store = HistoryStore(tmp_path / "history.db")
    record(db, store)
    _grow(repo)
    _index(db, repo)
    graph_before = _sha(db)
    summary = record(db, store)
    assert _sha(db) == graph_before  # record never writes the graph
    events = store.events()
    types = [e["type"] for e in events]
    assert types[0] in ("endpoint.added", "reach.new")  # newest first, worst first
    assert {"endpoint.added", "reach.new", "dependency.added", "code.changed"} <= set(types)
    summary_title = next(e["title"] for e in events if e["type"] == "code.changed")
    assert "functions +" in summary_title and "classs" not in summary_title
    by_type = {e["type"]: e for e in events}
    assert by_type["endpoint.added"]["severity"] == "high"
    assert "POST /admin/login" in by_type["endpoint.added"]["title"]
    assert by_type["reach.new"]["detail"]["evidence"].startswith("endpoint")
    assert summary["events"] == len(events)
    high = store.events(min_severity="high")
    assert {e["severity"] for e in high} == {"high"}
    store.close()


def test_removal_and_net_diff(tmp_path: Path, repo: Path):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    store = HistoryStore(tmp_path / "history.db")
    record(db, store)
    _grow(repo)
    _index(db, repo)
    record(db, store)
    (repo / "app.py").write_text(APP)
    (repo / "requirements.txt").write_text("flask==3.0\n")
    _index(db, repo)
    record(db, store)
    assert "endpoint.removed" in {e["type"] for e in store.events()}
    assert store.diff(1, 3)["total"] == 0  # added and removed again: no net change
    grown = store.diff(1, 2)
    assert grown["summary"]["node+"] >= 2
    assert any(c["kind"] == "endpoint" and c["op"] == "+" for c in grown["changes"])
    with pytest.raises(HistoryError):
        store.diff(2, 1)
    store.close()


def test_recent_owners_point_at_atlas_nodes(tmp_path: Path, repo: Path):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    store = HistoryStore(tmp_path / "history.db")
    record(db, store)
    _grow(repo)
    _index(db, repo)
    record(db, store)
    owners = store.recent_owners("2000-01-01")
    assert any(key.startswith("module:") for key in owners)
    assert all(not key.startswith("symbol:") for key in owners)  # functions fold into modules
    store.close()


def test_observe_transitions_become_events(tmp_path: Path, repo: Path):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    obs_path = db.parent / "observations.db"
    states = iter(["open", "open", "closed", "closed", "open", "open"])

    def prober(ip, port, timeout):
        return next(states), 1.0, None

    config = observe.parse_config({"allow": ["127.0.0.0/8"], "timeout": 0.5,
                                   "target": [{"address": "127.0.0.1", "ports": [22, 80]}]})

    def probe_once():
        obs = observe.ObservationStore(obs_path)
        observe.run(config, obs, prober=prober)
        obs.close()

    store = HistoryStore(tmp_path / "history.db")
    probe_once()
    record(db, store, observations=obs_path)  # first contact: nothing reported from before
    assert store.events() == []
    probe_once()  # both closed
    probe_once()  # both open again
    record(db, store, observations=obs_path)
    types = [e["type"] for e in reversed(store.events())]
    assert types == ["host.down", "host.up"]
    assert store.events(types=["host.down"])[0]["detail"]["ports"] == [22, 80]
    store.close()


def test_cursor_gives_each_reader_only_new_events(tmp_path: Path, repo: Path, capsys):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    args = ["--db", str(db)]
    assert main([*args, "record"]) == 0
    _grow(repo)
    _index(db, repo)
    assert main([*args, "record"]) == 0
    capsys.readouterr()
    assert main([*args, "changes", "--unseen", "phone", "--mark", "--json"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert len(first["events"]) >= 3
    assert main([*args, "changes", "--unseen", "phone", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["events"] == []
    assert main([*args, "changes", "--mark"]) == 2
    assert main([*args, "changes", "--unseen", "bad name!", "--mark"]) == 2


def test_cli_reports_and_refuses_cleanly(tmp_path: Path, repo: Path, capsys):
    db = tmp_path / "store" / "graph.db"
    assert main(["--db", str(db), "changes"]) == 4  # no history yet
    _index(db, repo)
    assert main(["--db", str(db), "record"]) == 0
    _grow(repo)
    _index(db, repo)
    assert main(["--db", str(db), "record"]) == 0
    capsys.readouterr()
    assert main(["--db", str(db), "changes", "--markdown", "--min-severity", "high"]) == 0
    digest = capsys.readouterr().out
    assert digest.startswith("## Repograph changes") and "### High" in digest and "### Info" not in digest
    assert main(["--db", str(db), "history", "snapshots", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["snapshots"]) == 2
    assert main(["--db", str(db), "history", "diff", "1", "2", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] > 0
    assert main(["--db", str(db), "history", "diff", "2", "9"]) == 2
    assert main(["--db", str(db), "changes", "--since", "yesterday"]) == 2


def test_parse_since():
    assert parse_since(None) is None
    assert parse_since("2026-12-01") == "2026-12-01"
    assert parse_since("24h").endswith("Z")
    with pytest.raises(HistoryError):
        parse_since("soon")


def test_wrong_schema_is_refused(tmp_path: Path):
    path = tmp_path / "history.db"
    import sqlite3

    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(HistoryError):
        HistoryStore(path)
    with pytest.raises(HistoryError):
        HistoryStore(path, readonly=True)


# ---------- the UI reads history, never writes it ----------

from phrour_repograph.ui.server import App, UsageError  # noqa: E402


def _recorded(tmp_path: Path, repo: Path) -> Path:
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    assert main(["--db", str(db), "record"]) == 0
    _grow(repo)
    _index(db, repo)
    assert main(["--db", str(db), "record"]) == 0
    return db


def test_ui_without_history_says_so(tmp_path: Path, repo: Path):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    app = App(db)
    assert app.api_changes({}) == {"recording": False, "events": [], "newest": 0, "snapshots": []}
    assert app.api_recent({}) == {"hours": 24, "owners": {}}
    assert app.api_pulse({})["event"] is None
    with pytest.raises(UsageError):
        app.api_snapshot({"id": ["1"]})


def test_ui_history_endpoints_are_read_only(tmp_path: Path, repo: Path):
    db = _recorded(tmp_path, repo)
    hist = db.parent / "history.db"
    before = (_sha(hist), hist.stat().st_mtime_ns)
    app = App(db)
    feed = app.api_changes({})
    assert feed["recording"] and feed["newest"] == app.api_pulse({})["event"]
    assert [s["id"] for s in feed["snapshots"]] == [2, 1]
    assert app.api_changes({"after": [str(feed["newest"])]})["events"] == []
    high = app.api_changes({"severity": ["high"]})["events"]
    assert high and {e["severity"] for e in high} == {"high"}
    endpoint = next(e for e in feed["events"] if e["type"] == "endpoint.added")
    watched = app.api_changes({"watch": [endpoint["subject"]]})["events"]
    assert [e["id"] for e in watched] == [endpoint["id"]]
    assert app.api_changes({"watch": ["demo"]})["events"]  # a repository key matches its events
    snap = app.api_snapshot({"id": ["2"]})
    assert snap["total"] >= len(snap["changes"]) > 0
    assert any(c["op"] == "+" and c["kind"] == "endpoint" for c in snap["changes"])
    assert app.api_recent({"hours": ["24"]})["owners"]
    for bad in ({"severity": ["loud"]}, {"since": ["soon"]}, {"limit": ["0"]}):
        with pytest.raises(UsageError):
            app.api_changes(bad)
    with pytest.raises(UsageError):
        app.api_snapshot({"id": ["99"]})
    assert app.api_changes({}) == app.api_changes({})
    assert (_sha(hist), hist.stat().st_mtime_ns) == before


def test_last_change_gives_edited_files_and_skips_deletions(tmp_path: Path, repo: Path):
    db = _recorded(tmp_path, repo)  # snapshot 2 grew app.py and requirements.txt
    app = App(db)
    last = app.api_lastchange({"repo": ["demo"]})
    assert last["snapshot"] == 2 and "app.py" in last["files"]
    # A later change that only deletes a file does not replace the last edit.
    (repo / "auth.py").unlink()
    _index(db, repo)
    store = HistoryStore(db.parent / "history.db")
    assert record(db, store)["snapshot"] == 3
    store.close()
    again = app.api_lastchange({"repo": ["demo"]})
    assert again["snapshot"] == 2 and "auth.py" not in again["files"]
    assert app.api_lastchange({"repo": ["nobody"]}) == {"snapshot": None, "taken": None, "files": []}
    with pytest.raises(UsageError):
        app.api_lastchange({})


def test_impact_accepts_a_long_file_list_but_caps_the_count(tmp_path: Path, repo: Path):
    db = tmp_path / "store" / "graph.db"
    _index(db, repo)
    app = App(db)
    many = ",".join(["app.py"] + [f"pkg/deep/folder/module_{i:03d}.py" for i in range(150)])
    assert len(many) > 2000
    assert app.api_impact({"repo": ["demo"], "files": [many]})["changed_files"]
    with pytest.raises(UsageError):
        app.api_impact({"repo": ["demo"], "files": [",".join(f"f{i}.py" for i in range(201))]})
