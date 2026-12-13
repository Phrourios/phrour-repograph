"""The Photophore bridge: import-observed (contract docs/photophore-bridge.md, 1.0)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest

from phrour_repograph.cli import main
from phrour_repograph.graph import Graph
from phrour_repograph.model import EDGE_KINDS, ONTOLOGY_VERSION, Edge, Node
from phrour_repograph.photophore_bridge import TEXT_CAP, ObservedError, import_observed

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _no_operator_config(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))


def inventory(host_list: list[dict], **overrides) -> dict:
    document = {
        "schema": "photophore.observed-inventory",
        "schema_version": "1.0",
        "generator": {"name": "photophore", "version": "0.1.0"},
        "site": "home",
        "observed_at": "2026-12-12T16:32:59Z",
        "provenance": "observed",
        "hosts": host_list,
    }
    document.update(overrides)
    return document


def one_ai_host() -> list[dict]:
    return [
        {
            "address": "192.168.1.40",
            "mac": "",
            "vendor": "",
            "ports": [
                {"port": 11434, "protocol": "tcp", "service": "http", "product": "ollama",
                 "version": "", "ai_service": True},
            ],
        }
    ]


def two_hosts() -> list[dict]:
    return [
        {
            "address": "192.168.1.20",
            "mac": "bc:24:11:00:00:01",
            "vendor": "Proxmox Server Solutions GmbH",
            "ports": [
                {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
                 "version": "9.6p1", "ai_service": False},
                {"port": 9090, "protocol": "tcp", "service": "http", "product": "llama-swap",
                 "version": "v257", "ai_service": True},
                {"port": 8080, "protocol": "tcp", "service": "http", "product": "",
                 "version": "", "ai_service": False},
            ],
        },
        {"address": "192.168.1.30", "mac": "", "vendor": "", "ports": []},
    ]


def write(tmp_path: Path, document: dict, name: str = "observed-inventory.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def edge(graph: Graph, src: str, dst: str, kind: str) -> dict | None:
    row = graph.conn.execute(
        "SELECT provenance, confidence FROM edges WHERE src=? AND dst=? AND kind=?", (src, dst, kind)
    ).fetchone()
    return None if row is None else {"provenance": row[0], "confidence": row[1]}


def observed_rows(graph: Graph) -> tuple[list, list]:
    nodes = graph.conn.execute(
        "SELECT key, kind, name, repo, path, line, attrs FROM nodes WHERE key GLOB '*:observed:*' ORDER BY key"
    ).fetchall()
    edges = graph.conn.execute(
        "SELECT src, dst, kind, provenance, confidence, path, line, attrs FROM edges "
        "WHERE src GLOB '*:observed:*' OR dst GLOB '*:observed:*' ORDER BY src, dst, kind"
    ).fetchall()
    return [tuple(r) for r in nodes], [tuple(r) for r in edges]


def test_ontology_has_runs_and_exposes():
    assert ONTOLOGY_VERSION == "0.3"
    assert {"runs", "exposes"} <= EDGE_KINDS
    assert Edge(src="port:observed:a", dst="service:observed:a", kind="runs").kind == "runs"
    ontology = (ROOT / "docs" / "ontology.md").read_text(encoding="utf-8")
    assert "| `runs` |" in ontology
    assert "# Ontology, version 0.3" in ontology


def test_contract_copy_is_present():
    text = (ROOT / "docs" / "photophore-bridge.md").read_text(encoding="utf-8")
    assert text.startswith("# Photophore and PhrourRepograph bridge\n")
    assert "import-observed FILE" in text


def test_valid_import(tmp_path):
    graph = Graph(tmp_path / "graph.db")
    summary = import_observed(graph, write(tmp_path, inventory(two_hosts())))
    assert (summary["hosts"], summary["ports"], summary["services"]) == (2, 3, 2)
    assert summary["skipped"] == []

    host = graph.get("host:observed:192.168.1.20")
    assert host["kind"] == "host"
    attrs = host["attrs"] if isinstance(host["attrs"], dict) else json.loads(host["attrs"])
    assert attrs["mac"] == "bc:24:11:00:00:01"
    assert attrs["vendor"] == "Proxmox Server Solutions GmbH"
    assert attrs["observed_at"] == "2026-12-12T16:32:59Z"
    assert graph.get("port:observed:192.168.1.20:22/tcp")["kind"] == "port"
    service = graph.get("service:observed:192.168.1.20:9090")
    assert service["kind"] == "service"
    sattrs = service["attrs"] if isinstance(service["attrs"], dict) else json.loads(service["attrs"])
    assert (sattrs["product"], sattrs["version"], sattrs["ai_service"]) == ("llama-swap", "v257", True)
    # A port with no product and no AI check gets no service node.
    assert graph.get("service:observed:192.168.1.20:8080") is None
    assert graph.get("host:observed:192.168.1.30") is not None

    assert edge(graph, "host:observed:192.168.1.20", "port:observed:192.168.1.20:22/tcp", "exposes") == {
        "provenance": "observed",
        "confidence": 1.0,
    }
    assert edge(graph, "port:observed:192.168.1.20:22/tcp", "service:observed:192.168.1.20:22", "runs") == {
        "provenance": "observed",
        "confidence": 0.8,
    }
    graph.close()


def test_reimport_removes_a_host_and_keeps_other_nodes(tmp_path):
    graph = Graph(tmp_path / "graph.db")
    # An indexed node outside the observed keys must survive a re-import.
    graph.upsert_node(Node(kind="host", key="host:demo:web", name="web", repo="demo", path="compose.yml"))
    graph.conn.commit()
    import_observed(graph, write(tmp_path, inventory(two_hosts())))
    smaller = two_hosts()[1:]
    summary = import_observed(graph, write(tmp_path, inventory(smaller), "second.json"))
    assert summary["removed_nodes"] == 7
    assert graph.get("host:observed:192.168.1.20") is None
    assert graph.get("port:observed:192.168.1.20:22/tcp") is None
    assert graph.get("service:observed:192.168.1.20:9090") is None
    assert graph.get("host:observed:192.168.1.30") is not None
    assert graph.get("host:demo:web") is not None
    _, edges = observed_rows(graph)
    assert edges == []
    graph.close()


def test_idempotent_reimport_gives_the_same_graph(tmp_path):
    graph = Graph(tmp_path / "graph.db")
    source = write(tmp_path, inventory(two_hosts()))
    import_observed(graph, source)
    first = observed_rows(graph)
    export_first = json.dumps(graph.export(), sort_keys=True, default=str)
    import_observed(graph, source)
    assert observed_rows(graph) == first
    assert json.dumps(graph.export(), sort_keys=True, default=str) == export_first
    graph.close()

    # Input order does not change the result.
    other = Graph(tmp_path / "other.db")
    hosts = two_hosts()
    hosts.reverse()
    hosts[1]["ports"].reverse()
    import_observed(other, write(tmp_path, inventory(hosts), "reordered.json"))
    assert observed_rows(other) == first
    other.close()


def test_reimport_adds_no_history_events(tmp_path):
    """A second import of the same file leaves `record` with nothing to say."""
    from phrour_repograph.history import HistoryStore, record

    db = tmp_path / "graph.db"
    source = write(tmp_path, inventory(two_hosts()))
    graph = Graph(db)
    import_observed(graph, source)
    before = graph.stats()
    graph.close()

    history = HistoryStore(tmp_path / "history.db")
    first = record(db, history)
    assert first["baseline"] is True and first["events"] == 0

    graph = Graph(db)
    import_observed(graph, source)
    after = graph.stats()
    graph.close()
    assert after == before  # same node and edge counts per kind

    second = record(db, history)
    assert second["changes"] == 0 and second["events"] == 0
    history.close()


def test_changed_import_records_drift_and_history_events(tmp_path):
    """A changed inventory yields exactly the four kinds of drift event, in rank order."""
    from phrour_repograph.history import HistoryStore

    db = tmp_path / "graph.db"
    graph = Graph(db)
    import_observed(graph, write(tmp_path, inventory(two_hosts()), "first.json"))
    graph.close()
    store = HistoryStore(tmp_path / "history.db", readonly=True)
    before = store.latest_event_id()
    store.close()

    graph = Graph(db)
    summary = import_observed(graph, write(tmp_path, inventory(one_ai_host()), "second.json"))
    graph.close()
    assert summary["drift"] == {
        "new_hosts": ["192.168.1.40"],
        "gone_hosts": ["192.168.1.20", "192.168.1.30"],
        "new_services": ["192.168.1.40:11434"],
        "gone_services": ["192.168.1.20:9090"],
        "events": 5,
    }

    store = HistoryStore(tmp_path / "history.db", readonly=True)
    rows = store.events(after=before, limit=100)
    store.close()
    got = [(row["type"], row["severity"], row["subject"], row["title"]) for row in rows]
    assert got == [
        ("observed.service", "medium", "192.168.1.40:11434", "AI service appeared: 192.168.1.40:11434"),
        ("observed.host", "low", "192.168.1.20", "Host left: 192.168.1.20"),
        ("observed.host", "low", "192.168.1.30", "Host left: 192.168.1.30"),
        ("observed.service", "low", "192.168.1.20:9090", "AI service gone: 192.168.1.20:9090"),
        ("observed.host", "info", "192.168.1.40", "Host appeared: 192.168.1.40"),
    ]
    for _type, _severity, subject, title in got:
        assert "\n" not in title and "\x1b" not in title
        assert "<" not in title and "\n" not in subject
    assert rows[0]["detail"] == {"address": "192.168.1.40", "port": 11434, "product": "ollama"}


def test_identical_import_writes_no_drift_and_no_events(tmp_path):
    from phrour_repograph.history import HistoryStore

    db = tmp_path / "graph.db"
    source = write(tmp_path, inventory(two_hosts()))
    graph = Graph(db)
    import_observed(graph, source)
    graph.close()
    store = HistoryStore(tmp_path / "history.db", readonly=True)
    before = store.latest_event_id()
    store.close()

    graph = Graph(db)
    summary = import_observed(graph, source)
    graph.close()
    assert summary["drift"] == {
        "new_hosts": [], "gone_hosts": [], "new_services": [], "gone_services": [], "events": 0,
    }
    store = HistoryStore(tmp_path / "history.db", readonly=True)
    assert store.latest_event_id() == before
    store.close()


def test_observed_json_shape(tmp_path):
    db = tmp_path / "graph.db"
    graph = Graph(db)
    import_observed(graph, write(tmp_path, inventory(two_hosts())))
    graph.close()

    code, out, err = run(["--db", str(db), "observed", "--json"])
    assert code == 0, err
    data = json.loads(out)
    assert (data["hosts"], data["ports"], data["services"], data["ai_services"]) == (2, 3, 2, 1)
    assert data["observed_at"] == {
        "oldest": "2026-12-12T16:32:59Z", "newest": "2026-12-12T16:32:59Z",
    }
    rows = {row["address"]: row for row in data["rows"]}
    assert rows["192.168.1.20"]["ports"] == [22, 8080, 9090]
    assert rows["192.168.1.20"]["services"] == ["OpenSSH", "llama-swap"]
    assert rows["192.168.1.20"]["ai_services"] == [9090]
    assert rows["192.168.1.30"]["ports"] == []
    assert rows["192.168.1.30"]["services"] == []

    code, out, err = run(["--db", str(db), "observed"])
    assert code == 0, err
    assert "2 host(s), 3 port(s), 2 service(s), 1 AI service(s)" in out
    assert "observed_at 2026-12-12T16:32:59Z to 2026-12-12T16:32:59Z" in out


def test_observed_file_reports_drift_without_writing(tmp_path):
    from phrour_repograph.history import HistoryStore

    db = tmp_path / "graph.db"
    graph = Graph(db)
    import_observed(graph, write(tmp_path, inventory(two_hosts()), "first.json"))
    graph.close()
    next_path = write(tmp_path, inventory(one_ai_host()), "next.json")

    store = HistoryStore(tmp_path / "history.db", readonly=True)
    before_id = store.latest_event_id()
    store.close()
    before_files = {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()}

    code, out, err = run(["--db", str(db), "observed", "--file", str(next_path), "--json"])
    assert code == 0, err
    data = json.loads(out)
    assert data["drift"] == {
        "new_hosts": ["192.168.1.40"],
        "gone_hosts": ["192.168.1.20", "192.168.1.30"],
        "new_services": ["192.168.1.40:11434"],
        "gone_services": ["192.168.1.20:9090"],
        "events": 5,
    }
    assert {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()} == before_files
    store = HistoryStore(tmp_path / "history.db", readonly=True)
    assert store.latest_event_id() == before_id
    store.close()


def test_observed_exits_2_on_a_bad_file_or_graph(tmp_path):
    db = tmp_path / "graph.db"
    Graph(db).close()
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    code, _, err = run(["--db", str(db), "observed", "--file", str(bad)])
    assert code == 2 and "not JSON" in err

    code, _, err = run(["--db", str(tmp_path / "missing.db"), "observed"])
    assert code == 2 and "no database" in err

    broken = tmp_path / "broken.db"
    broken.write_text("not a database", encoding="utf-8")
    code, _, err = run(["--db", str(broken), "observed"])
    assert code == 2 and "cannot read" in err


@pytest.mark.parametrize("overrides, needle", [
    ({"schema": "photophore.other"}, "schema is 'photophore.other'"),
    ({"schema_version": "2.0"}, "schema_version is '2.0'"),
    ({"schema_version": "3.1"}, "schema_version is '3.1'"),
    # A number is not the contract's text, so it is refused rather than guessed at.
    ({"schema_version": 1.0}, "schema_version is '1.0'"),
    ({"hosts": "nope"}, "no 'hosts' list"),
])
def test_wrong_schema_is_refused(tmp_path, overrides, needle):
    """Major 1 as text is read; anything else is refused and nothing is written."""
    db = tmp_path / "graph.db"
    graph = Graph(db)
    with pytest.raises(ObservedError) as caught:
        import_observed(graph, write(tmp_path, inventory(two_hosts(), **overrides)))
    graph.close()
    assert needle in str(caught.value)
    if "schema_version" in overrides:
        assert "text major 1" in str(caught.value)

    code, out, err = run(["--db", str(db), "import-observed", str(tmp_path / "observed-inventory.json")])
    assert code == 2
    assert "refused" in err or "no 'hosts' list" in err
    graph = Graph(db)
    assert observed_rows(graph) == ([], [])
    graph.close()


def test_not_json_and_missing_schema_are_refused(tmp_path):
    graph = Graph(tmp_path / "graph.db")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ObservedError, match="not JSON"):
        import_observed(graph, bad)
    listed = tmp_path / "list.json"
    listed.write_text("[]", encoding="utf-8")
    with pytest.raises(ObservedError, match="not an object"):
        import_observed(graph, listed)
    graph.close()


def test_hostile_and_oversized_strings_are_capped(tmp_path):
    hostile = "../../etc/passwd'; DROP TABLE nodes; --\x1b[31m" + "A" * 5000
    hosts = [
        {
            "address": "10.1.2.3",
            "mac": "m" * 500,
            "vendor": hostile,
            "ports": [
                {"port": 443, "protocol": "tcp", "service": "s" * 500, "product": hostile,
                 "version": "v" * 10000, "ai_service": False},
                {"port": True, "protocol": "tcp", "product": "x"},
                {"port": 70000, "protocol": "tcp", "product": "x"},
                {"port": 53, "protocol": "udp", "product": "dnsmasq"},
                "junk",
            ],
        },
        {"address": "10.1.2.3/../../x", "ports": []},
        {"address": "fe80::1", "ports": []},
        {"address": 12345, "ports": []},
    ]
    db = tmp_path / "graph.db"
    graph = Graph(db)
    summary = import_observed(graph, write(tmp_path, inventory(hosts, site=hostile)))
    assert (summary["hosts"], summary["ports"], summary["services"]) == (1, 1, 1)
    assert len(summary["skipped"]) == 7

    service = graph.get("service:observed:10.1.2.3:443")
    attrs = service["attrs"] if isinstance(service["attrs"], dict) else json.loads(service["attrs"])
    assert len(attrs["product"]) == TEXT_CAP
    assert len(attrs["version"]) == TEXT_CAP
    assert len(attrs["site"]) == TEXT_CAP
    assert len(attrs["service"]) <= TEXT_CAP
    assert len(service["name"]) == TEXT_CAP
    host = graph.get("host:observed:10.1.2.3")
    hattrs = host["attrs"] if isinstance(host["attrs"], dict) else json.loads(host["attrs"])
    assert len(hattrs["vendor"]) == TEXT_CAP
    assert len(hattrs["mac"]) <= TEXT_CAP
    # The text is data: it is stored as given (capped) and the tables are intact.
    assert attrs["product"].startswith("../../etc/passwd'; DROP TABLE nodes")
    assert graph.conn.execute("SELECT count(*) FROM nodes").fetchone()[0] == 3
    # No path was built from the text.
    assert sorted(
        p.name for p in tmp_path.iterdir()
        if p.is_file() and not p.name.startswith(("graph.db", "history.db"))
    ) == ["observed-inventory.json"]
    graph.close()

    # The CLI never prints the raw escape byte.
    code, out, err = run(["--db", str(db), "import-observed", str(tmp_path / "observed-inventory.json")])
    assert code == 0
    assert "\x1b" not in out + err


def test_cli_json_and_missing_db(tmp_path):
    db = tmp_path / "graph.db"
    source = write(tmp_path, inventory(two_hosts()))
    code, _, err = run(["--db", str(db), "import-observed", str(source)])
    assert code == 2 and "no database" in err
    Graph(db).close()
    code, out, _ = run(["--db", str(db), "import-observed", str(source), "--json"])
    assert code == 0
    summary = json.loads(out)
    assert (summary["hosts"], summary["ports"], summary["services"], summary["edges"]) == (2, 3, 2, 5)


def test_import_waits_for_the_writer_lock(tmp_path):
    """An import is a writer: it waits behind a held lock, like `index` and `--refresh`."""
    import threading
    import time

    from phrour_repograph.storelock import writer_lock

    db = tmp_path / "graph.db"
    Graph(db).close()
    source = write(tmp_path, inventory(two_hosts()))
    done: list[int] = []
    with writer_lock(db):
        worker = threading.Thread(
            target=lambda: done.append(run(["--db", str(db), "import-observed", str(source)])[0])
        )
        worker.start()
        time.sleep(0.5)
        assert worker.is_alive() and not done  # blocked behind the held lock
    worker.join(timeout=20)
    assert done == [0]


def test_import_opens_no_socket(tmp_path, monkeypatch):
    """The bridge is file-to-file: import must work with every network call refused."""
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("import-observed tried to use the network")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)

    db = tmp_path / "graph.db"
    Graph(db).close()
    code, out, err = run(["--db", str(db), "import-observed", str(write(tmp_path, inventory(two_hosts())))])
    assert code == 0, err
    assert "imported 2 host(s)" in out


def test_observed_applies_a_pending_wal(tmp_path):
    """A WAL holding the newest rows must be read, never hidden by immutable=1."""
    import shutil

    db = tmp_path / "graph.db"
    graph = Graph(db)
    import_observed(graph, write(tmp_path, inventory(two_hosts())))
    copy = tmp_path / "copy"
    copy.mkdir()
    shutil.copy2(db, copy / "graph.db")
    shutil.copy2(db.with_name(db.name + "-wal"), copy / "graph.db-wal")
    graph.close()
    assert (copy / "graph.db-wal").stat().st_size > 0

    code, out, err = run(["--db", str(copy / "graph.db"), "observed", "--json"])
    assert code == 0, err
    assert json.loads(out)["hosts"] == 2


def test_import_observed_reports_a_history_schema_error(tmp_path):
    import sqlite3

    db = tmp_path / "graph.db"
    Graph(db).close()
    history = sqlite3.connect(tmp_path / "history.db")
    history.execute("PRAGMA user_version=99")
    history.commit()
    history.close()

    code, out, err = run(["--db", str(db), "import-observed", str(write(tmp_path, inventory(two_hosts())))])
    assert code == 2
    assert "Traceback" not in err
    assert len(err.strip().splitlines()) == 1


def test_observed_counts_match_the_rows(tmp_path):
    db = tmp_path / "graph.db"
    graph = Graph(db)
    import_observed(graph, write(tmp_path, inventory(two_hosts())))
    graph.upsert_node(Node(kind="port", key="port:observed:orphan:1/tcp", name="orphan", repo="observed"))
    graph.close()

    code, out, err = run(["--db", str(db), "observed", "--json"])
    assert code == 0, err
    data = json.loads(out)
    assert data["ports"] == sum(len(row["ports"]) for row in data["rows"])
    assert data["services"] == sum(len(row["services"]) for row in data["rows"])


def test_gone_host_uses_its_key_address_when_attrs_are_unreadable(tmp_path):
    db = tmp_path / "graph.db"
    graph = Graph(db)
    import_observed(graph, write(tmp_path, inventory(two_hosts())))
    graph.conn.execute(
        "UPDATE nodes SET attrs='{}', name='oldhost' WHERE key='host:observed:192.168.1.20'"
    )
    graph.conn.commit()
    graph.close()

    code, out, err = run(
        ["--db", str(db), "observed", "--file", str(write(tmp_path, inventory(one_ai_host()), "next.json")), "--json"]
    )
    assert code == 0, err
    assert json.loads(out)["drift"]["gone_hosts"] == ["192.168.1.20", "192.168.1.30"]


def test_has_observed_inventory_answers_for_the_freeze(tmp_path: Path):
    """`up` freezes observe on this one answer, so it must follow the import and a removal."""
    from phrour_repograph.photophore_bridge import has_observed_inventory

    graph = Graph(tmp_path / "graph.db")
    try:
        graph.conn.execute("INSERT INTO nodes (key, kind, name) VALUES ('host:10.0.0.1:gw', 'host', 'gw')")
        assert has_observed_inventory(graph.conn) is False  # a host from a compose file is no inventory
        import_observed(graph, write(tmp_path, inventory(two_hosts())))
        assert has_observed_inventory(graph.conn) is True
        graph.conn.execute("DELETE FROM nodes WHERE substr(key, 1, 14) = 'host:observed:'")
        assert has_observed_inventory(graph.conn) is False
    finally:
        graph.close()


# ---------- contract 1.x, exposure and the site guard (2026-12-13) ----------

def test_a_minor_version_imports_and_keeps_exposure(tmp_path: Path):
    """1.1 adds a field. The reader takes the one it knows and ignores the rest."""
    from phrour_repograph.photophore_bridge import existing_observed

    hosts = one_ai_host()
    hosts[0]["exposure"] = "internet"
    hosts[0]["ports"][0]["exposure"] = "internal"
    document = inventory(hosts, schema_version="1.1", sensor_timezone="UTC")
    graph = Graph(tmp_path / "graph.db")
    try:
        summary = import_observed(graph, write(tmp_path, document, "one-one.json"))
        assert summary["hosts"] == 1 and summary["skipped"] == []
        attrs = {row["key"]: row["attrs"] for row in existing_observed(graph.conn)}
        assert attrs["host:observed:192.168.1.40"]["exposure"] == "internet"
        # A port may sit on a different network than the host answer names.
        assert attrs["port:observed:192.168.1.40:11434/tcp"]["exposure"] == "internal"
    finally:
        graph.close()


def test_a_port_inherits_the_host_exposure(tmp_path: Path):
    from phrour_repograph.photophore_bridge import existing_observed

    hosts = one_ai_host()
    hosts[0]["exposure"] = "Internal"
    graph = Graph(tmp_path / "graph.db")
    try:
        import_observed(graph, write(tmp_path, inventory(hosts, schema_version="1.1")))
        attrs = {row["key"]: row["attrs"] for row in existing_observed(graph.conn)}
        assert attrs["port:observed:192.168.1.40:11434/tcp"]["exposure"] == "internal"
    finally:
        graph.close()


def test_an_unknown_exposure_word_is_dropped(tmp_path: Path):
    from phrour_repograph.photophore_bridge import existing_observed

    hosts = one_ai_host()
    hosts[0]["exposure"] = "dmz"
    graph = Graph(tmp_path / "graph.db")
    try:
        import_observed(graph, write(tmp_path, inventory(hosts, schema_version="1.1")))
        attrs = {row["key"]: row["attrs"] for row in existing_observed(graph.conn)}
        assert "exposure" not in attrs["host:observed:192.168.1.40"]
    finally:
        graph.close()


@pytest.mark.parametrize("version", ["2.0", "2", "0.9", "", None, 2.0])
def test_another_major_is_refused(tmp_path: Path, version):
    document = inventory(one_ai_host())
    if version is None:
        document.pop("schema_version")
    else:
        document["schema_version"] = version
    graph = Graph(tmp_path / "graph.db")
    try:
        with pytest.raises(ObservedError, match="major 1"):
            import_observed(graph, write(tmp_path, document, "wrong-major.json"))
    finally:
        graph.close()


def site_document(site: str, address: str) -> dict:
    return inventory([{"address": address, "ports": [{"port": 22, "protocol": "tcp"}]}], site=site)


def test_a_site_change_is_refused_until_told_to_replace(tmp_path: Path):
    from phrour_repograph.photophore_bridge import existing_observed

    db = tmp_path / "graph.db"
    graph = Graph(db)
    try:
        import_observed(graph, write(tmp_path, site_document("home", "192.168.1.20"), "home.json"))
    finally:
        graph.close()
    office = write(tmp_path, site_document("office", "10.20.0.5"), "office.json")

    code, _out, err = run(["--db", str(db), "import-observed", str(office)])
    assert code == 2
    assert "site is 'office'" in err and "'home'" in err and "--replace-site" in err
    def hosts() -> list[str]:
        graph = Graph(db)
        try:
            return sorted(row["name"] for row in existing_observed(graph.conn) if row["kind"] == "host")
        finally:
            graph.close()

    assert hosts() == ["192.168.1.20"]  # refused: the store still holds the first site

    code, _out, _err = run(["--db", str(db), "import-observed", str(office), "--replace-site"])
    assert code == 0
    assert hosts() == ["10.20.0.5"]


def test_the_same_site_imports_again_without_the_flag(tmp_path: Path):
    db = tmp_path / "graph.db"
    graph = Graph(db)
    try:
        import_observed(graph, write(tmp_path, site_document("home", "192.168.1.20"), "a.json"))
        summary = import_observed(graph, write(tmp_path, site_document("home", "192.168.1.21"), "b.json"))
        assert summary["site"] == "home" and summary["hosts"] == 1
    finally:
        graph.close()
