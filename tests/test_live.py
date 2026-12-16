"""0.3.0 live layers: serve-ui, observe, embed. Offline, tmp_path only, loopback sockets only."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph import observe  # noqa: E402
from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.ui.server import UsageError, build_server, check_bind  # noqa: E402
from phrour_repograph.vectors import VectorError, VectorStore, backend, hash_embed  # noqa: E402

APP = '''\
"""Web entry point for the login service."""
from flask import Flask

import auth

app = Flask(__name__)


@app.post("/login")
def login_view(request):
    """Check the session token and start a session."""
    return auth.check_token(request)
'''

AUTH = '''\
def check_token(token):
    """Validate an authentication token against the session store."""
    return token == "ok"


def render_banner():
    """Draw the coloured banner for the terminal."""
    return "hi"
'''

COMPOSE = """\
services:
  web:
    image: example/web:1.0
    ports:
      - "8080:8080"
"""


@pytest.fixture()
def store(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(APP)
    (repo / "auth.py").write_text(AUTH)
    (repo / "docker-compose.yml").write_text(COMPOSE)
    db = tmp_path / "store" / "graph.db"
    assert main(["--db", str(db), "index", str(repo), "--repo", "demo"]) == 0
    return db


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------- observe ----------

def _cfg(**extra) -> observe.ObserveConfig:
    data = {"allow": ["127.0.0.0/8"], "timeout": 0.5}
    data.update(extra)
    return observe.parse_config(data)


def test_builtin_deny_wins_over_allow():
    config = observe.parse_config({"allow": ["0.0.0.0/0"], "deny": ["192.168.1.184"]})
    assert observe.address_verdict("169.254.169.254", config).startswith("denied")
    assert observe.address_verdict("192.168.1.184", config).startswith("denied")
    assert observe.address_verdict("224.0.0.1", config).startswith("denied")
    assert observe.address_verdict("192.168.1.25", config) is None


def test_no_allow_list_means_no_probe():
    config = observe.parse_config({})
    assert observe.address_verdict("127.0.0.1", config) == "no [observe] allow list"
    assert observe.address_verdict("192.168.1.1", _cfg()) == "outside the allow list"


def test_bad_config_is_an_error():
    with pytest.raises(observe.ObserveConfigError):
        observe.parse_config({"allow": ["not-a-net"]})
    with pytest.raises(observe.ObserveConfigError):
        observe.parse_config({"target": [{"address": "1.2.3.4", "ports": [70000]}]})
    with pytest.raises(observe.ObserveConfigError):
        observe.parse_config({"timeout": 30})


def test_denied_address_is_never_connected(tmp_path: Path):
    calls = []

    def prober(ip, port, timeout):
        calls.append((ip, port))
        return "open", 1.0, None

    config = observe.parse_config({
        "allow": ["0.0.0.0/0"], "deny": ["192.168.1.184"],
        "target": [{"address": "192.168.1.184", "ports": [22, 80]}, {"address": "169.254.169.254", "ports": [80]}],
    })
    store = observe.ObservationStore(tmp_path / "obs.db")
    summary = observe.run(config, store, prober=prober)
    rows = store.latest()["observations"]
    store.close()
    assert calls == []
    assert summary["states"]["denied"] == 3
    assert {row["state"] for row in rows} == {"denied"}


def test_open_and_closed_ports_on_loopback(tmp_path: Path):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    open_port = listener.getsockname()[1]
    spare = socket.socket()
    spare.bind(("127.0.0.1", 0))
    closed_port = spare.getsockname()[1]
    spare.close()  # bound once, now free: nothing listens there
    try:
        config = _cfg(target=[{"address": "127.0.0.1", "name": "lo", "ports": [open_port, closed_port]}])
        store = observe.ObservationStore(tmp_path / "obs.db")
        observe.run(config, store)
        latest = store.latest()
        store.close()
    finally:
        listener.close()
    states = {row["port"]: row["state"] for row in latest["observations"]}
    if sys.platform == "win32":
        # Windows drops the SYN to a closed loopback port instead of sending RST: connect()
        # times out, so the prober reports "filtered" (measured on windows-latest and a
        # local Windows 11 host; getsockopt SO_ERROR never returns WSAECONNREFUSED). The
        # documented pair for this case is open plus filtered, not closed.
        assert states == {open_port: "open", closed_port: "filtered"}
    else:
        assert states == {open_port: "open", closed_port: "closed"}
    hosts = observe.host_status(latest["observations"])
    assert hosts[0]["status"] == "up"


def test_observe_never_changes_the_graph(tmp_path: Path, store: Path):
    export_before = tmp_path / "a.json"
    export_after = tmp_path / "b.json"
    main(["--db", str(store), "export", "--out", str(export_before)])
    before = _sha(store)  # `export` opens the store for writing; measure around observe only
    config_file = tmp_path / "config.toml"
    config_file.write_text('[observe]\nallow = ["127.0.0.0/8"]\ntimeout = 0.2\n'
                           '[[observe.target]]\naddress = "127.0.0.1"\nports = [9]\n')
    assert main(["--db", str(store), "observe", "--config", str(config_file)]) == 0
    assert _sha(store) == before
    main(["--db", str(store), "export", "--out", str(export_after)])
    assert export_before.read_bytes() == export_after.read_bytes()
    assert (store.parent / "observations.db").exists()


def test_target_ports_come_from_the_graph(store: Path):
    from phrour_repograph.graph import Graph

    graph = Graph.open_readonly(store)
    try:
        services = graph.query(kind="service")
        assert services
        config = observe.parse_config({"allow": ["127.0.0.0/8"], "target": [{"address": "127.0.0.1", "node": services[0]["key"]}]})
        targets = observe.resolve_targets(config, graph)
    finally:
        graph.close()
    assert targets[0].ports == (8080,)


def test_trust_loader_accepts_observe_section(tmp_path: Path):
    from phrour_repograph.trust import load_toml

    path = tmp_path / "c.toml"
    path.write_text('[trust]\nallowed_origins = []\n[observe]\nallow = ["192.168.1.0/24"]\n')
    load_toml(path)  # must not raise


# ---------- vectors ----------

def test_hash_embedding_is_deterministic_and_normalised():
    a = hash_embed("validate authentication token")
    b = hash_embed("validate authentication token")
    assert a == b
    assert abs(sum(v * v for v in a) - 1.0) < 1e-6


def test_semantic_search_ranks_and_labels(store: Path, tmp_path: Path):
    vec = tmp_path / "v.db"
    vs = VectorStore(vec)
    from phrour_repograph.graph import Graph

    graph = Graph.open_readonly(store)
    try:
        summary = vs.build(graph, backend("hash"))
        again = vs.build(graph, backend("hash"))
    finally:
        graph.close()
    assert summary["embedded"] > 0 and again["embedded"] == 0
    first = vs.search("authentication token validation", limit=3)
    second = vs.search("authentication token validation", limit=3)
    vs.close()
    assert first == second
    assert first[0]["key"].endswith("check_token")
    assert all(hit["label"] == "ranked" for hit in first)


def test_impact_ignores_the_vector_index(store: Path):
    from phrour_repograph.graph import Graph
    from phrour_repograph.impact import analyze

    def run() -> str:
        graph = Graph.open_readonly(store)
        try:
            return json.dumps(analyze(graph, "demo", ["auth.py"]).as_dict(), sort_keys=True)
        finally:
            graph.close()

    before = run()
    assert main(["--db", str(store), "embed"]) == 0
    assert (store.parent / "vectors.db").exists()
    assert run() == before
    assert '"affected"' in before


def test_semantic_search_without_index_is_a_usage_error(store: Path):
    assert main(["--db", str(store), "search", "--semantic", "token"]) == 2


def test_backend_mismatch_is_refused(tmp_path: Path, store: Path):
    vs = VectorStore(tmp_path / "v.db")
    from phrour_repograph.graph import Graph

    graph = Graph.open_readonly(store)
    try:
        vs.build(graph, backend("hash"))
    finally:
        graph.close()

    class Other:
        name, model, dim = "other", "x", 3

        def embed(self, texts):
            return [[1.0, 0.0, 0.0] for _ in texts]

    with pytest.raises(VectorError):
        vs.search("token", impl=Other())
    vs.close()


# ---------- serve-ui ----------

def test_bind_refuses_non_loopback():
    assert check_bind("127.0.0.1") == "127.0.0.1"
    assert check_bind("::1") == "::1"
    for bad in ("0.0.0.0", "192.168.1.5", "example.com"):
        with pytest.raises(UsageError):
            check_bind(bad)


@pytest.fixture()
def ui(store: Path):
    server = build_server(store, "127.0.0.1", 0, allow_hosts=["node.example.ts.net"])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", store
    server.shutdown()
    server.server_close()


def _get(url: str, host: str | None = None, method: str = "GET"):
    request = urllib.request.Request(url, method=method)
    if host:
        request.add_header("Host", host)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def test_ui_endpoints_are_read_only_and_stable(ui):
    base, store = ui
    before = (_sha(store), store.stat().st_mtime_ns)
    status, headers, body = _get(base + "/")
    assert status == 200 and b"PhrourRepograph" in body
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    for path in ("/app.js", "/app.css"):
        assert _get(base + path)[0] == 200
    urls = [
        "/api/stats", "/api/repos", "/api/lens", "/api/map", "/api/advisories",
        "/api/search?q=token", "/api/impact?repo=demo&files=auth.py",
    ]
    stats = json.loads(_get(base + "/api/stats")[2])
    assert stats["nodes"]
    key = json.loads(_get(base + "/api/search?q=check_token")[2])["results"][0]["key"]
    quoted = urllib.request.quote(key, safe="")
    urls += [f"/api/node?key={quoted}", f"/api/neighborhood?key={quoted}&depth=2"]
    for url in urls:
        first = _get(base + url)
        second = _get(base + url)
        assert first[0] == 200, (url, first[2])
        assert first[2] == second[2], url
    assert (_sha(store), store.stat().st_mtime_ns) == before


def test_ui_rejects_foreign_host_and_writes(ui):
    base, _ = ui
    assert _get(base + "/api/stats", host="evil.example")[0] == 421
    assert _get(base + "/api/stats", host="node.example.ts.net")[0] == 200
    assert _get(base + "/api/stats", method="POST")[0] == 405
    assert _get(base + "/api/nope")[0] == 404
    assert _get(base + "/api/node")[0] == 400
    assert _get(base + "/api/neighborhood?key=x&depth=99")[0] == 400


def test_ui_impact_highlights_the_endpoint(ui):
    base, _ = ui
    data = json.loads(_get(base + "/api/impact?repo=demo&files=auth.py")[2])
    kinds = {node["kind"] for node in data["highlighted"]}
    assert "endpoint" in kinds


def test_host_status_keeps_shared_addresses_apart_and_sorts_numerically():
    rows = [
        {"target": "192.168.1.200", "name": "workstation", "node": None, "address": "192.168.1.200", "port": 9090, "state": "open", "latency_ms": 1.0, "detail": None},
        {"target": "192.168.1.200", "name": "llama-swap", "node": None, "address": "192.168.1.200", "port": 9090, "state": "open", "latency_ms": 1.0, "detail": None},
        {"target": "192.168.1.20", "name": "gateway", "node": None, "address": "192.168.1.20", "port": 22, "state": "filtered", "latency_ms": None, "detail": "timeout"},
        {"target": "192.168.1.3", "name": "x", "node": None, "address": "192.168.1.3", "port": 80, "state": "closed", "latency_ms": 1.0, "detail": "refused"},
    ]
    hosts = observe.host_status(rows)
    assert [(h["target"], h["name"]) for h in hosts] == [
        ("192.168.1.3", "x"), ("192.168.1.20", "gateway"), ("192.168.1.200", "llama-swap"), ("192.168.1.200", "workstation"),
    ]
    assert [h["status"] for h in hosts] == ["up", "no-answer", "up", "up"]


# ---------- 0.3.0 M4: atlas, pulse, reach and latency history ----------

from phrour_repograph.ui.server import App  # noqa: E402

FOLDED = {"function", "class", "test", "file", "doc"}


def test_atlas_folds_symbols_into_their_module(store: Path):
    app = App(store)
    data = app.api_atlas({})
    kinds = {node["kind"] for node in data["nodes"]}
    assert not kinds & FOLDED
    assert {"repository", "module"} <= kinds
    by_name = {node["name"]: node for node in data["nodes"]}
    assert by_name["auth"]["functions"] == 2  # check_token and render_banner fold into auth
    keys = {node["key"] for node in data["nodes"]}
    for edge in data["edges"]:
        assert edge["src"] in keys and edge["dst"] in keys
        assert edge["src"] != edge["dst"]
        assert edge["weight"] >= 1
        assert edge["provenance"] in ("observed", "inferred")
    assert any(e["kind"] == "member" and by_name["auth"]["key"] == e["dst"] for e in data["edges"])
    assert any(e["src"] == by_name["app"]["key"] and e["dst"] == by_name["auth"]["key"] for e in data["edges"])
    assert data["folded"] > 0
    fresh = App(store).api_atlas({})
    assert json.dumps(data, sort_keys=True) == json.dumps(fresh, sort_keys=True)


def test_atlas_scope_keeps_one_repository(store: Path):
    app = App(store)
    scoped = app.api_atlas({"repo": ["demo"]})
    assert {n["repo"] for n in scoped["nodes"]} <= {"demo", ""}
    other = app.api_atlas({"repo": ["no-such-repo"]})
    assert other["nodes"] == [] and other["edges"] == []


def test_pulse_tokens_follow_the_files(store: Path, tmp_path: Path):
    app = App(store)
    first = app.api_pulse({})
    assert first["graph"] and first["run"] is None and first["vectors"] is None
    assert app.api_pulse({}) == first
    repo = tmp_path / "repo"
    (repo / "extra.py").write_text("def added():\n    return 1\n")
    assert main(["--db", str(store), "index", str(repo), "--repo", "demo"]) == 0
    assert app.api_pulse({})["graph"] != first["graph"]


def test_map_carries_latency_history_oldest_first(store: Path):
    obs = store.parent / "observations.db"
    latencies = iter([1.0, 2.0, 3.0])

    def prober(ip, port, timeout):
        return "open", next(latencies), None

    config = _cfg(target=[{"address": "127.0.0.1", "ports": [9]}])
    for _ in range(3):
        db = observe.ObservationStore(obs)
        observe.run(config, db, prober=prober)
        db.close()
    app = App(store)
    data = app.api_map({})
    port = data["live"]["hosts"][0]["ports"][0]
    assert port["history"] == [["open", 1.0], ["open", 2.0], ["open", 3.0]]
    assert data["live"]["runs"] == 3
    assert app.api_map({"history": ["0"]})["live"]["hosts"][0]["ports"][0]["history"] == []
    assert app.api_pulse({})["run"]["id"] == 3


def test_reach_endpoint_wraps_the_bridge(store: Path):
    app = App(store)
    doc = app.api_reach({"repo": ["demo"]})
    assert doc["repo"] == "demo"
    assert any(p["name"] == "flask" for p in doc["packages"])
    with pytest.raises(UsageError):
        app.api_reach({"repo": ["no-such-repo"]})


def test_ui_serves_the_graph_engine_and_new_endpoints_read_only(ui):
    base, store = ui
    before = (_sha(store), store.stat().st_mtime_ns)
    status, headers, body = _get(base + "/graph.js")
    assert status == 200 and headers["Content-Type"].startswith("text/javascript") and b"GraphView" in body
    status, headers, _ = _get(base + "/icon.svg")
    assert status == 200 and headers["Content-Type"] == "image/svg+xml"
    for url in ("/api/atlas", "/api/atlas?repo=demo", "/api/pulse", "/api/reach?repo=demo", "/api/map?history=5"):
        first, second = _get(base + url), _get(base + url)
        assert first[0] == 200, (url, first[2])
        assert first[2] == second[2], url
    assert _get(base + "/api/reach")[0] == 400
    assert _get(base + "/api/map?history=999")[0] == 400
    assert (_sha(store), store.stat().st_mtime_ns) == before


def test_observations_keep_only_the_newest_runs(tmp_path: Path, store: Path):
    """37 targets every 5 minutes is ~250k rows a month: a run prunes what is older than keep_runs."""
    import ipaddress

    from phrour_repograph.observe import ObservationStore, ObserveConfig, Target, run

    config = ObserveConfig(allow=[ipaddress.ip_network("127.0.0.0/8")], timeout=0.1,
                           targets=[Target("127.0.0.1", (9,))])

    def prober(ip, port, timeout):  # no network in the test
        return "open", 1.0, None

    observations = ObservationStore(tmp_path / "store" / "observations.db")
    try:
        for _ in range(5):
            run(config, observations, prober=prober, keep_runs=2)
        runs = observations.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        rows = observations.conn.execute("SELECT COUNT(DISTINCT run_id) FROM observations").fetchone()[0]
        orphans = observations.conn.execute(
            "SELECT COUNT(*) FROM observations WHERE run_id NOT IN (SELECT id FROM runs)").fetchone()[0]
    finally:
        observations.close()
    assert runs == 2
    assert rows == 2
    assert orphans == 0


def test_read_only_store_folder_opens_immutable(tmp_path: Path, store: Path):
    """WAL needs a writable -shm sidecar; on a read-only folder the store opens immutable instead."""
    import os

    from phrour_repograph.graph import Graph

    if not hasattr(os, "geteuid"):
        pytest.skip("folder modes are POSIX only; Windows ignores them")
    if os.geteuid() == 0:
        pytest.skip("root ignores the folder mode")
    os.chmod(store.parent, 0o500)
    try:
        graph = Graph.open_readonly(store)
        try:
            stats = graph.stats()
        finally:
            graph.close()
    finally:
        os.chmod(store.parent, 0o700)
    assert stats["nodes"]


# ---------- who owns the network: the observe freeze (2026-12-13) ----------

def observed_inventory(address: str = "192.168.1.50") -> dict:
    """One host, as Photophore writes observed-inventory.json."""
    return {
        "schema": "photophore.observed-inventory",
        "schema_version": "1.0",
        "generator": {"name": "photophore", "version": "0.1.0"},
        "site": "lab",
        "observed_at": "2026-12-13T09:00:00Z",
        "provenance": "observed",
        "hosts": [
            {"address": address, "ports": [
                {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
                 "version": "9.9", "ai_service": False}]},
        ],
    }


def observe_config_with_a_target(tmp_path: Path) -> Path:
    """An [observe] config with a target, so observe would run if nothing froze it."""
    path = tmp_path / "config.toml"
    path.write_text(
        '[observe]\nallow = ["192.168.0.0/16"]\ntimeout = 0.5\n'
        '[[observe.target]]\naddress = "192.168.1.50"\nports = [22]\nname = "gw"\n'
    )
    return path


class _NoSocket:
    """Stand in for socket.socket: one constructed means a probe was attempted."""

    def __init__(self, *args, **kwargs):
        raise AssertionError("a socket opened while Photophore owned the network")


def test_photophore_inventory_freezes_observe(tmp_path: Path, store: Path, monkeypatch, capsys):
    from phrour_repograph.up import Up, UpOptions

    inventory = tmp_path / "observed.json"
    inventory.write_text(json.dumps(observed_inventory()), encoding="utf-8")
    assert main(["--db", str(store), "import-observed", str(inventory)]) == 0
    monkeypatch.setenv("PHROUR_REPOGRAPH_CONFIG", str(observe_config_with_a_target(tmp_path)))
    monkeypatch.setattr(socket, "socket", _NoSocket)

    up = Up(UpOptions(db=store, paths=[]))
    up._plan_observe()  # must not reach the config, the store, or the network
    assert up._observe is None
    assert "observe off: Photophore inventory present" in capsys.readouterr().err
    assert App(store).api_map({})["source"] == "photophore"  # the map says who answers


def test_observe_is_still_planned_without_an_inventory(tmp_path: Path, store: Path, monkeypatch, capsys):
    from phrour_repograph.up import Up, UpOptions

    monkeypatch.setenv("PHROUR_REPOGRAPH_CONFIG", str(observe_config_with_a_target(tmp_path)))
    up = Up(UpOptions(db=store, paths=[]))
    up._plan_observe()
    assert up._observe is not None and len(up._observe.targets) == 1
    assert "observe on: 1 target(s)" in capsys.readouterr().err
    assert App(store).api_map({})["source"] == "none"  # no inventory, no probe run yet


def test_map_source_is_observe_after_our_own_run(store: Path):
    obs = store.parent / "observations.db"

    def prober(ip, port, timeout):
        return "open", 1.0, None

    db = observe.ObservationStore(obs)
    try:
        observe.run(_cfg(target=[{"address": "127.0.0.1", "ports": [9]}]), db, prober=prober)
    finally:
        db.close()
    assert App(store).api_map({})["source"] == "observe"
