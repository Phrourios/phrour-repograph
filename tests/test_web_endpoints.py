"""Web endpoints and middleware (0.2.0 milestone 4).

Pins the case matrix from plan-0.2 M4: FastAPI and Flask decorators resolve to
`endpoint` nodes that `handles` the handler function; a shape-only decorator is
inferred at 0.9 with `framework: unknown`; stdlib `BaseHTTPRequestHandler` classes
turn `do_*` methods into endpoints; a repo with exactly one service exposes its
endpoints (`WEB-SVC-1`), and a repo with two refuses. The roadmap acceptance check:
`port -> service -> endpoint -> function` is walkable, and `lens` lists endpoints.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402
from phrour_repograph.model import SECURITY_KINDS  # noqa: E402

FASTAPI = """from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(CORSMiddleware)


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/items")
def create_item(name):
    return name


@app.get(f"/widget/{1}")
def dynamic(name):
    return name
"""

FLASK = """from flask import Flask

app = Flask(__name__)


@app.route("/login", methods=["POST", "GET"])
def login():
    return "ok"
"""

SHAPE_ONLY = """@mystery.get("/z")
def z_handler():
    return 1
"""

STDLIB = """from http.server import BaseHTTPRequestHandler


class Ping(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
"""

COMPOSE = """services:
  api:
    build: .
    ports:
      - "8000:8000"
"""

COMPOSE_TWO = """services:
  api:
    build: .
    ports:
      - "8000:8000"
  worker:
    build: .
"""

INGRESS = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
spec:
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /api
            pathType: Prefix
            backend:
              service:
                name: gateway
                port:
                  number: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: gateway
  namespace: prod
spec:
  ports:
    - port: 8080
      targetPort: 8080
"""


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "webapp"
    root.mkdir()
    return root


def build(root: Path, **files: str) -> Path:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def indexed(root: Path) -> Graph:
    graph = Graph(root.with_suffix(".db"))
    index_repository(graph, root)
    return graph


def edge(graph: Graph, src: str, dst: str, kind: str) -> dict | None:
    for item in graph.neighbors(src, "out", kinds=[kind]):
        if item["node"]["key"] == dst:
            return item["edge"]
    return None


def test_fastapi_decorators_make_endpoints(repo: Path) -> None:
    graph = indexed(build(repo, **{"main.py": FASTAPI}))
    node = graph.get("endpoint:webapp:GET /health")
    assert node is not None
    assert node["attrs"]["method"] == "GET"
    assert node["attrs"]["path"] == "/health"
    assert node["attrs"]["framework"] == "fastapi"
    defines = edge(graph, "file:webapp:main.py", "endpoint:webapp:GET /health", "defines")
    assert defines is not None and defines["confidence"] == 1.0


def test_handles_edge_and_confidence(repo: Path) -> None:
    graph = indexed(build(repo, **{"main.py": FASTAPI}))
    handler_key = graph.conn.execute(
        "SELECT key FROM nodes WHERE name = 'health' AND kind = 'function'"
    ).fetchone()[0]
    handles = graph.conn.execute(
        "SELECT provenance, confidence, attrs FROM edges WHERE src = ? AND dst = ? AND kind = 'handles'",
        ("endpoint:webapp:GET /health", handler_key),
    ).fetchone()
    assert handles is not None, "GET /health must handle-link to its function"
    assert handles[0] == "observed"
    assert handles[1] == 1.0
    assert '"WEB-RT-1"' in handles[2]
    post = graph.get("endpoint:webapp:POST /items")
    assert post is not None


def test_dynamic_path_makes_no_endpoint(repo: Path) -> None:
    graph = indexed(build(repo, **{"main.py": FASTAPI}))
    rows = graph.conn.execute("SELECT key FROM nodes WHERE kind = 'endpoint'").fetchall()
    assert not any("widget" in row[0] for row in rows)


def test_flask_route_expands_methods(repo: Path) -> None:
    graph = indexed(build(repo, **{"server.py": FLASK}))
    assert graph.get("endpoint:webapp:GET /login") is not None
    assert graph.get("endpoint:webapp:POST /login") is not None
    node = graph.get("endpoint:webapp:POST /login")
    assert node["attrs"]["framework"] == "flask"


def test_shape_only_decorator_is_inferred(repo: Path) -> None:
    graph = indexed(build(repo, **{"odd.py": SHAPE_ONLY}))
    node = graph.get("endpoint:webapp:GET /z")
    assert node is not None
    assert node["attrs"]["framework"] == "unknown"
    handles = graph.conn.execute(
        "SELECT confidence, provenance FROM edges WHERE src = ? AND kind = 'handles'",
        ("endpoint:webapp:GET /z",),
    ).fetchall()
    assert [(row[0], row[1]) for row in handles] == [(0.9, "inferred")]


def test_stdlib_handler_class(repo: Path) -> None:
    graph = indexed(build(repo, **{"serve.py": STDLIB}))
    node = graph.get("endpoint:webapp:GET *#Ping")
    assert node is not None
    assert node["attrs"]["framework"] == "http.server"
    assert node["attrs"]["path"] is None
    handles = graph.conn.execute(
        "SELECT dst FROM edges WHERE src = ? AND kind = 'handles'", ("endpoint:webapp:GET *#Ping",)
    ).fetchone()
    assert handles is not None and handles[0].endswith("#Ping.do_GET")


def test_single_service_chain_acceptance(repo: Path) -> None:
    """The roadmap check: port -> service -> endpoint -> function, all >= 0.9."""
    graph = indexed(build(repo, **{"docker-compose.yml": COMPOSE, "app/main.py": FASTAPI}))
    port = graph.get("port:webapp:8000/tcp")
    assert port is not None
    exposes = edge(graph, "service:webapp:api", "port:webapp:8000/tcp", "exposes")
    assert exposes is not None
    link = graph.conn.execute(
        "SELECT confidence, provenance, attrs FROM edges WHERE src = 'service:webapp:api' "
        "AND dst = 'endpoint:webapp:GET /health' AND kind = 'exposes'"
    ).fetchone()
    assert link is not None, "single service must expose the app's endpoints"
    assert link[0] == 0.9 and link[1] == "inferred" and "WEB-SVC-1" in link[2]
    mw = graph.conn.execute(
        "SELECT dst FROM edges WHERE dst = 'service:webapp:api' AND kind = 'sits_before'"
    ).fetchone()
    assert mw is not None, "add_middleware must sit before the single service"
    # Every hop of the chain clears the 0.9 CI floor.
    for sql in (
        "SELECT confidence FROM edges WHERE dst = 'port:webapp:8000/tcp'",
        "SELECT confidence FROM edges WHERE dst = 'endpoint:webapp:GET /health' AND kind = 'exposes'",
        "SELECT confidence FROM edges WHERE src = 'endpoint:webapp:GET /health' AND kind = 'handles'",
    ):
        for (confidence,) in graph.conn.execute(sql):
            assert confidence >= 0.9


def test_two_services_refuse_the_link(repo: Path) -> None:
    graph = indexed(build(repo, **{"docker-compose.yml": COMPOSE_TWO, "app/main.py": FASTAPI}))
    assert graph.get("endpoint:webapp:GET /health") is not None
    count = graph.conn.execute(
        "SELECT COUNT(*) FROM edges WHERE dst = 'endpoint:webapp:GET /health' AND kind = 'exposes'"
    ).fetchone()[0]
    assert count == 0


def test_ingress_paths_become_endpoints(repo: Path) -> None:
    graph = indexed(build(repo, **{"k8s/ingress.yaml": INGRESS}))
    node = graph.get("endpoint:webapp:ANY /api")
    assert node is not None
    assert node["attrs"]["framework"] == "k8s-ingress"
    assert node["attrs"]["path_type"] == "Prefix"
    assert node["attrs"]["host"] == "app.example.com"
    target = "service:webapp:prod/Service/gateway"
    routes = graph.conn.execute(
        "SELECT dst FROM edges WHERE src = 'endpoint:webapp:ANY /api' AND kind = 'routes_to'"
    ).fetchall()
    assert [row[0] for row in routes] == [target], "backend stub must fold onto the real Service"
    stubs = graph.conn.execute(
        "SELECT COUNT(*) FROM nodes WHERE key = 'service:webapp:gateway'"
    ).fetchone()[0]
    assert stubs == 0


def test_endpoints_are_security_relevant(repo: Path) -> None:
    """`lens` lists SECURITY_KINDS; endpoints must appear there now."""
    assert "endpoint" in SECURITY_KINDS
    graph = indexed(build(repo, **{"docker-compose.yml": COMPOSE, "app/main.py": FASTAPI}))
    keys = {
        row[0]
        for row in graph.conn.execute(
            "SELECT key FROM nodes WHERE repo = 'webapp' AND kind IN ('endpoint', 'service')"
        )
    }
    assert "endpoint:webapp:GET /health" in keys
