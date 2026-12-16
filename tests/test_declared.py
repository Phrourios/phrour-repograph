"""`declared`: the declared inventory the hub reads instead of Repograph's database (contract 1.0)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.declared import (  # noqa: E402
    IAC_NOT_READ,
    SCHEMA,
    SCHEMA_VERSION,
    build_declared,
    declared_text,
)
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.photophore_bridge import import_observed  # noqa: E402

COMPOSE = """services:
  web:
    image: example/web:1.0
    ports:
      - "127.0.0.1:8080:8080"
      - "8081:8081"
      - "9000"
  db:
    image: postgres:16
    ports:
      - "5432"
"""

DOCKERFILE = "FROM python:3.12-slim\nEXPOSE 8080\n"

APP = '''"""Web entry point."""
from flask import Flask

app = Flask(__name__)


@app.get("/health")
def health():
    """Answer the health check."""
    return "ok"
'''


@pytest.fixture()
def store(tmp_path: Path) -> Path:
    """One repository with a Compose file, a Dockerfile and one Python endpoint."""
    repo = tmp_path / "infra"
    repo.mkdir()
    (repo / "docker-compose.yml").write_text(COMPOSE, encoding="utf-8")
    (repo / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    (repo / "app.py").write_text(APP, encoding="utf-8")
    db = tmp_path / "store" / "graph.db"
    assert main(["--db", str(db), "index", str(repo), "--repo", "infra"]) == 0
    return db


def document(db: Path) -> dict:
    graph = Graph.open_readonly(db)
    try:
        return build_declared(graph)
    finally:
        graph.close()


def repo_of(doc: dict, name: str = "infra") -> dict:
    return next(repo for repo in doc["repos"] if repo["repo"] == name)


def test_declared_contract_shape(store: Path):
    doc = document(store)
    assert doc["schema"] == SCHEMA
    assert doc["schema_version"] == SCHEMA_VERSION
    assert doc["generator"]["name"] == "phrour-repograph"
    assert doc["generator"]["ontology"]
    assert len(doc["store"]["content_sha256"]) == 64 and doc["store"]["method"]
    assert doc["coverage"]["iac_read"] and doc["coverage"]["iac_not_read"] == list(IAC_NOT_READ)
    for key in ("repositories", "files", "nodes", "edges", "dependencies", "endpoints",
                "advisories", "hosts", "services"):
        assert isinstance(doc["counts"][key], int), key
    assert doc["counts"]["files"] == 3
    assert doc["counts"]["endpoints"] == 1
    assert doc["limits"]


def test_every_declared_port_names_a_file_and_a_line(store: Path):
    entries = repo_of(document(store))["ports"]
    assert sorted(entry["number"] for entry in entries) == [5432, 8080, 8080, 8081, 9000]
    for entry in entries:
        assert entry["protocol"] == "tcp"
        assert isinstance(entry["source"]["line"], int)
        assert entry["source"]["path"] in ("docker-compose.yml", "Dockerfile")
        assert entry["declared_by"] in ("web", "db", "Dockerfile")
        assert entry["provenance"] == "observed"
        assert entry["confidence"] == 1.0
    # Compose publishes four; the Dockerfile EXPOSE is a fifth declaration of 8080.
    assert len([e for e in entries if e["source"]["path"] == "Dockerfile"]) == 1
    images = repo_of(document(store))["images"]
    assert sorted(image["reference"] for image in images) == ["example/web:1.0", "postgres:16"]
    for image in images:
        assert image["source"]["path"] == "docker-compose.yml"


def test_bindings_hold_the_address_the_file_publishes_on(store: Path):
    """The line names the service block that declares the mapping, as the indexer records it."""
    bindings = repo_of(document(store))["bindings"]
    assert bindings == [
        {
            "address": "127.0.0.1", "host_port": 8080, "container_port": 8080, "protocol": "tcp",
            "service": "web", "source": {"path": "docker-compose.yml", "line": 2},
            "provenance": "observed", "confidence": 1.0,
        },
        {
            "address": "0.0.0.0", "host_port": 8081, "container_port": 8081, "protocol": "tcp",
            "service": "web", "source": {"path": "docker-compose.yml", "line": 2},
            "provenance": "observed", "confidence": 1.0,
        },
    ]
    # A mapping that names no host port is a run-time choice, so it is a port, not a binding.
    assert all(binding["host_port"] is not None for binding in bindings)


def test_services_hold_their_declared_name_and_source(store: Path):
    services = repo_of(document(store))["services"]
    assert [service["name"] for service in services] == ["db", "web"]
    for service in services:
        assert service["declared_by"] == "docker-compose"
        assert service["source"]["path"] == "docker-compose.yml"
        assert service["provenance"] == "observed"


def test_bytes_are_stable_across_runs(store: Path):
    first = declared_text(document(store))
    second = declared_text(document(store))
    assert first == second
    assert json.loads(first)["counts"] == json.loads(second)["counts"]


def test_observed_nodes_never_enter_a_declared_list(store: Path, tmp_path: Path):
    before = document(store)
    inventory = tmp_path / "observed.json"
    inventory.write_text(json.dumps({
        "schema": "photophore.observed-inventory", "schema_version": "1.0",
        "observed_at": "2026-12-13T09:00:00Z", "provenance": "observed",
        "hosts": [{"address": "192.168.1.50", "ports": [
            {"port": 9999, "protocol": "tcp", "service": "http", "ai_service": True}]}],
    }), encoding="utf-8")
    graph = Graph(store)
    try:
        import_observed(graph, inventory)
    finally:
        graph.close()
    after = document(store)
    keys = json.dumps([entry.get("key") for entry in repo_of(after)["services"]]
                      + [entry.get("key") for entry in repo_of(after)["images"]])
    assert ":observed:" not in keys
    assert after["counts"]["hosts"] == before["counts"]["hosts"] + 1  # counts cover the whole store
    assert after["counts"]["nodes"] > before["counts"]["nodes"]
    declared_before = repo_of(before)
    declared_after = repo_of(after)
    assert declared_after["hosts"] == declared_before["hosts"]  # the declared lists do not follow it
    assert 9999 not in [entry["number"] for entry in declared_after["ports"]]
    assert [service["name"] for service in declared_after["services"]] == [
        service["name"] for service in declared_before["services"]
    ]


def test_cli_prints_the_document_and_writes_the_same_bytes(store: Path, tmp_path: Path, capsys):
    assert main(["--db", str(store), "declared", "--json"]) == 0
    printed = capsys.readouterr().out
    assert json.loads(printed)["schema"] == SCHEMA
    out = tmp_path / "out" / "declared.json"
    assert main(["--db", str(store), "declared", "--out", str(out)]) == 0
    summary = capsys.readouterr().out
    assert "infra: 2 service(s), 5 port(s), 2 image(s), 2 binding(s), 0 host(s)" in summary
    assert "not read: Ansible" in summary
    assert out.read_text(encoding="utf-8") == declared_text(document(store))
