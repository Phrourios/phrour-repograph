"""Every `impact --record` output must validate against Security Evidence Format 1.0.

The schema is vendored at `vendor/sef` (see `vendor/sef/PROVENANCE.md`), so this runs
offline on every CI leg and needs no environment variable. A record that breaks the schema fails here, not at a reader.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from phrour_repograph.graph import Graph
from phrour_repograph.impact import Impact, analyze
from phrour_repograph.index import index_repository
from phrour_repograph.report import build_record

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "vendor" / "sef" / "schemas" / "sef-1.0.schema.json"

pytest.importorskip("jsonschema", reason="jsonschema is a test dependency (see CI)")

if not SCHEMA_PATH.exists():  # pragma: no cover - developer setup error
    pytest.fail(
        "vendor/sef is missing files: restore the vendored schema per "
        "vendor/sef/PROVENANCE.md before running the test suite",
        pytrace=False,
    )

DRAFT = json.load(SCHEMA_PATH.open(encoding="utf-8"))

AUTH = "def login(user, pw):\n    return user == pw\n\n\ndef logout(token):\n    return True\n"
API = "import auth\n\n\ndef handle(req):\n    return auth.login(req['u'], req['p'])\n"
TEST_AUTH = "import auth\n\n\ndef test_login():\n    assert auth.login('a', 'a')\n"
DOCKERFILE = (
    "FROM python:3.12-slim\nWORKDIR /srv\nCOPY . .\nEXPOSE 8000\n"
    "CMD ['uvicorn', 'api:app']\n"
)


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True)


@pytest.fixture()
def record(tmp_path: Path) -> dict:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    root = tmp_path / "demo"
    (root / "tests").mkdir(parents=True)
    (root / "auth.py").write_text(AUTH, encoding="utf-8")
    (root / "api.py").write_text(API, encoding="utf-8")
    (root / "tests/test_auth.py").write_text(TEST_AUTH, encoding="utf-8")
    (root / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", "initial")
    graph = Graph(tmp_path / "graph.db")
    try:
        index_repository(graph, root)
        impact = analyze(graph, root.name, ["auth.py", "Dockerfile"], depth=3)
        return build_record(graph, root.name, impact, timestamp="2026-12-03T00:00:00Z")
    finally:
        graph.close()


@pytest.fixture()
def highlighted_record(tmp_path: Path, record: dict) -> dict:
    """A record for a change that reaches security nodes, so evidence is non-empty.

    The affected entries are built directly: no 0.1.x edge connects a Python file to a
    `service` node (the 0.2.0 web lens will), so a graph walk cannot produce a highlight
    from this fixture. The record contract is what this file tests.
    """
    graph = Graph(tmp_path / "unused.db")
    try:
        impact = Impact(
            repo="demo",
            changed_files=["auth.py", "rules/login.sigma.yml"],
            affected=[
                {
                    "key": "service:demo:api",
                    "kind": "service",
                    "name": "api",
                    "path": "docker-compose.yaml",
                    "line": 3,
                    "depth": 2,
                    "via": ["module:demo:auth", "service:demo:api"],
                    "security": True,
                },
                {
                    "key": "rule:demo:login",
                    "kind": "rule",
                    "name": "login",
                    "path": "rules/login.sigma.yml",
                    "line": 1,
                    "depth": 1,
                    "via": ["rules/login.sigma.yml", "rule:demo:login"],
                    "security": True,
                },
            ],
            unknowns=["import of auth is re-exported"],
        )
        return build_record(graph, "demo", impact, timestamp="2026-12-03T00:00:00Z")
    finally:
        graph.close()


def _errors(candidate: dict) -> list[str]:
    import jsonschema

    validator = jsonschema.Draft202012Validator(DRAFT)
    return [
        "/".join(str(p) for p in error.absolute_path) + ": " + error.message
        for error in validator.iter_errors(candidate)
    ]


def test_impact_record_validates_against_sef_1(record: dict) -> None:
    assert _errors(record) == []


def test_impact_record_with_highlights_validates_against_sef_1(highlighted_record: dict) -> None:
    assert _errors(highlighted_record) == []


def test_record_carries_evidence_for_every_finding(highlighted_record: dict) -> None:
    evidence_ids = {item["id"] for item in highlighted_record["evidence"]}
    assert highlighted_record["evidence"], "a security-highlight change must produce evidence"
    assert highlighted_record["findings"], "a highlight must produce a finding"
    for finding in highlighted_record["findings"]:
        assert set(finding.get("evidence", [])) <= evidence_ids


def test_finding_confidence_must_use_the_sef_enum(record: dict) -> None:
    broken = json.loads(json.dumps(record))
    broken["findings"][0]["confidence"] = "probable"
    assert _errors(broken)


def test_evidence_ids_must_match_the_sef_pattern(highlighted_record: dict) -> None:
    assert highlighted_record["evidence"]
    broken = json.loads(json.dumps(highlighted_record))
    broken["evidence"][0]["id"] = "EV_0001"
    assert _errors(broken)


def test_analysis_rejects_keys_the_schema_does_not_define(record: dict) -> None:
    broken = json.loads(json.dumps(record))
    broken["analysis"]["entities"] = [{"evidence_id": "ev-0001"}]
    assert _errors(broken)


def test_record_refuses_to_drop_required_sections(record: dict) -> None:
    for section in ("limitations", "reproduction"):
        broken = json.loads(json.dumps(record))
        del broken[section]
        assert _errors(broken), f"schema must require {section}"
