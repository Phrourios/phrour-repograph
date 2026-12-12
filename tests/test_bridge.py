"""The ExploitGraph bridge: dependency nodes, the reach document, import-findings.

Offline, tmp_path only. The fixture repository is indexed, never run.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from phrour_repograph import pydeps
from phrour_repograph.bridge import BridgeError, build_reach, import_findings
from phrour_repograph.cli import main
from phrour_repograph.graph import Graph
from phrour_repograph.index import index_repository

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "bridge"


@pytest.fixture(autouse=True)
def _no_operator_config(tmp_path, monkeypatch):
    # The operator's own config must not change what the tests see.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def build(tmp_path: Path, files: dict[str, str], repo: str = "demo") -> Graph:
    root = write(tmp_path / repo, files)
    graph = Graph(tmp_path / "graph.db")
    index_repository(graph, root, now="2026-12-11T00:00:00Z", repo=repo)
    return graph


def edge(graph: Graph, src: str, dst: str, kind: str) -> dict | None:
    row = graph.conn.execute(
        "SELECT provenance, confidence, attrs FROM edges WHERE src=? AND dst=? AND kind=?", (src, dst, kind)
    ).fetchone()
    if row is None:
        return None
    return {"provenance": row[0], "confidence": row[1], "attrs": json.loads(row[2])}


def run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


# -- pydeps ---------------------------------------------------------------------------------


def test_normalize_and_key():
    assert pydeps.normalize("Typing_Extensions") == "typing-extensions"
    assert pydeps.normalize("zope.interface") == "zope-interface"
    assert pydeps.dependency_key("PyYAML") == "dependency:pypi:pyyaml"
    assert pydeps.dependency_key("OpenSSL", "OSS-Fuzz") == "dependency:oss-fuzz:openssl"


def test_resolve_tiers():
    declared = {"requests": {"declared_in": ["pyproject.toml"], "version": "2.19.0"},
                "pyyaml": {"declared_in": ["requirements.txt"], "version": None}}
    assert pydeps.resolve("requests.adapters", declared)["basis"] == "declared"
    assert pydeps.resolve("requests", declared)["confidence"] == 1.0
    yaml = pydeps.resolve("yaml", declared)
    assert (yaml["distribution"], yaml["basis"], yaml["provenance"], yaml["confidence"]) == (
        "pyyaml", "table+declared", "inferred", 0.9)
    assert pydeps.resolve("bs4", {})["basis"] == "table"
    guess = pydeps.resolve("leftpad", {})
    assert (guess["basis"], guess["provenance"], guess["confidence"]) == ("identity", "inferred", 0.6)


def test_scan_manifests(tmp_path):
    root = write(tmp_path, {
        "pyproject.toml": '[project]\nname="x"\ndependencies=["Requests[socks]==2.19.0; python_version>\'3\'"]\n'
                          '[project.optional-dependencies]\ndev=["pytest>=7"]\n'
                          '[project.scripts]\nx-run = "pkg.cli:main"\n',
        "requirements-dev.txt": "# comment\n-r base.txt\nPyYAML==5.3  # pinned\nhttps://example.test/x.whl\n",
        "poetry.lock": '[[package]]\nname = "urllib3"\nversion = "1.24.1"\n',
        "Pipfile.lock": json.dumps({"default": {"six": {"version": "==1.16.0"}}}),
        "broken/pyproject.toml": "this is [ not toml",
    })
    files = [p for p in root.rglob("*") if p.is_file()]
    declared, scripts, digest = pydeps.scan_manifests(root, files)
    assert declared["requests"] == {"declared_in": ["pyproject.toml"], "version": "2.19.0"}
    assert declared["pytest"]["version"] is None
    assert declared["pyyaml"]["version"] == "5.3"
    assert declared["urllib3"]["version"] == "1.24.1"
    assert declared["six"]["version"] == "1.16.0"
    assert scripts == {"pkg.cli:main": "x-run"}
    assert len(digest) == 64
    assert pydeps.scan_manifests(root, files)[2] == digest


# -- indexer ---------------------------------------------------------------------------------


def test_third_party_imports_become_dependency_nodes(tmp_path):
    graph = build(tmp_path, {
        "pyproject.toml": '[project]\nname="demo"\ndependencies=["requests", "PyYAML"]\n',
        "app.py": "import json\nimport requests\nimport yaml\nfrom bs4 import BeautifulSoup\n"
                  "from . import sibling\nimport helpers\n\n\ndef go():\n    return requests.get('x')\n",
        "helpers.py": "X = 1\n",
        "sibling.py": "Y = 2\n",
    })
    try:
        deps = {r[0]: json.loads(r[1]) for r in graph.conn.execute(
            "SELECT key, attrs FROM nodes WHERE kind='dependency'")}
        assert set(deps) == {"dependency:pypi:requests", "dependency:pypi:pyyaml", "dependency:pypi:beautifulsoup4"}
        assert deps["dependency:pypi:requests"]["source"] == "python-import"
        req = edge(graph, "module:demo:app", "dependency:pypi:requests", "imports")
        assert (req["provenance"], req["confidence"], req["attrs"]["mapping"]) == ("observed", 1.0, "declared")
        yml = edge(graph, "module:demo:app", "dependency:pypi:pyyaml", "imports")
        assert (yml["provenance"], yml["confidence"], yml["attrs"]["import"]) == ("inferred", 0.9, "yaml")
        soup = edge(graph, "module:demo:app", "dependency:pypi:beautifulsoup4", "imports")
        assert (soup["provenance"], soup["confidence"]) == ("inferred", 0.7)
        use = edge(graph, "symbol:demo:app.py#go", "dependency:pypi:requests", "references")
        assert use["provenance"] == "inferred" and use["confidence"] < 1.0
        assert use["attrs"]["cands"][0]["attribute"] == "get"
        # Local and standard-library imports never become dependencies.
        assert edge(graph, "module:demo:app", "module:demo:helpers", "imports") is not None
        assert graph.get("dependency:pypi:json") is None
        assert graph.get("dependency:pypi:helpers") is None
    finally:
        graph.close()


def test_dependency_edges_never_become_calls_or_tests(tmp_path):
    graph = build(tmp_path, {
        "tests/test_a.py": "import requests\nfrom flask import Flask\n\n\ndef test_a():\n    requests()\n    Flask()\n",
        "typed.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import attrs\n",
    })
    try:
        kinds = {r[0] for r in graph.conn.execute("SELECT kind FROM edges WHERE dst LIKE 'dependency:%'")}
        assert kinds <= {"imports", "references"}
        assert graph.get("dependency:pypi:attrs") is None
    finally:
        graph.close()


def test_console_script_marks_entrypoint(tmp_path):
    graph = build(tmp_path, {
        "pyproject.toml": '[project]\nname="demo"\n[project.scripts]\ndemo-run = "pkg.cli:main"\n',
        "src/pkg/__init__.py": "",
        "src/pkg/cli.py": "def main():\n    return 0\n\n\ndef other():\n    return 1\n",
    })
    try:
        assert graph.get("symbol:demo:src/pkg/cli.py#main")["attrs"]["entrypoint"] == "console-script:demo-run"
        assert "entrypoint" not in graph.get("symbol:demo:src/pkg/cli.py#other")["attrs"]
    finally:
        graph.close()


def test_orphan_dependency_dropped_and_manifest_change_reindexes(tmp_path):
    root = write(tmp_path / "demo", {"app.py": "import leftpad\n", "b.py": "import requests\n"})
    graph = Graph(tmp_path / "graph.db")
    try:
        index_repository(graph, root, now="2026-12-11T00:00:00Z", repo="demo")
        assert edge(graph, "module:demo:b", "dependency:pypi:requests", "imports")["confidence"] == 0.6
        (root / "app.py").write_text("X = 1\n", encoding="utf-8")
        (root / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
        index_repository(graph, root, now="2026-12-11T00:00:00Z", repo="demo")
        assert graph.get("dependency:pypi:leftpad") is None
        # b.py did not change; the new manifest still re-indexed it into the declared tier.
        upgraded = edge(graph, "module:demo:b", "dependency:pypi:requests", "imports")
        assert (upgraded["provenance"], upgraded["confidence"], upgraded["attrs"]["version"]) == (
            "observed", 1.0, "2.19.0")
    finally:
        graph.close()


# -- reach -----------------------------------------------------------------------------------


def shop(tmp_path: Path) -> Graph:
    root = tmp_path / "shop"
    shutil.copytree(FIXTURE / "shop", root)
    graph = Graph(tmp_path / "graph.db")
    index_repository(graph, root, now="2026-12-11T00:00:00Z", repo="shop")
    return graph


def test_reach_levels_and_chains(tmp_path):
    graph = shop(tmp_path)
    try:
        doc = build_reach(graph)
    finally:
        graph.close()
    assert (doc["schema"], doc["schema_version"], doc["repo"]) == ("phrour-repograph.reach", "1.0", "shop")
    assert len(doc["store"]["content_sha256"]) == 64 and len(doc["files"]["sha256"]) == 64
    assert doc["files"]["count"] == 5
    packages = {p["name"]: p for p in doc["packages"]}
    assert {name: p["evidence"] for name, p in packages.items()} == {
        "flask": "endpoint-import",
        "pytest": "test-only",
        "pyyaml": "endpoint-call",
        "requests": "endpoint-call",
        "six": "entrypoint-call",
    }
    best = packages["requests"]["chains"][0]
    assert best["start"]["name"] == "GET /fetch" and best["grade"] == "call"
    assert [e["kind"] for e in best["edges"]] == ["handles", "references"]
    for chain in (c for p in doc["packages"] for c in p["chains"]):
        assert chain["length"] == len(chain["edges"])
        for hop in chain["edges"]:
            assert hop["provenance"] in {"observed", "inferred"} and 0.0 < hop["confidence"] <= 1.0
            assert hop["basis"]
        assert chain["edges"][-1]["dst"].startswith("dependency:pypi:")
    yaml_chain = packages["pyyaml"]["chains"][0]
    assert [e["kind"] for e in yaml_chain["edges"]] == ["handles", "calls", "calls", "references"]
    assert packages["pyyaml"]["mapping"]["basis"] == "table+declared"
    assert packages["requests"]["mapping"]["version"] == "2.19.0"
    assert packages["pytest"]["importers"][0]["test_only"] is True
    assert {s["kind"] for s in doc["starts"]} == {"endpoint", "entrypoint"}


def test_reach_same_module_call_needs_its_caller(tmp_path):
    # `GET /a` is answered by `a`, which calls nothing. `c` calls `b`, and `b` uses requests.
    # Following the module would claim the endpoint reaches `b`; it must not.
    graph = build(tmp_path, {
        "web.py": "from flask import Flask\nimport requests\n\napp = Flask(__name__)\n\n\n"
                  "@app.route('/a')\ndef a():\n    return 'ok'\n\n\ndef b():\n    return requests.get('x')\n\n\n"
                  "def c():\n    return b()\n",
    })
    try:
        doc = build_reach(graph)
    finally:
        graph.close()
    requests_entry = next(p for p in doc["packages"] if p["name"] == "requests")
    assert requests_entry["evidence"] == "endpoint-import"
    assert all(c["grade"] == "import" for c in requests_entry["chains"])


def test_reach_is_deterministic_and_cli(tmp_path):
    graph = shop(tmp_path)
    graph.close()
    db = str(tmp_path / "graph.db")
    code, first, _ = run(["--db", db, "reach", "--json"])
    assert code == 0
    code, second, _ = run(["--db", db, "reach", "--json", "--out", str(tmp_path / "r.json")])
    assert code == 0 and first == second
    assert (tmp_path / "r.json").read_text(encoding="utf-8") == first
    code, text, _ = run(["--db", db, "reach"])
    assert code == 0 and "endpoint-call" in text and "requests" in text


def test_reach_refuses_unclear_input(tmp_path):
    graph = build(tmp_path, {"a.py": "import requests\n"}, repo="one")
    index_repository(graph, write(tmp_path / "two", {"b.py": "import six\n"}), repo="two")
    try:
        with pytest.raises(BridgeError):
            build_reach(graph)
        assert build_reach(graph, "two")["packages"][0]["name"] == "six"
        with pytest.raises(BridgeError):
            build_reach(graph, "three")
    finally:
        graph.close()
    assert run(["--db", str(tmp_path / "graph.db"), "reach", "--json"])[0] == 2
    assert run(["--db", str(tmp_path / "missing.db"), "reach", "--json"])[0] == 2


# -- import-findings ---------------------------------------------------------------------------


def eg_output(findings: list[dict]) -> dict:
    return {"counts": {}, "services_provided": True, "any_reachable": True, "findings": findings, "unknowns": []}


def finding(vuln_id: str, package: str, ecosystem: str | None = "PyPI", **extra) -> dict:
    base = {"vuln_id": vuln_id, "package": package, "ecosystem": ecosystem, "installed_version": "1.0",
            "classification": "reachable", "services": ["web"], "purl": None, "summary": "test advisory"}
    base.update(extra)
    return base


def test_import_findings_records_provenance_and_replaces(tmp_path):
    graph = build(tmp_path, {"app.py": "import requests\n"})
    try:
        first = tmp_path / "eg1.json"
        first.write_text(json.dumps(eg_output([
            finding("TEST-1", "Requests", code_evidence={"level": "imported-not-linked"}),
            finding("TEST-2", "urllib3"),
            finding("TEST-3", "openssl", ecosystem=None),
        ])), encoding="utf-8")
        summary = import_findings(graph, first)
        assert (summary["vulnerabilities"], summary["affects"], summary["created_dependencies"]) == (2, 2, 1)
        assert summary["skipped"] == [{"vuln_id": "TEST-3", "package": "openssl", "reason": "no ecosystem"}]
        hit = edge(graph, "vulnerability:osv:TEST-1", "dependency:pypi:requests", "affects")
        assert hit["provenance"] == "inferred" and hit["confidence"] < 1.0
        assert hit["attrs"]["source"] == "exploitgraph"
        assert hit["attrs"]["source_file"] == "eg1.json"
        assert hit["attrs"]["source_sha256"] == summary["sha256"]
        assert hit["attrs"]["code_evidence"] == "imported-not-linked"
        assert graph.get("vulnerability:osv:TEST-1")["attrs"]["source"] == "exploitgraph"
        assert graph.get("dependency:pypi:urllib3")["attrs"]["source"] == "exploitgraph"
        assert graph.get("dependency:pypi:requests")["attrs"]["source"] == "python-import"

        second = tmp_path / "eg2.json"
        second.write_text(json.dumps(eg_output([finding("TEST-9", "requests")])), encoding="utf-8")
        import_findings(graph, second)
        assert graph.get("vulnerability:osv:TEST-1") is None
        assert graph.get("dependency:pypi:urllib3") is None  # created by the last import, now unused
        assert graph.get("dependency:pypi:requests") is not None
        assert edge(graph, "vulnerability:osv:TEST-9", "dependency:pypi:requests", "affects") is not None
    finally:
        graph.close()


def test_import_findings_reads_sef_and_refuses_junk(tmp_path):
    record = {
        "schema_version": "1.0",
        "project": "exploitgraph",
        "record_id": "exploitgraph-assess-abc",
        "analysis": {"engine": "exploitgraph-assess", "engine_version": "0.1.0", "timestamp": "2026-12-11T00:00:00Z"},
        "findings": [{"rule_id": "EG-REACH-001", "details": finding("TEST-5", "flask")},
                     {"rule_id": "EG-NOVULN-001"}],
    }
    path = tmp_path / "rec.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    graph = Graph(tmp_path / "graph.db")
    try:
        summary = import_findings(graph, path)
        assert summary["format"] == "sef" and summary["vulnerabilities"] == 1
        attrs = edge(graph, "vulnerability:osv:TEST-5", "dependency:pypi:flask", "affects")["attrs"]
        assert (attrs["engine_version"], attrs["record_id"]) == ("0.1.0", "exploitgraph-assess-abc")
        other = dict(record, project="patchscope")
        path.write_text(json.dumps(other), encoding="utf-8")
        with pytest.raises(BridgeError):
            import_findings(graph, path)
    finally:
        graph.close()
    junk = tmp_path / "junk.json"
    junk.write_text("not json", encoding="utf-8")
    assert run(["--db", str(tmp_path / "graph.db"), "import-findings", str(junk)])[0] == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(eg_output([finding("../../etc", "requests")])), encoding="utf-8")
    code, out, _ = run(["--db", str(tmp_path / "graph.db"), "import-findings", str(bad), "--json"])
    assert code == 0 and json.loads(out)["skipped"][0]["reason"] == "bad advisory id"


def test_imported_findings_survive_reindex(tmp_path):
    root = write(tmp_path / "demo", {"app.py": "import requests\n"})
    graph = Graph(tmp_path / "graph.db")
    try:
        index_repository(graph, root, now="2026-12-11T00:00:00Z", repo="demo")
        path = tmp_path / "eg.json"
        path.write_text(json.dumps(eg_output([finding("TEST-1", "requests"), finding("TEST-2", "urllib3")])),
                        encoding="utf-8")
        import_findings(graph, path)
        index_repository(graph, root, now="2026-12-11T00:00:00Z", repo="demo", force=True)
        assert edge(graph, "vulnerability:osv:TEST-1", "dependency:pypi:requests", "affects") is not None
        assert edge(graph, "vulnerability:osv:TEST-2", "dependency:pypi:urllib3", "affects") is not None
    finally:
        graph.close()


# -- end to end ---------------------------------------------------------------------------------


def _exploitgraph_src() -> Path | None:
    here = Path(__file__).resolve().parents[2]
    candidates = [os.environ.get("EXPLOITGRAPH_SRC", ""), here / "eg-bridge" / "src", here / "ExploitGraph" / "src"]
    for candidate in candidates:
        if candidate and (Path(candidate) / "exploitgraph" / "cli.py").is_file():
            return Path(candidate)
    return None


def _run_exploitgraph(src: Path, argv: list[str]) -> tuple[int, str]:
    sys.path.insert(0, str(src))
    try:
        from exploitgraph.cli import main as eg_main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = eg_main(argv)
        return code, out.getvalue()
    finally:
        sys.path.remove(str(src))


def test_end_to_end_shop(tmp_path):
    """Index a Flask-style repo, write reach, assess with ExploitGraph, import the findings."""
    graph = shop(tmp_path)
    graph.close()
    db = str(tmp_path / "graph.db")
    reach_path = tmp_path / "reach.json"
    assert run(["--db", db, "reach", "--json", "--out", str(reach_path)])[0] == 0

    src = _exploitgraph_src()
    assess_path = tmp_path / "assess.json"
    if src is not None:
        code, out = _run_exploitgraph(src, [
            "assess", "--sbom", str(FIXTURE / "sbom.cdx.json"), "--osv", str(FIXTURE / "osv.json"),
            "--services", str(FIXTURE / "services.json"), "--repograph", str(reach_path), "--json",
        ])
        assert code == 0
        assess_path.write_text(out, encoding="utf-8")
        produced = json.loads(out)
        golden = json.loads((FIXTURE / "exploitgraph-assess.json").read_text(encoding="utf-8"))
        levels = lambda doc: {f["vuln_id"]: f["code_evidence"]["level"] for f in doc["findings"]}  # noqa: E731
        assert levels(produced) == levels(golden)
    else:
        shutil.copy(FIXTURE / "exploitgraph-assess.json", assess_path)
    result = json.loads(assess_path.read_text(encoding="utf-8"))
    assert "exploitable" not in assess_path.read_text(encoding="utf-8").lower()
    levels = {f["package"].lower(): f["code_evidence"]["level"] for f in result["findings"]}
    assert levels == {
        "requests": "called-from-endpoint",
        "flask": "imported-from-endpoint",
        "pyyaml": "called-from-endpoint",
        "urllib3": "installed-not-imported",
        "pytest": "test-only",
        "openssl": "not-covered",
    }

    code, out, _ = run(["--db", db, "import-findings", str(assess_path), "--json"])
    assert code == 0
    summary = json.loads(out)
    assert summary["vulnerabilities"] == 6 and summary["skipped"] == []
    graph = Graph.open_readonly(db)
    try:
        hit = edge(graph, "vulnerability:osv:TEST-BRIDGE-0001", "dependency:pypi:requests", "affects")
        assert hit["attrs"]["code_evidence"] == "called-from-endpoint"
        assert hit["attrs"]["classification"] == "reachable"
        assert graph.get("dependency:pypi:urllib3")["attrs"]["source"] == "exploitgraph"
        assert graph.get("dependency:oss-fuzz:openssl") is not None
    finally:
        graph.close()


def test_import_findings_refuses_a_file_over_the_size_limit(tmp_path, monkeypatch):
    from phrour_repograph import bridge

    graph = build(tmp_path, {"app.py": "import requests\n"})
    path = tmp_path / "big.json"
    path.write_text("{}" + " " * 100, encoding="utf-8")
    monkeypatch.setattr(bridge, "MAX_IMPORT_BYTES", 10)
    with pytest.raises(bridge.BridgeError):
        import_findings(graph, path)


def test_import_findings_waits_for_the_writer_lock(tmp_path):
    import threading
    import time

    from phrour_repograph.storelock import writer_lock

    graph = build(tmp_path, {"app.py": "import requests\n"})
    path = tmp_path / "eg-lock.json"
    path.write_text(json.dumps(eg_output([finding("TEST-7", "urllib3")])), encoding="utf-8")
    done: list[int] = []
    with writer_lock(graph.path):
        worker = threading.Thread(
            target=lambda: done.append(run(["--db", str(graph.path), "import-findings", str(path)])[0])
        )
        worker.start()
        time.sleep(0.5)
        assert worker.is_alive() and not done
    worker.join(timeout=20)
    assert done == [0]
