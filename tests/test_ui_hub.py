"""The UI hub: the installable app files, posture for the Brief, and review from the page."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.ui.server import App, UsageError, build_server  # noqa: E402

APP = '''from flask import Flask
import yaml

app = Flask(__name__)


@app.get("/load")
def load():
    return yaml.safe_load("a: 1")
'''


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout


@pytest.fixture()
def gitrepo(tmp_path: Path) -> tuple[Path, Path]:
    """A git repository with `main` and a `feature` branch that adds an endpoint, indexed into a store."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("def helper():\n    return 1\n")
    (root / "requirements.txt").write_text("flask==3.0\npyyaml==6.0\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", "-A")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "base")
    _git(root, "checkout", "-q", "-b", "feature")
    (root / "app.py").write_text(APP)
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "endpoint")
    db = tmp_path / "store" / "graph.db"
    assert main(["--db", str(db), "index", str(root), "--repo", "demo"]) == 0
    return root, db


@pytest.fixture(autouse=True)
def _private_cache(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))


def _import_observed(db: Path) -> None:
    """Put one Photophore inventory into the store, as `import-observed` would."""
    from phrour_repograph.graph import Graph
    from phrour_repograph.photophore_bridge import import_observed

    document = {
        "schema": "photophore.observed-inventory",
        "schema_version": "1.0",
        "generator": {"name": "photophore", "version": "0.1.0"},
        "site": "home",
        "observed_at": "2026-12-12T16:32:59Z",
        "provenance": "observed",
        "hosts": [{
            "address": "192.168.1.40",
            "mac": "",
            "vendor": "",
            "ports": [
                {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
                 "version": "9.6p1", "ai_service": False},
                {"port": 11434, "protocol": "tcp", "service": "http", "product": "ollama",
                 "version": "", "ai_service": True},
            ],
        }],
    }
    source = db.parent / "observed-inventory.json"
    source.write_text(json.dumps(document), encoding="utf-8")
    graph = Graph(db)
    try:
        import_observed(graph, source)
    finally:
        graph.close()


def _get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def test_installable_app_files_are_served(gitrepo):
    _, db = gitrepo
    server = build_server(db, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, headers, body = _get(base + "/manifest.webmanifest")
        assert status == 200 and headers["Content-Type"] == "application/manifest+json"
        manifest = json.loads(body)
        assert manifest["display"] == "standalone" and manifest["start_url"].startswith("/")
        sizes = {icon["sizes"] for icon in manifest["icons"]}
        assert {"192x192", "512x512"} <= sizes
        assert any(icon.get("purpose") == "maskable" for icon in manifest["icons"])
        for icon in manifest["icons"]:
            assert _get(base + icon["src"])[0] == 200, icon["src"]
        status, headers, body = _get(base + "/sw.js")
        assert status == 200 and "javascript" in headers["Content-Type"] and b"review" in body
        csp = _get(base + "/")[1]["Content-Security-Policy"]
        assert "manifest-src 'self'" in csp and "worker-src 'self'" in csp
        page = _get(base + "/")[2]
        assert b'rel="manifest"' in page and b"/hub.js" in page
        assert _get(base + "/hub.js")[0] == 200
    finally:
        server.shutdown()
        server.server_close()


def test_manifest_names_install_screenshots_and_serves_them(gitrepo):
    _, db = gitrepo
    server = build_server(db, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        manifest = json.loads(_get(base + "/manifest.webmanifest")[2])
        shots = manifest["screenshots"]
        assert {shot["form_factor"] for shot in shots} == {"wide", "narrow"}
        assert {shot["sizes"] for shot in shots} == {"1280x800", "390x844"}
        for shot in shots:
            status, headers, body = _get(base + shot["src"])
            assert status == 200 and headers["Content-Type"].startswith("image/"), shot["src"]
            assert body[:8] == b"\x89PNG\r\n\x1a\n"
    finally:
        server.shutdown()
        server.server_close()


def test_posture_ranks_packages_by_distance_to_an_entry_point(gitrepo):
    _, db = gitrepo
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    app = App(db)
    posture = app.api_posture({})
    demo = next(r for r in posture["repos"] if r["repo"] == "demo")
    evidence = {p["name"]: p["evidence"] for p in demo["packages"]}
    assert demo["starts"] >= 1
    assert evidence["pyyaml"] == "endpoint-call"
    assert all(p["advisories"] == [] for p in demo["packages"])
    assert set(posture["events_24h"]) == {"critical", "high", "medium", "low", "info"}
    assert posture["hosts"]["total"] == 0
    # Cached per repository: a second call is the same answer without a rebuild.
    assert app.api_posture({})["repos"] == posture["repos"]
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before


def test_observed_api_reports_the_import_and_an_empty_store(gitrepo):
    _, db = gitrepo
    app = App(db)
    empty = app.api_observed({})
    assert (empty["hosts"], empty["ports"], empty["services"], empty["ai_services"]) == (0, 0, 0, 0)
    assert empty["rows"] == [] and empty["observed_at"] == {"oldest": None, "newest": None}

    _import_observed(db)
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    report = app.api_observed({})
    assert (report["hosts"], report["ports"], report["services"], report["ai_services"]) == (1, 2, 2, 1)
    assert report["observed_at"] == {"oldest": "2026-12-12T16:32:59Z", "newest": "2026-12-12T16:32:59Z"}
    row = report["rows"][0]
    assert row == {"address": "192.168.1.40", "ports": [22, 11434],
                   "services": ["OpenSSH", "ollama"], "ai_services": [11434],
                   "observed_at": "2026-12-12T16:32:59Z"}
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before  # read-only


def test_observed_api_is_get_only(gitrepo):
    _, db = gitrepo
    _import_observed(db)
    server = build_server(db, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, headers, body = _get(base + "/api/observed")
        assert status == 200 and headers["Content-Type"] == "application/json"
        assert json.loads(body)["hosts"] == 1
        for method in ("POST", "PUT", "DELETE"):
            request = urllib.request.Request(base + "/api/observed", data=b"", method=method)
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(request, timeout=5)
            assert caught.value.code == 405
    finally:
        server.shutdown()
        server.server_close()


def test_refs_lists_branches_and_refuses_unknown_repositories(gitrepo):
    _, db = gitrepo
    app = App(db)
    refs = app.api_refs({"repo": ["demo"]})
    names = [r["name"] for r in refs["refs"]]
    assert {"main", "feature"} <= set(names) and refs["current"] == "feature" and refs["default"] == "main"
    with pytest.raises(UsageError):
        app.api_refs({"repo": ["nobody"]})


def test_review_from_the_page_finds_the_new_endpoint(gitrepo):
    root, db = gitrepo
    head_before = _git(root, "rev-parse", "HEAD")
    app = App(db)
    params = {"repo": ["demo"], "base": ["main"], "head": ["feature"]}
    deadline = time.monotonic() + 60
    while True:
        job = app.api_review(params)
        if job["state"] in ("done", "error") or time.monotonic() > deadline:
            break
        time.sleep(0.2)
    assert job["state"] == "done", job.get("error")
    types = {e["type"] for e in job["result"]["events"]}
    assert "endpoint.added" in types
    assert job["markdown"].startswith("### PhrourRepograph review")
    assert "_review" not in job
    # The work tree and the checked-out branch are untouched.
    assert _git(root, "rev-parse", "HEAD") == head_before
    assert _git(root, "status", "--porcelain") == ""


@pytest.mark.parametrize("ref", ["--output=/tmp/x", "-h", "main..feature", "a b", "x;rm -rf /", ""])
def test_review_refuses_refs_that_are_not_plain(gitrepo, ref):
    _, db = gitrepo
    with pytest.raises(UsageError):
        App(db).api_review({"repo": ["demo"], "base": [ref] if ref else []})


def _wait(app: App, params: dict) -> dict:
    deadline = time.monotonic() + 60
    while True:
        job = app.api_review(params)
        if job["state"] in ("done", "error") or time.monotonic() > deadline:
            return job
        time.sleep(0.2)


def test_review_jobs_follow_commits_not_branch_names(gitrepo):
    root, db = gitrepo
    app = App(db)
    params = {"repo": ["demo"], "base": ["main"], "head": ["feature"]}
    first = _wait(app, params)
    assert first["state"] == "done"
    (root / "auth.py").write_text("def check(token):\n    return token == 'ok'\n")
    _git(root, "add", "-A")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "more")
    second = _wait(app, params)
    assert second["head_sha"] != first["head_sha"]
    assert "auth.py" in second["result"]["changed_files"]


def test_review_refuses_a_third_job_while_two_wait(gitrepo, monkeypatch):
    from phrour_repograph.ui import server as srv

    _, db = gitrepo
    app = App(db)
    gate = threading.Event()
    monkeypatch.setattr(App, "_run_review", lambda self, key, job, root: gate.wait(10))
    app.api_review({"repo": ["demo"], "base": ["main"], "head": ["feature"]})
    # Keys are commit pairs: (main, feature), (feature, main) and (feature, feature) are three jobs.
    app.api_review({"repo": ["demo"], "base": ["feature"], "head": ["main"], "mode": ["direct"]})
    with pytest.raises(srv.BusyError):
        app.api_review({"repo": ["demo"], "base": ["feature"], "head": ["feature"], "mode": ["direct"]})
    # Polling a waiting job is never refused.
    assert app.api_review({"repo": ["demo"], "base": ["main"], "head": ["feature"]})["state"] == "queued"
    gate.set()


def test_git_routes_refuse_head_and_cross_site_requests(gitrepo):
    _, db = gitrepo
    server = build_server(db, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        for path in ("/api/review?repo=demo&base=main&head=feature", "/api/refs?repo=demo"):
            cross = urllib.request.Request(base + path, headers={"Sec-Fetch-Site": "cross-site"})
            try:
                urllib.request.urlopen(cross, timeout=5)
                status = 200
            except urllib.error.HTTPError as exc:
                status = exc.code
            assert status == 403, path
            try:
                urllib.request.urlopen(urllib.request.Request(base + path, method="HEAD"), timeout=5)
                status = 200
            except urllib.error.HTTPError as exc:
                status = exc.code
            assert status == 403, path
        same = urllib.request.Request(base + "/api/refs?repo=demo", headers={"Sec-Fetch-Site": "same-origin"})
        assert json.loads(urllib.request.urlopen(same, timeout=5).read())["current"] == "feature"
    finally:
        server.shutdown()
        server.server_close()


def test_layout_respects_the_ios_safe_areas():
    """In an installed iOS app the page runs under the status bar and the home indicator."""
    css = (Path(__file__).resolve().parents[1] / "src/phrour_repograph/ui/app.css").read_text()
    assert "--sat: env(safe-area-inset-top, 0px)" in css
    assert "--sab: env(safe-area-inset-bottom, 0px)" in css
    phone = css.split("(max-height: 480px) and (orientation: landscape)")[1]
    assert "--top: calc(52px + var(--sat))" in phone
    assert "calc(10px + var(--sar))" in phone and "calc(10px + var(--sal))" in phone
    # The rail is fixed to the real bottom edge and its own height carries the inset.
    assert "inset: auto 0 0 0; height: calc(56px + var(--sab))" in css
    assert "calc(64px + var(--sab))" in css
    # A landscape phone gets the phone layout too, and fields stay at 16 px so iOS does not zoom.
    assert "@media (max-width: 680px), (max-height: 480px)" in css
    assert ".form textarea, .menu select { font-size: 16px; }" in css
    assert "height: 100dvh" in css
    html = (Path(__file__).resolve().parents[1] / "src/phrour_repograph/ui/index.html").read_text()
    assert 'apple-mobile-web-app-capable' in html and "viewport-fit=cover" in html


def test_bad_query_and_missing_fetch_metadata_are_refused(gitrepo):
    _, db = gitrepo
    server = build_server(db, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        fields = "&".join(f"a{i}=1" for i in range(21))
        status, _, body = _get(f"{base}/api/stats?{fields}")
        assert status == 400 and b"too many" in body
        status, _, _ = _get(f"{base}/api/refs?repo=demo")  # urllib sends no Sec-Fetch-Site
        assert status == 403
    finally:
        server.shutdown()
        server.server_close()


def test_advisories_carry_the_exploitgraph_answer(gitrepo, tmp_path):
    """The advisory overlay shows reachability, code evidence and where the finding came from."""
    from phrour_repograph.bridge import import_findings
    from phrour_repograph.graph import Graph

    _, db = gitrepo
    path = tmp_path / "findings.json"
    path.write_text(json.dumps({"findings": [{
        "vuln_id": "GHSA-9wx4-h78v-vm56",
        "package": "requests",
        "ecosystem": "PyPI",
        "installed_version": "2.31.0",
        "classification": "reachable",
        "services": ["web"],
        "summary": "test advisory",
        "code_evidence": {"level": "called-from-endpoint"},
    }]}), encoding="utf-8")
    graph = Graph(db)
    try:
        import_findings(graph, path)
    finally:
        graph.close()

    data = App(db).api_advisories({})
    row = next(r for r in data["advisories"] if r["node"]["name"] == "GHSA-9wx4-h78v-vm56")
    assert any(item["key"] == "dependency:pypi:requests" for item in row["affects"])
    fact = row["facts"]["dependency:pypi:requests"]
    assert fact["classification"] == "reachable"
    assert fact["code_evidence"] == "called-from-endpoint"
    assert fact["installed_version"] == "2.31.0"
    assert fact["services"] == ["web"]
    assert fact["source"] == "exploitgraph"
    assert fact["source_file"] == "findings.json"
