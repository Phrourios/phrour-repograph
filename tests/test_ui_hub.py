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
