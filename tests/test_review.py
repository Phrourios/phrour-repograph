"""review: a change set's effect on the graph, from two commits, for a pull request."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.review import parse_range, run_review, to_markdown  # noqa: E402
from test_history import ADMIN, APP  # noqa: E402

TEST = "import auth\n\n\ndef test_check():\n    assert auth.check('ok')\n"


def _git(root: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "HOME": str(root), "PATH": "/usr/bin:/bin"}
    out = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=env, check=True)
    return out.stdout.strip()


@pytest.fixture(autouse=True)
def _private_cache(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg-cache"))


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP)
    (root / "auth.py").write_text("def check(token):\n    return token == 'ok'\n")
    (root / "test_auth.py").write_text(TEST)
    (root / "requirements.txt").write_text("flask==3.0\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    _git(root, "checkout", "-q", "-b", "feature")
    with (root / "app.py").open("a") as handle:
        handle.write(ADMIN)
    (root / "auth.py").write_text("def check(token):\n    return token in ('ok', 'admin')\n")
    with (root / "requirements.txt").open("a") as handle:
        handle.write("pyyaml==6\n")
    _git(root, "commit", "-qam", "admin login")
    return root


def test_parse_range():
    assert parse_range("main..feature") == ("main", "feature")
    assert parse_range("main...feature") == ("main...", "feature")
    assert parse_range("main") == ("main", "HEAD")
    assert parse_range("origin/HEAD...") == ("origin/HEAD...", "HEAD")


def test_review_ranks_the_new_endpoint_and_reach(repo: Path):
    before = _git(repo, "status", "--porcelain")
    result = run_review(repo, "main...", "feature", repo="demo")
    types = {e["type"]: e["severity"] for e in result.events}
    assert types.get("endpoint.added") == "high"
    assert types.get("reach.new") == "high"
    assert types.get("dependency.added") == "medium"
    assert result.worst == "high"
    assert set(result.changed_files) == {"app.py", "auth.py", "requirements.txt"}
    assert any(t.get("path") == "test_auth.py" for t in result.tests)
    assert any(n["kind"] == "endpoint" for n in result.security)
    # The work tree and the index are untouched.
    assert _git(repo, "status", "--porcelain") == before
    assert _git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "feature"


def test_markdown_is_safe_and_actionable(repo: Path):
    text = to_markdown(run_review(repo, "main...", "feature", repo="demo"))
    assert "**HIGH**: needs a security look" in text
    assert "| HIGH | New endpoint" in text
    assert "pytest test_auth.py" in text
    assert "\\_" not in text.split("```")[1]  # no escape noise inside the command


def test_same_commit_is_an_empty_review(repo: Path):
    result = run_review(repo, "feature", "feature", repo="demo")
    assert result.events == [] and result.changed_files == []
    assert "No change between" in to_markdown(result)


def test_cli_json_fail_on_and_output(repo: Path, tmp_path: Path, capsys):
    out = tmp_path / "review.md"
    code = main(["review", "main...feature", "--path", str(repo), "--repo", "demo",
                 "--json", "--fail-on", "high", "--output", str(out)])
    assert code == 3
    doc = json.loads(capsys.readouterr().out)
    assert doc["worst"] == "high" and doc["base_sha"] != doc["head_sha"]
    assert out.read_text().startswith("### PhrourRepograph review: demo")
    assert main(["review", "main...feature", "--path", str(repo), "--repo", "demo", "--fail-on", "critical"]) == 0


def test_cli_refuses_a_bad_ref(repo: Path, capsys):
    assert main(["review", "nope..feature", "--path", str(repo)]) == 2
    assert "nope" in capsys.readouterr().err


def test_hostile_names_cannot_inject_markdown(tmp_path: Path):
    root = tmp_path / "evil"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    (root / "app.py").write_text(APP.replace('"/health"', '"/x</details><img src=x>[a](http://e)"'))
    (root / "requirements.txt").write_text("flask==3.0\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "evil")
    text = to_markdown(run_review(root, "HEAD~1", "HEAD", repo="evil"))
    import re

    # Code spans show their text literally (CommonMark); everything outside one must be escaped.
    # A name cannot close its span early: backticks in names become quotes.
    prose = re.sub(r"`[^`\n]*`", "", text)
    assert not re.search(r"(?<!\\)<img", prose)
    assert prose.count("</details>") == prose.count("<details>")
    assert not re.search(r"(?<!\\)\]\(http", prose)
    assert "`GET /x</details><img src=x>[a](http://e)`" in text


def test_absolute_and_escaping_links_are_skipped(repo: Path):
    (repo / "abs.link").symlink_to("/etc/passwd")
    (repo / "up.link").symlink_to("../../outside")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "links")
    result = run_review(repo, "main...", "feature", repo="demo")
    assert result.worst == "high"


def test_incremental_head_and_cached_base_equal_a_full_review(repo: Path, tmp_path: Path):
    full = run_review(repo, "main...", "feature", repo="demo", full=True).to_dict()
    cache = tmp_path / "cache"
    first = run_review(repo, "main...", "feature", repo="demo", cache=cache)
    second = run_review(repo, "main...", "feature", repo="demo", cache=cache)
    assert not first.cached and second.cached
    assert len(list(cache.glob("base-*.db"))) == 1
    for doc in (first.to_dict(), second.to_dict()):
        for field in ("events", "counts", "affected", "tests", "security", "unknowns"):
            assert doc[field] == full[field], field
