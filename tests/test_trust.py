"""Trust model tests: operator ignore rules, the origin allowlist, provenance output.

Everything here is offline and tmp_path only. The rules under test are defined in
docs/trust-model.md; each block of tests pins one documented rule.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository, index_workspace, repo_identity  # noqa: E402
from phrour_repograph.trust import (  # noqa: E402
    IgnoreSet,
    TrustConfig,
    TrustConfigError,
    load_toml,
)

COMPOSE = """\
services:
  api:
    image: ghcr.io/acme/api:1
"""

SECRET_FIXTURE = """\
services:
  hidden:
    image: registry.internal/spy:1
"""

AUTH = """\
def login(token):
    return token == "ok"
"""


@pytest.fixture(autouse=True)
def isolated_config(tmp_path: Path, monkeypatch) -> None:
    """No real operator config may leak into these tests."""
    monkeypatch.delenv("PHROUR_REPOGRAPH_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "noconfig"))


def write(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def make_repo(root: Path) -> Path:
    write(root, "docker-compose.yml", COMPOSE)
    write(root, "auth.py", AUTH)
    return root


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


# -- ignore rules: pattern semantics (docs/trust-model.md table) ----------------


@pytest.mark.parametrize(
    ("pattern", "path", "ignored"),
    [
        ("*.min.js", "app/static/bundle.min.js", True),
        ("*.min.js", "app/static/bundle.js", False),
        ("vendor/", "vendor/a/b.yaml", True),
        ("vendor/", "src/vendor/a.yaml", True),
        ("/docs/", "docs/a.md", True),
        ("/docs/", "src/docs/a.md", False),
        ("a/b.yaml", "a/b.yaml", True),
        ("a/b.yaml", "x/a/b.yaml", False),
        ("gen/**", "gen/x/y.ts", True),
        ("gen/**", "src/gen/x.ts", False),
        ("**/snapshots", "x/y/snapshots/a.png", True),
        ("**/snapshots", "snapshots/a.png", True),
        ("a/**/b.yaml", "a/b.yaml", True),
        ("a/**/b.yaml", "a/q/r/b.yaml", True),
    ],
)
def test_pattern_table(pattern: str, path: str, ignored: bool) -> None:
    assert IgnoreSet([pattern]).matches(path) is ignored


def test_last_match_wins_with_negation() -> None:
    ignore = IgnoreSet(["vendor/", "!vendor/keep.yaml"])
    assert ignore.matches("vendor/a.yaml")
    assert not ignore.matches("vendor/keep.yaml")
    # a negation anywhere disables subtree pruning, so the walk can see the kept file
    assert not ignore.prunes("vendor")


@pytest.mark.parametrize("bad", ["", "!", "a//b", "a*/**b", "a b", "bad\x1b[31mx"])
def test_bad_ignore_patterns_fail_closed(bad: str) -> None:
    with pytest.raises(TrustConfigError):
        IgnoreSet([bad])


# -- ignore rules: indexing behaviour -------------------------------------------


def test_ignored_files_are_never_read(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    write(repo, "fixtures/docker-compose.yml", SECRET_FIXTURE)
    graph = Graph(tmp_path / "g.db")
    summary = index_repository(graph, repo, trust=TrustConfig(ignore=["fixtures/"]))
    rows = graph.query(kind="service")
    assert [row["name"] for row in rows] == ["api"]
    # the directory is pruned whole: counted as a directory, its files are never read
    assert summary.skipped_ignore_dirs == 1
    assert summary.skipped_ignore == 0
    assert summary.files == 2
    graph.close()


def test_ignored_directory_is_pruned(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    for depth in range(200):
        write(repo, f"deep/a/b/c/d/e/f/g/h/i/j/file{depth}.py", "x = 1\n")
    graph = Graph(tmp_path / "g.db")
    summary = index_repository(graph, repo, trust=TrustConfig(ignore=["deep/"]))
    assert summary.files == 2
    assert summary.skipped_ignore_dirs == 1
    graph.close()


def test_unicode_normalisation_cannot_dodge_a_rule(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    nfc_dir = unicodedata.normalize("NFC", "café")
    nfd_name = unicodedata.normalize("NFD", "café")
    if nfc_dir == nfd_name:
        pytest.skip("this filesystem folds normalisation forms")
    write(repo, f"{nfd_name}/docker-compose.yml", SECRET_FIXTURE)
    graph = Graph(tmp_path / "g.db")
    summary = index_repository(graph, repo, trust=TrustConfig(ignore=[f"{nfc_dir}/"]))
    names = [row["name"] for row in graph.query(kind="service")]
    assert names == ["api"], "an NFD directory name must not smuggle a manifest past an NFC rule"
    assert summary.skipped_ignore_dirs == 1
    graph.close()


def test_reindex_with_a_new_rule_deletes_what_it_now_ignores(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, repo)
    assert any(row["name"] == "api" for row in graph.query(kind="service"))
    summary = index_repository(graph, repo, trust=TrustConfig(ignore=["docker-compose.yml"]))
    assert not any(row["name"] == "api" for row in graph.query(kind="service"))
    assert summary.skipped_ignore == 1
    graph.close()


def test_workspace_children_obey_the_same_rules(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    make_repo(root)
    git(root, "init")
    child = root / "child"
    make_repo(child)
    git(child, "init")
    graph = Graph(tmp_path / "g.db")
    summaries = index_workspace(graph, root, trust=TrustConfig(ignore=["fixtures/"]))
    assert len(summaries) == 2
    write(root, "fixtures/docker-compose.yml", SECRET_FIXTURE)
    write(child, "fixtures/docker-compose.yml", SECRET_FIXTURE)
    summaries = index_workspace(graph, root, trust=TrustConfig(ignore=["fixtures/"]))
    assert all(data["skipped_ignore_dirs"] == 1 for data in summaries)
    graph.close()


# -- the origin allowlist --------------------------------------------------------


def init_origin(repo: Path, url: str) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init")
    git(repo, "config", "user.email", "t@example.invalid")
    git(repo, "config", "user.name", "T")
    write(repo, "a.py", "x = 1\n")
    git(repo, "add", "a.py")
    git(repo, "commit", "-m", "init")
    git(repo, "remote", "add", "origin", url)


def test_allowlist_gates_the_origin_identity(tmp_path: Path) -> None:
    repo = tmp_path / "thing"
    init_origin(repo, "https://github.com/acme/thing.git")
    allowed = TrustConfig(allowed_origins=["github.com/acme/*"])
    assert repo_identity(repo, origin_filter=allowed.origin_allowed) == "github.com/acme/thing"
    blocked = TrustConfig(allowed_origins=["gitlab.com/other/*"])
    gated = repo_identity(repo, origin_filter=blocked.origin_allowed)
    assert gated != "github.com/acme/thing"
    assert gated.startswith("thing-")  # name + path hash, as for remote-less checkouts
    assert gated == repo_identity(repo, trust_origin=False)


def test_index_repository_applies_the_allowlist(tmp_path: Path) -> None:
    repo = tmp_path / "thing"
    init_origin(repo, "https://gitlab.example.com/team/thing.git")
    graph = Graph(tmp_path / "g.db")
    summary = index_repository(graph, repo, trust=TrustConfig(allowed_origins=["evil.example/*"]))
    assert summary.repo == repo_identity(repo, trust_origin=False)
    assert "gitlab.example.com" not in summary.repo
    graph.close()


@pytest.mark.parametrize(
    "bad", ["ev@il.com/x", "github.com/**", "bad pattern/*", "github.com/*/*"]
)
def test_bad_allowlist_entries_fail_closed(bad: str) -> None:
    with pytest.raises(TrustConfigError):
        TrustConfig(allowed_origins=[bad]).validate()


# -- config files ----------------------------------------------------------------


def test_trust_file_layers_over_operator_config(tmp_path: Path, monkeypatch) -> None:
    op = tmp_path / "op.toml"
    op.write_text('[ignore]\npaths = ["a/"]\n', encoding="utf-8")
    extra = tmp_path / "extra.toml"
    extra.write_text('[ignore]\npaths = ["b/"]\n[trust]\nallowed_origins = ["github.com/o/r"]\n', encoding="utf-8")
    monkeypatch.setenv("PHROUR_REPOGRAPH_CONFIG", str(op))
    code = main(
        [
            "--db",
            str(tmp_path / "g.db"),
            "index",
            "--trust-file",
            str(extra),
            "--ignore",
            "c/",
            str(make_repo(tmp_path / "repo")),
        ]
    )
    assert code == 0
    from phrour_repograph.trust import load_operator_config, merge

    merged = merge(load_operator_config(), load_toml(extra), ["c/"])
    assert merged.ignore == ["a/", "b/", "c/"]
    assert merged.allowed_origins == ["github.com/o/r"]


def test_broken_trust_file_is_a_clear_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("[trustx]\nx = 1\n", encoding="utf-8")
    code = main(
        ["--db", str(tmp_path / "g.db"), "index", "--trust-file", str(bad), str(tmp_path)]
    )
    assert code == 2


def test_broken_pattern_in_config_is_a_clear_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text('[ignore]\npaths = ["a b"]\n', encoding="utf-8")
    code = main(
        ["--db", str(tmp_path / "g.db"), "index", "--trust-file", str(bad), str(tmp_path)]
    )
    assert code == 2


# -- staleness obeys the same canonical keys as indexing -------------------------


def test_stale_paths_content_verifies_non_nfc_names(tmp_path: Path) -> None:
    from phrour_repograph.cli import _stale_paths

    nfc = unicodedata.normalize("NFC", "café")
    nfd = unicodedata.normalize("NFD", "café")
    if nfc == nfd:
        pytest.skip("this filesystem folds normalisation forms")
    repo = tmp_path / "repo"
    write(repo, "a.py", "x = 1\n")
    write(repo, f"{nfd}/b.py", "y = 2\n")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, repo)
    name = repo_identity(repo)
    assert _stale_paths(graph, repo, name) == [], "a clean tree with an NFD name must not look stale"
    (repo / nfd / "b.py").write_text("y = 999\n", encoding="utf-8")
    stale = _stale_paths(graph, repo, name)
    assert len(stale) == 1, "a modified NFD-named file must be caught, not skipped by the lookup"
    graph.close()


# -- the MCP server obeys the allowlist -----------------------------------------


def test_mcp_analysis_resolves_the_indexed_identity(tmp_path: Path) -> None:
    from phrour_repograph import mcp

    repo = tmp_path / "thing"
    init_origin(repo, "https://github.com/acme/thing.git")
    blocked = TrustConfig(allowed_origins=["gitlab.example/*"])
    graph = Graph(tmp_path / "g.db")
    summary = index_repository(graph, repo, trust=blocked)
    graph.close()
    store = Graph.open_readonly(tmp_path / "g.db")
    try:
        wrong = mcp.analyze_change(store, str(repo.resolve()), None, ["a.py"])
        assert wrong["repo"] == "github.com/acme/thing"  # ungated: a key nobody indexed
        assert wrong["changed_nodes"] == []
        right = mcp.analyze_change(
            store, str(repo.resolve()), None, ["a.py"], origin_filter=blocked.origin_allowed
        )
        assert right["repo"] == summary.repo
        assert right["changed_nodes"], "the indexed checkout must answer, not silently be empty"
    finally:
        store.close()


# -- provenance ------------------------------------------------------------------


def test_provenance_shows_file_and_edges(tmp_path: Path, capsys) -> None:
    repo = make_repo(tmp_path / "repo")
    db = str(tmp_path / "g.db")
    assert main(["--db", db, "index", str(repo)]) == 0
    capsys.readouterr()  # drop the index report so the JSON below decodes
    key = "service:repo:api"
    code = main(["--db", db, "provenance", key, "--json"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["node"]["kind"] == "service"
    assert data["file"] is not None and len(data["file"]["sha256"]) == 64
    assert data["file"]["indexer"] == "infra"
    assert any(
        edge["kind"] == "defines" and edge["path"] == "docker-compose.yml"
        for edge in data["edges_in"]
    )
    assert data["run"]["tool_version"]
    code = main(["--db", db, "provenance", "nope"])
    assert code == 2
    assert "unknown node key" in capsys.readouterr().err


def test_provenance_output_cannot_forge_the_terminal(tmp_path: Path, capsys) -> None:
    # a crafted database, not a crafted file name: every store column must pass
    # printable() on the way out, because an exported store is untrusted input
    import sqlite3

    repo = tmp_path / "repo"
    write(repo, "docker-compose.yml", COMPOSE)
    db = str(tmp_path / "g.db")
    assert main(["--db", db, "index", str(repo)]) == 0
    capsys.readouterr()
    raw = sqlite3.connect(db)
    raw.execute("UPDATE meta SET value = ? WHERE key = 'tool_version'", ("0.0.0\x1b[31mFORGED\r",))
    raw.execute("UPDATE files SET sha256 = ?, indexed_at = ?", ("ab" * 31 + "\x1bef", "2026-01-01T00:00:00Z\r\x1b[0m"))
    raw.execute("UPDATE edges SET provenance = ? WHERE kind = 'defines'", ("observed\x1b[31m",))
    # a JSON-escaped ESC: valid JSON, hostile once decoded. The next row writes attrs
    # that are not JSON at all: reads must mark it, never traceback.
    raw.execute("UPDATE edges SET attrs = ? WHERE kind = 'defines'", (r'{"recipe": "R\u001b[31m"}',))
    raw.execute("UPDATE edges SET attrs = ? WHERE kind = 'contains'", ("not json{{",))
    raw.commit()
    raw.close()
    code = main(["--db", db, "provenance", "service:repo:api"])
    assert code == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out
    assert "\\x1b" in out
    code = main(["--db", db, "provenance", "file:repo:docker-compose.yml", "--json"])
    assert code == 0


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot create a file named with ESC")
def test_provenance_escapes_adversarial_file_names(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    write(repo, "docker-compose.yml", COMPOSE)
    weird = "x\x1b[31m.py"
    write(repo, weird, "def f():\n    return 1\n")
    db = str(tmp_path / "g.db")
    assert main(["--db", db, "index", str(repo)]) == 0
    code = main(["--db", db, "provenance", f"file:repo:{weird}"])
    assert code == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\\x1b" in out
