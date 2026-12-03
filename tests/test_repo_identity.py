"""Repository identity (0.2.0 milestone 5).

The default repo key is the normalized origin slug (`github.com/org/repo`); a git
checkout without a remote gets directory name plus a path hash; `--repo` overrides
both. Pins: ssh and https origins name one repo, credentials never reach a key, two
different projects sharing a directory name never merge, and the fallback is stable
for one path and distinct across paths.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import _normalize_origin, index_repository, repo_identity  # noqa: E402

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

CODE = "def fn():\n    return 1\n"


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True)


def make_repo(root: Path, origin: str | None = None) -> Path:
    root.mkdir(parents=True)
    (root / "mod.py").write_text(CODE, encoding="utf-8")
    git(root, "init", "-q")
    if origin:
        git(root, "remote", "add", "origin", origin)
    return root


def test_origin_forms_agree_and_lose_credentials() -> None:
    forms = [
        "https://github.com/org/repo.git",
        "git@github.com:org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "https://user:s3cret@github.com/org/repo.git",
        "https://github.com/org/repo",
    ]
    slugs = {_normalize_origin(form) for form in forms}
    assert slugs == {"github.com/org/repo"}
    assert all("s3cret" not in slug and "user" not in slug for slug in slugs)


def test_unparseable_remotes_name_nothing() -> None:
    assert _normalize_origin("file:///srv/repo.git") is None
    assert _normalize_origin("git@localhost:org/repo.git") is None  # host without a dot
    assert _normalize_origin("garbage") is None


@needs_git
def test_two_checkouts_of_one_origin_share_keys(tmp_path: Path) -> None:
    a = make_repo(tmp_path / "checkout-a", "https://github.com/org/api.git")
    b = make_repo(tmp_path / "copy-of-a", "git@github.com:org/api.git")
    graph = Graph(tmp_path / "g.db")
    first = index_repository(graph, a)
    second = index_repository(graph, b)
    assert first.repo == second.repo == "github.com/org/api"
    assert first.files == second.files
    graph.close()


@needs_git
def test_same_directory_name_different_origins_stay_distinct(tmp_path: Path) -> None:
    """The acceptance case: two projects named alike must not fold together."""
    one = make_repo(tmp_path / "one" / "api", "https://github.com/org-one/api.git")
    two = make_repo(tmp_path / "two" / "api", "https://gitlab.com/org-two/api.git")
    graph = Graph(tmp_path / "g.db")
    names = {index_repository(graph, one).repo, index_repository(graph, two).repo}
    assert names == {"github.com/org-one/api", "gitlab.com/org-two/api"}
    graph.close()


@needs_git
def test_remoteless_checkout_falls_back_to_name_and_hash(tmp_path: Path) -> None:
    one = make_repo(tmp_path / "a" / "project")
    two = make_repo(tmp_path / "b" / "project")
    assert repo_identity(one) == f"project-{_h(one)}"
    assert repo_identity(one) == repo_identity(one.resolve()), "stable across runs"
    assert repo_identity(one) != repo_identity(two), "distinct paths never collide"


@needs_git
def test_repo_flag_overrides_identity(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "src", "https://github.com/org/api.git")
    graph = Graph(tmp_path / "g.db")
    assert index_repository(graph, repo, repo="manual-name").repo == "manual-name"
    graph.close()


def test_plain_directory_keeps_its_name(tmp_path: Path) -> None:
    folder = tmp_path / "scratch"
    folder.mkdir()
    assert repo_identity(folder) == "scratch"


def _h(root: Path) -> str:
    import hashlib

    return hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest()[:8]
