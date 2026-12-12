"""CLI tests: JSON output, exit codes and the record option. Offline, tmp_path only."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import repo_identity as _repo_identity  # noqa: E402
from phrour_repograph.model import Edge, Node  # noqa: E402

AUTH = """\
def login(token):
    return token == "ok"
"""

API = """\
import auth


def handle(request):
    return auth.login(request)
"""

TEST_AUTH = """\
import auth


def test_login():
    assert auth.login("ok")
"""


def write(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def commit(root: Path, message: str) -> None:
    git(root, "add", "-A")
    git(
        root,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        message,
    )


def identity(root: Path) -> str:
    return _repo_identity(root)


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    root = tmp_path / "demo"
    root.mkdir()
    write(root, "auth.py", AUTH)
    write(root, "api.py", API)
    write(root, "tests/test_auth.py", TEST_AUTH)
    git(root, "init", "-q")
    commit(root, "initial")
    return root


@pytest.fixture()
def db(tmp_path: Path) -> str:
    return str(tmp_path / "graph.db")


def run_json(capsys, argv: list[str]) -> tuple[int, dict | list]:
    code = main(argv)
    out = capsys.readouterr().out
    return code, json.loads(out)


def test_init_creates_the_database(tmp_path: Path, capsys) -> None:
    db = str(tmp_path / "nested" / "graph.db")
    code, data = run_json(capsys, ["--db", db, "init", "--json"])
    assert code == 0
    assert Path(db).is_file()
    assert data["created"] is True


def test_index_json_reports_counts(db: str, repo: Path, capsys) -> None:
    code, data = run_json(capsys, ["--db", db, "index", str(repo), "--json"])
    assert code == 0
    assert data["repo"] == identity(repo)
    assert data["indexed"] >= 3
    assert data["nodes"] > 0


def test_stats_json_after_index(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code, data = run_json(capsys, ["--db", db, "stats", "--json"])
    assert code == 0
    assert data["files"] >= 3
    assert "function" in data["nodes"]


def test_query_json_returns_a_module(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code, data = run_json(
        capsys, ["--db", db, "query", "--repo", identity(repo), "--kind", "module", "--json"]
    )
    assert code == 0
    assert any(node["name"] == "auth" for node in data)


def test_impact_files_json_reaches_the_api_module(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code, data = run_json(capsys, ["--db", db, "impact", str(repo), "--files", "auth.py", "--json"])
    assert data["stale_index"] is False
    assert code == 0
    affected = {item["key"] for item in data["impact"]["affected"]}
    assert f"module:{identity(repo)}:api" in affected
    tests = [item["name"] for item in data["impact"]["tests"]]
    assert tests == ["test_login"]


def test_impact_since_uses_git_diff(db: str, repo: Path, capsys) -> None:
    write(repo, "auth.py", AUTH + "\n\ndef logout(token):\n    return token\n")
    commit(repo, "change auth")
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code, data = run_json(
        capsys, ["--db", db, "impact", str(repo), "--since", "HEAD~1", "--json"]
    )
    assert code == 0
    assert data["impact"]["changed_files"] == ["auth.py"]


def test_impact_without_a_source_is_a_usage_error(db: str, repo: Path, capsys) -> None:
    code = main(["--db", db, "impact", str(repo)])
    assert code == 2
    assert "--since" in capsys.readouterr().err


def test_impact_exits_one_when_a_security_node_is_affected(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    graph = Graph(db)
    graph.upsert_node(
        Node(
            kind="vulnerability",
            key=f"vuln:{identity(repo)}:auth-bypass",
            name="auth bypass",
            repo=identity(repo),
            path="api.py",
        )
    )
    graph.upsert_edge(
        Edge(src=f"module:{identity(repo)}:api", dst=f"vuln:{identity(repo)}:auth-bypass", kind="affects")
    )
    graph.conn.commit()
    graph.close()
    code = main(["--db", db, "impact", str(repo), "--files", "auth.py", "--json"])
    assert code == 1
    capsys.readouterr()


def test_impact_record_is_written_and_parses(db: str, repo: Path, tmp_path: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    target = tmp_path / "records" / "impact.sef.json"
    code, data = run_json(
        capsys,
        ["--db", db, "impact", str(repo), "--files", "auth.py", "--record", str(target), "--json"],
    )
    assert code == 0
    assert target.is_file()
    record = json.loads(target.read_text(encoding="utf-8"))
    assert record["schema_version"] == "1.0"
    assert record["subject"]["type"] == "dataset"
    assert record["subject"]["name"].endswith("@working-tree")
    assert record["findings"]
    assert data["record"]["record_id"] == record["record_id"]


def test_select_tests_json(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code, data = run_json(
        capsys, ["--db", db, "select-tests", str(repo), "--files", "auth.py", "--json"]
    )
    assert code == 0
    assert [item["name"] for item in data["tests"]] == ["test_login"]
    assert data["stale_index"] is False


def test_select_tests_without_input_is_a_usage_error(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code = main(["--db", db, "select-tests", str(repo)])
    assert code == 2
    assert "no changed keys" in capsys.readouterr().err


def test_lens_reports_security_nodes(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code = main(["--db", db, "lens", "--json"])
    assert code == 1
    capsys.readouterr()
    graph = Graph(db)
    graph.upsert_node(
        Node(kind="rule", key="rule:demo:one", name="rule one", repo=identity(repo))
    )
    graph.conn.commit()
    graph.close()
    code, data = run_json(capsys, ["--db", db, "lens", "--json"])
    assert code == 0
    assert [item["kind"] for item in data] == ["rule"]


def test_export_json_contains_nodes_and_edges(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code, data = run_json(capsys, ["--db", db, "export", "--json"])
    assert code == 0
    assert data["nodes"]
    assert data["edges"]


def test_trace_unknown_key_is_a_usage_error(db: str, repo: Path, capsys) -> None:
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code = main(["--db", db, "trace", "symbol:missing:nope"])
    assert code == 2
    assert "unknown node key" in capsys.readouterr().err


def test_version_flag_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "phrour-repograph" in capsys.readouterr().out



def test_impact_accepts_an_absolute_path_inside_the_repo(db: str, repo: Path, capsys) -> None:
    """Windows users paste full paths; node keys are repo-relative with forward slashes."""
    main(["--db", db, "index", str(repo)])
    capsys.readouterr()
    code, data = run_json(capsys, ["--db", db, "impact", str(repo), "--files",
                                   str(repo / "auth.py"), "--json"])
    assert code == 0
    affected = {item["key"] for item in data["impact"]["affected"]}
    assert f"module:{identity(repo)}:api" in affected


def test_default_db_is_the_per_user_store(tmp_path, monkeypatch, capsys):
    """Every command, not only `up`, must default to the per-user store."""
    from phrour_repograph.up import default_store

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert main(["doctor"]) == 2
    out, err = capsys.readouterr()
    assert str(default_store()) in out + err
