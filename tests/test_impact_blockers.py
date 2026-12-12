"""Blockers, risk and freshness in impact analysis, and the review fail gate on risk.

The feature adds `blockers`, `risk` (level, reason, counts) and `stale_days` to `analyze`
and to `review`. These tests pin the weak-evidence and stale-index rules, the serialised
shape, the `--fail-on` behaviour for a high risk level, and determinism.

Times are fixed: the store is indexed at one stamp, the tests rewrite `indexed_at` with SQL
and pass `now` to `analyze`, so no test depends on the wall clock.
"""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.impact import analyze  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402
from phrour_repograph.model import Edge, Node  # noqa: E402
from phrour_repograph.review import Review, fails, to_markdown  # noqa: E402
from test_impact import AUTH, API, TEST_AUTH, commit, git, identity, write  # noqa: E402

INDEXED_AT = "2026-01-01T00:00:00Z"


def moment(year: int, month: int, day: int) -> datetime:
    return datetime(year, month, day, tzinfo=timezone.utc)


def set_ages(graph: Graph, stamp: str) -> None:
    """Rewrite every file's index time so the age is exactly `now - stamp`."""
    graph.conn.execute("UPDATE files SET indexed_at=?", (stamp,))
    graph.conn.commit()


def settle_edges(graph: Graph) -> None:
    """Mark every edge observed, so a test measures only the evidence it adds itself.

    The standard fixture already has inferred call edges; without this, a freshness test
    would also see the inferred-edge risk rule and could not attribute the level.
    """
    graph.conn.execute("UPDATE edges SET provenance='observed'")
    graph.conn.commit()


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
def graph(tmp_path: Path, repo: Path) -> Graph:
    store = Graph(tmp_path / "graph.db")
    index_repository(store, repo, now=INDEXED_AT)
    yield store
    store.close()


def kinds(impact) -> set[str]:
    return {b["kind"] for b in impact.blockers}


# 1. Index age ----------------------------------------------------------------------------


def test_old_file_is_a_medium_stale_index_blocker(graph: Graph, repo: Path) -> None:
    settle_edges(graph)
    set_ages(graph, "2025-12-01T00:00:00Z")  # 45 days before now
    impact = analyze(graph, identity(repo), ["auth.py"], stale_days=30, now=moment(2026, 1, 15))
    stale = [b for b in impact.blockers if b["kind"] == "stale-index"]
    assert stale, impact.blockers
    assert all(b["severity"] == "medium" for b in stale)
    assert impact.risk["level"] == "medium"
    assert "older than 30" in impact.risk["reason"]
    assert impact.risk["counts"]["stale_files"] >= 1


def test_file_exactly_at_stale_days_counts(graph: Graph, repo: Path) -> None:
    settle_edges(graph)
    set_ages(graph, "2026-01-01T00:00:00Z")
    impact = analyze(graph, identity(repo), ["auth.py"], stale_days=30, now=moment(2026, 1, 31))
    stale = [b for b in impact.blockers if b["kind"] == "stale-index"]
    assert stale, "an age of exactly stale_days must count"
    assert any("indexed 30 day(s) ago" in b["text"] for b in stale), stale
    assert impact.risk["level"] == "medium"


def test_fresh_file_is_not_stale(graph: Graph, repo: Path) -> None:
    settle_edges(graph)
    set_ages(graph, "2026-01-14T00:00:00Z")  # 1 day before now
    impact = analyze(graph, identity(repo), ["auth.py"], stale_days=30, now=moment(2026, 1, 15))
    assert "stale-index" not in kinds(impact)
    assert impact.risk["counts"]["stale_files"] == 0
    assert impact.risk["level"] == "low", impact.risk


# 2. Inferred hops ------------------------------------------------------------------------


def test_inferred_path_to_security_node_is_high_risk(graph: Graph, repo: Path) -> None:
    name = identity(repo)
    rule = Node(kind="rule", key=f"rule:{name}:deny-all", name="deny all", repo=name, path="api.py", line=1)
    graph.upsert_node(rule)
    graph.upsert_edge(
        Edge(src=f"module:{name}:auth", dst=rule.key, kind="detects", provenance="inferred")
    )
    graph.conn.commit()
    impact = analyze(graph, name, ["auth.py"], stale_days=30, now=moment(2026, 1, 2))
    blockers = [b for b in impact.blockers if b["kind"] == "inferred-path"]
    assert blockers, impact.blockers
    assert blockers[0]["severity"] == "high"
    assert blockers[0]["key"] == rule.key
    assert "1 inferred edge(s)" in blockers[0]["text"]
    assert impact.risk["level"] == "high"
    assert impact.risk["counts"]["high"] >= 1


def test_inferred_edge_without_a_security_node_is_medium_only(graph: Graph, repo: Path) -> None:
    name = identity(repo)
    settle_edges(graph)
    graph.upsert_edge(
        Edge(src=f"module:{name}:auth", dst=f"module:{name}:api",
             kind="references", provenance="inferred")
    )
    graph.conn.commit()
    impact = analyze(graph, name, ["auth.py"], stale_days=30, now=moment(2026, 1, 2))
    assert "inferred-path" not in kinds(impact)
    assert impact.blockers == []
    assert impact.risk["level"] == "medium"
    assert impact.risk["counts"]["inferred_edges"] >= 1
    assert "inferred edge(s)" in impact.risk["reason"]


# 3. Serialised shape ---------------------------------------------------------------------


def test_as_dict_carries_blockers_risk_and_stale_days(graph: Graph, repo: Path) -> None:
    impact = analyze(graph, identity(repo), ["auth.py"], stale_days=30, now=moment(2026, 1, 2))
    data = impact.as_dict()
    assert data["blockers"] == impact.blockers
    assert data["risk"] == impact.risk
    assert data["stale_days"] == 30
    assert data["unknowns"] == impact.unknowns
    assert json.loads(json.dumps(data))["risk"] == impact.risk


# 4. Review fail gate ---------------------------------------------------------------------


def _review(level: str) -> Review:
    review = Review(repo="demo", base="main", head="feature", base_sha="0" * 40, head_sha="1" * 40)
    review.risk = {"level": level, "reason": "test", "counts": {}}
    return review


def test_high_risk_fails_fail_on_high() -> None:
    assert fails(_review("high"), "high")
    assert fails(_review("high"), "medium")
    assert not fails(_review("high"), "critical")
    assert not fails(_review("low"), "high")


def test_markdown_prints_the_before_you_merge_section() -> None:
    review = _review("high")
    review.changed_files = ["auth.py"]
    review.blockers = [{"kind": "inferred-path", "severity": "high", "text": "confirm the call"}]
    text = to_markdown(review)
    assert "**Before you merge** (risk: high)" in text
    assert "confirm the call" in text


# 5. Determinism --------------------------------------------------------------------------


def test_two_analyses_agree(graph: Graph, repo: Path) -> None:
    first = analyze(graph, identity(repo), ["auth.py"], stale_days=30, now=moment(2026, 1, 2))
    second = analyze(graph, identity(repo), ["auth.py"], stale_days=30, now=moment(2026, 1, 2))
    assert first.blockers == second.blockers
    assert first.risk == second.risk
    assert first.as_dict() == second.as_dict()
