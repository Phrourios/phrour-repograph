"""Tests for the MCP stdio server.

Most tests call `handle` directly. One test spawns the server as a process to prove the
newline-delimited framing works across a real pipe.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph import __version__  # noqa: E402
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.mcp import handle, main  # noqa: E402
from phrour_repograph.model import Edge, Node  # noqa: E402


@pytest.fixture()
def demo(tmp_path):
    """A small indexed repo: one module, one caller module, one test."""
    root = tmp_path / "demo"
    (root / "pkg").mkdir(parents=True)
    (root / "tests").mkdir()
    db = tmp_path / "graph.db"
    graph = Graph(db)

    repo = "demo"
    nodes = [
        Node("repository", f"repo:{repo}", repo, repo=repo, attrs={"root": str(root)}),
        Node("file", f"file:{repo}:pkg/core.py", "core.py", repo=repo, path="pkg/core.py"),
        Node("file", f"file:{repo}:pkg/api.py", "api.py", repo=repo, path="pkg/api.py"),
        Node("file", f"file:{repo}:tests/test_api.py", "test_api.py", repo=repo, path="tests/test_api.py"),
        Node("module", f"module:{repo}:pkg.core", "pkg.core", repo=repo, path="pkg/core.py", line=1),
        Node("module", f"module:{repo}:pkg.api", "pkg.api", repo=repo, path="pkg/api.py", line=1),
        Node("function", f"symbol:{repo}:pkg/core.py#parse", "parse", repo=repo, path="pkg/core.py", line=3),
        Node("test", f"symbol:{repo}:tests/test_api.py#test_parse", "test_parse", repo=repo, path="tests/test_api.py", line=2),
    ]
    edges = [
        Edge(f"repo:{repo}", f"file:{repo}:pkg/core.py", "contains", path="pkg/core.py"),
        Edge(f"file:{repo}:pkg/core.py", f"module:{repo}:pkg.core", "defines", path="pkg/core.py"),
        Edge(f"module:{repo}:pkg.core", f"symbol:{repo}:pkg/core.py#parse", "defines", path="pkg/core.py"),
        Edge(f"module:{repo}:pkg.api", f"module:{repo}:pkg.core", "imports", path="pkg/api.py"),
        Edge(f"symbol:{repo}:tests/test_api.py#test_parse", f"module:{repo}:pkg.core", "tests", path="tests/test_api.py"),
    ]
    for node in nodes:
        graph.upsert_node(node)
    for edge in edges:
        graph.upsert_edge(edge)
    graph.conn.commit()
    yield graph, root
    graph.close()


def call(graph, method, params=None, message_id=1):
    request = {"jsonrpc": "2.0", "id": message_id, "method": method}
    if params is not None:
        request["params"] = params
    return handle(request, graph)


def test_initialize_handshake(demo):
    graph, _ = demo
    reply = call(graph, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t"}})
    result = reply["result"]
    assert result["protocolVersion"] == "2025-11-25"
    assert result["serverInfo"] == {"name": "phrour-repograph", "version": __version__}
    assert "tools" in result["capabilities"]


def test_initialize_rejects_dropped_revisions(demo):
    # D-062 (2026-12-02): 2024-11-05, 2025-03-26 and 2025-06-18 are no longer served.
    graph, _ = demo
    reply = call(graph, "initialize", {"protocolVersion": "2025-06-18"})
    assert reply["error"]["code"] == -32602
    assert "2025-11-25" in reply["error"]["data"]["supported"]


def test_initialize_rejects_an_unknown_version(demo):
    graph, _ = demo
    reply = call(graph, "initialize", {"protocolVersion": "1999-01-01"})
    assert reply["error"]["code"] == -32602
    assert "2025-11-25" in reply["error"]["data"]["supported"]


def test_initialized_notification_has_no_reply(demo):
    graph, _ = demo
    assert handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, graph) is None


def test_tools_list(demo):
    graph, _ = demo
    tools = call(graph, "tools/list")["result"]["tools"]
    names = sorted(tool["name"] for tool in tools)
    assert names == ["analyze_change", "get_node", "query_graph", "select_tests", "trace_dependencies"]
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
        assert tool["description"]


def test_unknown_method_is_minus_32601(demo):
    graph, _ = demo
    reply = call(graph, "does/not/exist")
    assert reply["error"]["code"] == -32601


def test_ping(demo):
    graph, _ = demo
    assert call(graph, "ping")["result"] == {}


def test_query_and_get_node_return_json_text(demo):
    graph, _ = demo
    reply = call(graph, "tools/call", {"name": "query_graph", "arguments": {"kind": "test"}})
    assert reply["result"]["isError"] is False
    assert reply["result"]["content"][0]["type"] == "text"
    payload = json.loads(reply["result"]["content"][0]["text"])
    assert [node["name"] for node in payload["nodes"]] == ["test_parse"]

    found = call(graph, "tools/call", {"name": "get_node", "arguments": {"key": "module:demo:pkg.core"}})
    node = json.loads(found["result"]["content"][0]["text"])["node"]
    assert node["name"] == "pkg.core"

    missing = call(graph, "tools/call", {"name": "get_node", "arguments": {"key": "nope"}})
    assert json.loads(missing["result"]["content"][0]["text"])["node"] is None


def test_trace_dependencies_follows_incoming_edges(demo):
    graph, _ = demo
    reply = call(
        graph,
        "tools/call",
        {"name": "trace_dependencies", "arguments": {"key": "module:demo:pkg.core", "depth": 2, "direction": "in"}},
    )
    payload = json.loads(reply["result"]["content"][0]["text"])
    reached = {row["node"]["key"] for row in payload["nodes"]}
    assert "module:demo:pkg.api" in reached
    assert "symbol:demo:tests/test_api.py#test_parse" in reached


def test_analyze_change_maps_files_and_dependents(demo):
    graph, root = demo
    reply = call(
        graph,
        "tools/call",
        {
            "name": "analyze_change",
            "arguments": {"root": str(root), "files": ["pkg/core.py", "gone.py"]},
        },
    )
    payload = json.loads(reply["result"]["content"][0]["text"])
    assert payload["changed_files"] == ["gone.py", "pkg/core.py"]
    assert any("gone.py" in note for note in payload["unknowns"])
    impacted = {row["key"] for row in payload["impacted"]}
    assert "module:demo:pkg.api" in impacted


def test_select_tests_returns_covering_tests(demo):
    graph, root = demo
    reply = call(
        graph,
        "tools/call",
        {"name": "select_tests", "arguments": {"root": str(root), "files": ["pkg/core.py"]}},
    )
    payload = json.loads(reply["result"]["content"][0]["text"])
    assert payload["files"] == ["tests/test_api.py"]
    assert payload["tests"][0]["name"] == "test_parse"


def test_select_tests_is_error_without_root(demo):
    graph, _ = demo
    reply = call(graph, "tools/call", {"name": "select_tests", "arguments": {}})
    assert reply["result"]["isError"] is True


def test_subprocess_handshake(tmp_path):
    db = tmp_path / "sub.db"
    graph = Graph(db)
    graph.upsert_node(Node("module", "module:x:y", "y", repo="x"))
    graph.conn.commit()
    graph.close()

    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_node", "arguments": {"key": "module:x:y"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "bogus"},
    ]
    script = (
        "import sys\n"
        "from phrour_repograph.mcp import main\n"
        "raise SystemExit(main(sys.argv[1:]))\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, "-c", script, "--db", str(db)],
        input="".join(json.dumps(message) + "\n" for message in messages),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(replies) == 4  # the notification got no reply
    assert replies[0]["result"]["serverInfo"]["name"] == "phrour-repograph"
    assert len(replies[1]["result"]["tools"]) == 5
    assert json.loads(replies[2]["result"]["content"][0]["text"])["node"]["name"] == "y"
    assert replies[3]["error"]["code"] == -32601
