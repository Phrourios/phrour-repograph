"""MCP 2026-07-28: stateless per-request metadata, server/discover, dual-era."""

from __future__ import annotations

import json

import pytest

from phrour_repograph.graph import Graph
from phrour_repograph.mcp import (
    ERR_UNSUPPORTED_VERSION,
    META_SERVER_INFO_KEY,
    MODERN_VERSION,
    SUPPORTED_PROTOCOLS,
    handle,
)
from phrour_repograph.model import Node

MODERN_META = {
    "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
    "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


@pytest.fixture()
def graph(tmp_path):
    graph = Graph(tmp_path / "g.db")
    graph.upsert_node(Node("service", "service:demo:api", "api", repo="demo"))
    graph.conn.commit()
    yield graph
    graph.close()


def request(graph, method, params=None, msg_id=1):
    return handle({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": dict(params or {})}, graph)


def modern_request(graph, method, params=None, msg_id=1, meta=None):
    params = dict(params or {})
    params["_meta"] = dict(MODERN_META if meta is None else meta)
    return request(graph, method, params, msg_id)


def test_discover_advertises_versions_and_identity(graph):
    result = modern_request(graph, "server/discover", meta={})["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"] == SUPPORTED_PROTOCOLS
    assert "tools" in result["capabilities"]
    assert result["_meta"][META_SERVER_INFO_KEY]["name"] == "phrour-repograph"
    assert result["ttlMs"] > 0
    assert result["cacheScope"] == "private"
    assert "instructions" in result


def test_discover_works_without_metadata(graph):
    # server/discover is also the stdio backward-compatibility probe: bare params allowed.
    result = request(graph, "server/discover")["result"]
    assert result["supportedVersions"] == SUPPORTED_PROTOCOLS


def test_discover_rejects_unknown_version_with_supported_list(graph):
    response = modern_request(
        graph, "server/discover", meta={"io.modelcontextprotocol/protocolVersion": "1999-01-01"}
    )
    error = response["error"]
    assert error["code"] == ERR_UNSUPPORTED_VERSION
    assert error["data"]["supported"] == SUPPORTED_PROTOCOLS
    assert error["data"]["requested"] == "1999-01-01"


def test_modern_tools_list_carries_cache_and_result_type(graph):
    result = modern_request(graph, "tools/list")["result"]
    assert result["resultType"] == "complete"
    assert result["ttlMs"] > 0
    assert result["cacheScope"] == "private"
    assert result["_meta"][META_SERVER_INFO_KEY]["version"]
    assert {tool["name"] for tool in result["tools"]} == {
        "query_graph",
        "get_node",
        "trace_dependencies",
        "analyze_change",
        "select_tests",
    }
    assert all(tool["annotations"]["readOnlyHint"] for tool in result["tools"])


def test_modern_tools_call_runs_read_only(graph):
    result = modern_request(
        graph, "tools/call", {"name": "query_graph", "arguments": {"kind": "service"}}
    )["result"]
    assert result["resultType"] == "complete"
    nodes = json.loads(result["content"][0]["text"])["nodes"]
    assert nodes and nodes[0]["kind"] == "service"


def test_modern_request_with_unsupported_version_is_refused(graph):
    response = modern_request(
        graph,
        "tools/call",
        {"name": "get_node", "arguments": {"key": "service:demo:api"}},
        meta={"io.modelcontextprotocol/protocolVersion": "2025-06-18"},
    )
    assert response["error"]["code"] == ERR_UNSUPPORTED_VERSION


def test_modern_ping_is_gone(graph):
    response = modern_request(graph, "ping")
    assert response["error"]["code"] == -32601
    assert "2026-07-28" in response["error"]["message"]


def test_legacy_handshake_still_works(graph):
    result = request(graph, "initialize", {"protocolVersion": "2025-11-25"})["result"]
    assert result["protocolVersion"] == "2025-11-25"
    assert result["serverInfo"]["name"] == "phrour-repograph"


def test_initialize_with_modern_version_points_at_discover(graph):
    response = request(graph, "initialize", {"protocolVersion": MODERN_VERSION})
    assert response["error"]["code"] == -32602
    assert "server/discover" in response["error"]["message"]
    assert response["error"]["data"]["supported"] == SUPPORTED_PROTOCOLS


def test_legacy_plain_requests_are_served_statelessly(graph):
    # no initialize first: pure-read tools answer anyway
    result = request(
        graph, "tools/call", {"name": "get_node", "arguments": {"key": "service:demo:api"}}
    )["result"]
    assert result["structuredContent"]["node"]["name"] == "api"
    assert "resultType" not in result  # era marker only on modern results
