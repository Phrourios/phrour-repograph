"""MCP stdio server for PhrourRepograph. Dual-era, per the 2026-07-28 revision.

Newline-delimited JSON-RPC 2.0 on stdin and stdout. Diagnostics go to stderr only, because
anything written to stdout that is not a JSON-RPC message breaks the client.

Two protocol eras share one pipe:

- Modern (`2026-07-28`): stateless. Every request carries
  `_meta["io.modelcontextprotocol/protocolVersion"]`; `server/discover` is implemented and
  answers before any other request; an unsupported version returns
  `UnsupportedProtocolVersionError` (-32022) with the supported list; results carry
  `resultType: "complete"`, list results carry `ttlMs` and `cacheScope`. `ping` is gone.
- Legacy (`2025-11-25`): `initialize` negotiates and plain requests without per-request
  metadata are served statelessly too, without demanding the handshake first. The tools are
  pure reads, so there is no session state to protect.

Revisions 2024-11-05, 2025-03-26 and 2025-06-18 are not served (dropped 2026-12-02);
`initialize` under them fails with the supported list.

Tools are read-only and annotated. They answer from the SQLite graph and from `git diff` on
the local disk, so a caller can ask what a change reaches without running an indexer. A tool
failure is a JSON-RPC result with `isError`, never a traceback.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .index import repo_identity
from .trust import TrustConfig, TrustConfigError, load_trust
from .graph import Graph
from .impact import Impact, analyze as analyze_impact, changed_files_from_git

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
# Revisions this server implements, newest first.
SUPPORTED_PROTOCOLS = [MODERN_VERSION, LEGACY_VERSION]
SERVER_NAME = "phrour-repograph"
SERVER_INFO = {"name": SERVER_NAME, "version": __version__}

META_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
META_SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"
META_CLIENT_KEYS = (
    META_VERSION_KEY,
    "io.modelcontextprotocol/clientInfo",
    "io.modelcontextprotocol/clientCapabilities",
    "io.modelcontextprotocol/logLevel",
)

ERR_UNSUPPORTED_VERSION = -32022
# Deterministic lists of static content; clients may cache for an hour, private only.
TTL_MS = 3_600_000
CACHE_SCOPE = "private"

# Methods that change state under the graph are not exposed. These kinds answer "what depends
# on this" for a code change.
DEPENDENCY_EDGE_KINDS = ["contains", "defines", "imports", "calls", "references", "tests"]

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


TOOLS: list[dict[str, Any]] = [
    {
        "name": "query_graph",
        "description": "Find nodes by kind, name substring, path or repo. Returns JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "name": {"type": "string"},
                "path": {"type": "string"},
                "repo": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
            },
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "get_node",
        "description": "Read one node by its stable key. Returns the node or null.",
        "inputSchema": {
            "type": "object",
            "properties": {"key": {"type": "string"}},
            "required": ["key"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "trace_dependencies",
        "description": (
            "Walk the graph from one node. direction in/out/both, depth 1 to 6. "
            "Returns reached nodes with the edge that reached them."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string"},
                "depth": {"type": "integer", "minimum": 1, "maximum": 6},
                "direction": {"type": "string", "enum": ["out", "in", "both"]},
            },
            "required": ["key"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "analyze_change",
        "description": (
            "Map changed files to graph nodes and the nodes that depend on them. "
            "Uses git diff when files is empty. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "root": {"type": "string"},
                "since": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["root"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "select_tests",
        "description": (
            "Pick tests that exercise the changed files, using the tests edge. "
            "Uses git diff when files is empty. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "root": {"type": "string"},
                "since": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["root"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
]


def _json_text(payload: Any) -> dict:
    result = {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": False,
    }
    if isinstance(payload, dict):
        result["structuredContent"] = payload
    return result


def _error_text(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _normalise(paths: list[str]) -> list[str]:
    cleaned = []
    for item in paths:
        text = str(item).strip().replace("\\", "/")
        while text.startswith("./"):
            text = text[2:]
        text = text.lstrip("/")
        if text:
            cleaned.append(text)
    return sorted(set(cleaned))


def _changed(root: Path, since: str | None, files: list[str] | None) -> list[str]:
    """Explicit files win. Otherwise ask git for the diff, read-only."""
    if files:
        return _normalise(files)
    try:
        return sorted(set(changed_files_from_git(root, since or "HEAD")))
    except RuntimeError as error:
        raise RpcError(-32603, str(error)) from error


def _impact(
    graph: Graph,
    root: str,
    since: str | None,
    files: list[str] | None,
    *,
    origin_filter=None,
) -> Impact:
    base = Path(root).expanduser()
    if not base.is_dir():
        raise RpcError(-32602, f"root is not a directory: {root}")
    changed = _changed(base, since, files)
    try:
        # the operator origin allowlist gates identity here exactly as it does in the
        # CLI: without it an excluded origin reads a different repo key, and the
        # client sees a successful, empty answer for an indexed repository
        return analyze_impact(graph, repo_identity(base.resolve(), origin_filter=origin_filter), changed)
    except ValueError as error:
        raise RpcError(-32602, str(error)) from error


def _trace(graph: Graph, key: str, depth: int, direction: str) -> list[dict]:
    """Breadth-first walk. Mirrors Graph.walk but also follows incoming edges."""
    seen = {key}
    frontier: list[tuple[str, int]] = [(key, 0)]
    results: list[dict] = []
    while frontier:
        current, level = frontier.pop(0)
        if level >= depth:
            continue
        for item in graph.neighbors(current, direction, DEPENDENCY_EDGE_KINDS):
            node = item["node"]
            if node is None or node["key"] in seen:
                continue
            seen.add(node["key"])
            results.append(
                {
                    "depth": level + 1,
                    "node": node,
                    "edge": item["edge"],
                    "via": current,
                    "direction": item["direction"],
                }
            )
            frontier.append((node["key"], level + 1))
    results.sort(key=lambda row: (row["depth"], row["node"]["kind"], row["node"]["key"]))
    return results


def analyze_change(
    graph: Graph, root: str, since: str | None, files: list[str] | None, *, origin_filter=None
) -> dict:
    """Changed nodes plus everything the graph says they reach, with the tests."""
    impact = _impact(graph, root, since, files, origin_filter=origin_filter)
    payload = impact.as_dict()
    payload["impacted"] = payload.pop("affected")
    return payload


def select_tests(
    graph: Graph, root: str, since: str | None, files: list[str] | None, *, origin_filter=None
) -> dict:
    """Tests that reach a changed node, with the file list a runner can use."""
    impact = _impact(graph, root, since, files, origin_filter=origin_filter)
    return {
        "repo": impact.repo,
        "changed_files": impact.changed_files,
        "tests": impact.tests,
        "files": sorted({item["path"] for item in impact.tests if item.get("path")}),
        "unknowns": impact.unknowns,
    }


def call_tool(graph: Graph, name: str, arguments: dict, *, origin_filter=None) -> dict:
    if name == "query_graph":
        limit = int(arguments.get("limit") or 200)
        if limit < 1 or limit > 1000:
            return _error_text("limit must be between 1 and 1000")
        return _json_text(
            {
                "nodes": graph.query(
                    kind=arguments.get("kind"),
                    name=arguments.get("name"),
                    path=arguments.get("path"),
                    repo=arguments.get("repo"),
                    limit=limit,
                )
            }
        )
    if name == "get_node":
        key = arguments.get("key")
        if not key:
            return _error_text("key is required")
        return _json_text({"node": graph.get(key)})
    if name == "trace_dependencies":
        key = arguments.get("key")
        if not key:
            return _error_text("key is required")
        depth = int(arguments.get("depth") or 2)
        if depth < 1 or depth > 6:
            return _error_text("depth must be between 1 and 6")
        direction = arguments.get("direction") or "in"
        if direction not in {"out", "in", "both"}:
            return _error_text("direction must be out, in or both")
        if graph.get(key) is None:
            return _error_text(f"unknown node: {key}")
        return _json_text({"start": key, "depth": depth, "direction": direction, "nodes": _trace(graph, key, depth, direction)})
    if name == "analyze_change":
        root = arguments.get("root")
        if not root:
            return _error_text("root is required")
        payload = analyze_change(
            graph, root, arguments.get("since"), arguments.get("files"), origin_filter=origin_filter
        )
        return _json_text(payload)
    if name == "select_tests":
        root = arguments.get("root")
        if not root:
            return _error_text("root is required")
        payload = select_tests(
            graph, root, arguments.get("since"), arguments.get("files"), origin_filter=origin_filter
        )
        return _json_text(payload)
    raise RpcError(-32602, f"unknown tool: {name}")


def _modern_meta(params: dict) -> dict | None:
    """The per-request metadata a modern client attaches, or None for a legacy request."""
    meta = params.get("_meta")
    if isinstance(meta, dict) and META_VERSION_KEY in meta:
        return meta
    return None


def handle(request: Any, graph: Graph, *, origin_filter=None) -> dict | None:
    """Answer one JSON-RPC message. Return None for notifications."""
    if not isinstance(request, dict):
        return _failure(None, -32600, "invalid request")
    message_id = request.get("id")
    method = request.get("method")
    if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _failure(message_id, -32600, "invalid request")
    if "id" not in request:
        return None  # notification, including notifications/initialized
    params = request.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    meta = _modern_meta(params)
    modern = meta is not None or method == "server/discover"
    try:
        if modern:
            return _handle_modern(message_id, method, params, meta or {}, graph, origin_filter=origin_filter)
        if method == "initialize":
            requested = params.get("protocolVersion")
            if requested != LEGACY_VERSION:
                raise RpcError(
                    -32602,
                    "unsupported protocol version; supported: "
                    + ", ".join(SUPPORTED_PROTOCOLS)
                    + " (2026-07-28 has no handshake: send server/discover or per-request _meta)",
                    {"supported": list(SUPPORTED_PROTOCOLS), "requested": requested},
                )
            return _success(
                message_id,
                {
                    "protocolVersion": LEGACY_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                },
            )
        if method == "ping":
            return _success(message_id, {})
        if method == "tools/list":
            return _success(message_id, {"tools": TOOLS})
        if method == "tools/call":
            return _success(message_id, _call_from_params(graph, params, origin_filter=origin_filter))
        return _failure(message_id, -32601, f"method not found: {method}")
    except RpcError as error:
        return _failure(message_id, error.code, error.message, error.data)
    except Exception as error:  # never drop the connection on one bad call
        print(f"phrour-repograph mcp: {error!r}", file=sys.stderr)
        return _failure(message_id, -32603, "internal error")


def _handle_modern(
    message_id: Any, method: str, params: dict, meta: dict, graph: Graph, *, origin_filter=None
) -> dict:
    """Stateless 2026-07-28 handling. Version mismatches answer -32022 with the list."""
    requested = meta.get(META_VERSION_KEY)
    if requested is not None and requested not in SUPPORTED_PROTOCOLS:
        raise RpcError(
            ERR_UNSUPPORTED_VERSION,
            "Unsupported protocol version",
            {"supported": list(SUPPORTED_PROTOCOLS), "requested": requested},
        )
    if method == "initialize":
        raise RpcError(
            -32601,
            "initialize was removed in 2026-07-28; send server/discover, or a legacy "
            "initialize with protocolVersion 2025-11-25",
            {"supported": list(SUPPORTED_PROTOCOLS)},
        )
    if method == "ping":
        raise RpcError(-32601, "ping was removed in protocol 2026-07-28")
    if method == "server/discover":
        result: dict = {
            "resultType": "complete",
            "supportedVersions": list(SUPPORTED_PROTOCOLS),
            "capabilities": {"tools": {"listChanged": False}},
            "instructions": (
                "This server answers questions about an indexed repository: what code depends "
                "on what, and what a change reaches. All tools are read-only. Run "
                "'phrour-repograph index .' locally to build or refresh the store."
            ),
            "ttlMs": TTL_MS,
            "cacheScope": CACHE_SCOPE,
        }
        return _success(message_id, _with_modern_meta(result))
    if method == "tools/list":
        return _success(
            message_id,
            _with_modern_meta({"tools": TOOLS, "resultType": "complete", "ttlMs": TTL_MS, "cacheScope": CACHE_SCOPE}),
        )
    if method == "tools/call":
        return _success(
            message_id,
            _with_modern_meta(
                dict(_call_from_params(graph, params, origin_filter=origin_filter), resultType="complete")
            ),
        )
    raise RpcError(-32601, f"method not found: {method}")


def _call_from_params(graph: Graph, params: dict, *, origin_filter=None) -> dict:
    name = params.get("name")
    arguments = params.get("arguments") or {}
    if not isinstance(name, str) or not isinstance(arguments, dict):
        raise RpcError(-32602, "name and arguments are required")
    arguments = dict(arguments)
    arguments.pop("_meta", None)
    return call_tool(graph, name, arguments, origin_filter=origin_filter)


def _with_modern_meta(result: dict) -> dict:
    meta = dict(result.get("_meta") or {})
    meta[META_SERVER_INFO_KEY] = SERVER_INFO
    return dict(result, _meta=meta)


def _success(message_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def _failure(message_id: Any, code: int, message: str, data: dict | None = None) -> dict:
    error: dict = {"code": code, "message": message}
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": message_id, "error": error}


def _default_db() -> str:
    root = Path.cwd()
    candidate = root / ".phrour-repograph" / "graph.db"
    return str(candidate) if candidate.exists() else "graph.db"


def serve(
    db_path: str | Path | None = None,
    *,
    db: str | Path | None = None,
    stdin=None,
    stdout=None,
    trust: TrustConfig | None = None,
) -> None:
    """Read JSON-RPC messages until EOF. One line in, one line out.

    `db` is an alias for `db_path`, so the CLI can call `serve(db=path)`.
    `trust` carries the operator config: its origin allowlist gates the repository
    identity `analyze_change` and `select_tests` resolve, so the server answers for
    the same key the CLI indexed.
    """
    target = db_path if db_path is not None else db
    if target is None:
        target = _default_db()
    origin_filter = trust.origin_allowed if trust is not None else None
    source = stdin or sys.stdin
    sink = stdout or sys.stdout
    try:
        graph = Graph.open_readonly(target)
    except FileNotFoundError:
        raise SystemExit(
            f"phrour-repograph: no database at {target}; create it with: "
            f"phrour-repograph --db {target} index PATH"
        )
    try:
        for line in source:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as error:
                reply = _failure(None, -32700, f"parse error: {error.msg}")
            else:
                reply = handle(request, graph, origin_filter=origin_filter)
            if reply is not None:
                sink.write(json.dumps(reply, sort_keys=True) + "\n")
                sink.flush()
    finally:
        graph.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m phrour_repograph.mcp",
        description="PhrourRepograph MCP server over stdio. Speaks newline-delimited JSON-RPC 2.0.",
    )
    parser.add_argument("--db", required=True, help="path to the SQLite graph file")
    parser.add_argument("--trust-file", help="extra [trust]/[ignore] TOML layered over the operator config")
    args = parser.parse_args(argv)
    try:
        trust = load_trust(args.trust_file)
    except TrustConfigError as error:
        print(f"phrour-repograph: {error}", file=sys.stderr)
        return 2
    try:
        serve(args.db, trust=trust)
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
