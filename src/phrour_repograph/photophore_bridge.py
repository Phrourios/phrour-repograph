"""The Photophore bridge: read Photophore's observed inventory into host, port and service nodes.

Photophore is a network hub. Each sync writes `observed-inventory.json`, the hosts and open
ports its scanner found. `import_observed` maps that file to the graph:

    host:observed:<address>               host
    port:observed:<address>:<port>/tcp    port      host --exposes--> port
    service:observed:<address>:<port>     service   port --runs--> service

The contract is docs/photophore-bridge.md; change both repositories together.

The file is remote data. Product, version, vendor and every other string in it are capped
and stored as data; none reaches a path, a command or an SQL string without a parameter.
Nothing here opens a network connection. Output is deterministic: the same file gives the
same graph rows.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sys
from pathlib import Path

from .graph import Graph
from .model import Edge, Node, printable

SCHEMA = "photophore.observed-inventory"
SCHEMA_VERSION = "1.0"
TEXT_CAP = 120
MAX_BYTES = 32 * 1024 * 1024
CONFIDENCE_HOST_PORT = 1.0
CONFIDENCE_SERVICE = 0.8  # banners can lie
SOURCE = "photophore"
# Key prefixes this import owns. A re-import deletes every node under them and its edges.
OWNED = (("host", "host:observed:"), ("port", "port:observed:"), ("service", "service:observed:"))


class ObservedError(ValueError):
    """Bad input for the Photophore bridge: the message names what is wrong."""


def cap(value, limit: int = TEXT_CAP) -> str:
    """Untrusted text as a capped string. Non-strings become an empty string."""
    if not isinstance(value, str):
        return ""
    return value[:limit]


def _port_number(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 1 <= value <= 65535 else None


def _read(source: Path) -> tuple[dict, str]:
    size = source.stat().st_size
    if size > MAX_BYTES:
        raise ObservedError(f"{source}: {size} bytes, over the {MAX_BYTES} byte limit")
    raw = source.read_bytes()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ObservedError(f"{source}: not JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ObservedError(f"{source}: not an observed inventory: the top level is not an object")
    schema = document.get("schema")
    if schema != SCHEMA:
        raise ObservedError(
            f"{source}: schema is {printable(str(schema)[:80])!r}, expected {SCHEMA!r}; refused"
        )
    version = document.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ObservedError(
            f"{source}: schema_version is {printable(str(version)[:80])!r}, "
            f"this tool reads {SCHEMA_VERSION!r} only; refused"
        )
    if not isinstance(document.get("hosts"), list):
        raise ObservedError(f"{source}: no 'hosts' list")
    return document, hashlib.sha256(raw).hexdigest()


def build_observed(document: dict) -> tuple[list[Node], list[Edge], list[dict]]:
    """Nodes, edges and skipped entries for one inventory document. Pure, no store access."""
    observed_at = document.get("observed_at")
    observed_at = cap(observed_at, 64) if isinstance(observed_at, str) else None
    site = cap(document.get("site"))
    nodes: dict[str, Node] = {}
    edges: dict[tuple[str, str, str], Edge] = {}
    skipped: list[dict] = []
    base = {"source": SOURCE, "site": site}

    for index, host in enumerate(document["hosts"]):
        if not isinstance(host, dict):
            skipped.append({"entry": f"hosts[{index}]", "reason": "not an object"})
            continue
        raw_address = host.get("address")
        try:
            if not isinstance(raw_address, str) or len(raw_address) > 15:
                raise ValueError(raw_address)
            # IPv4Address also takes an int; the contract says text, so only text gets here.
            address = str(ipaddress.IPv4Address(raw_address))
        except ValueError:
            skipped.append({"entry": f"hosts[{index}]", "reason": "address is not IPv4 text"})
            continue
        host_key = f"host:observed:{address}"
        if host_key in nodes:
            skipped.append({"entry": f"hosts[{index}]", "reason": f"duplicate host {address}"})
            continue
        nodes[host_key] = Node(
            kind="host",
            key=host_key,
            name=address,
            attrs=dict(
                base,
                address=address,
                mac=cap(host.get("mac"), 64),
                vendor=cap(host.get("vendor")),
                observed_at=observed_at,
            ),
        )
        ports = host.get("ports")
        if ports is None:
            ports = []
        if not isinstance(ports, list):
            skipped.append({"entry": f"hosts[{index}].ports", "reason": "not a list"})
            continue
        for pindex, port in enumerate(ports):
            where = f"hosts[{index}].ports[{pindex}]"
            if not isinstance(port, dict):
                skipped.append({"entry": where, "reason": "not an object"})
                continue
            number = _port_number(port.get("port"))
            if number is None:
                skipped.append({"entry": where, "reason": "port is not an integer from 1 to 65535"})
                continue
            protocol = port.get("protocol", "tcp")
            if protocol != "tcp":
                skipped.append({"entry": where, "reason": "protocol is not tcp (contract 1.0 keys tcp only)"})
                continue
            port_key = f"port:observed:{address}:{number}/tcp"
            if port_key in nodes:
                skipped.append({"entry": where, "reason": f"duplicate port {number}/tcp"})
                continue
            service_name = cap(port.get("service"), 64)
            product = cap(port.get("product"))
            version = cap(port.get("version"))
            ai_service = port.get("ai_service") is True
            nodes[port_key] = Node(
                kind="port",
                key=port_key,
                name=f"{number}/tcp",
                attrs=dict(base, address=address, port=number, protocol="tcp", service=service_name),
            )
            edges[(host_key, port_key, "exposes")] = Edge(
                src=host_key,
                dst=port_key,
                kind="exposes",
                provenance="observed",
                confidence=CONFIDENCE_HOST_PORT,
                attrs=dict(base),
            )
            if not (ai_service or product):
                continue
            service_key = f"service:observed:{address}:{number}"
            nodes[service_key] = Node(
                kind="service",
                key=service_key,
                name=product or service_name or f"{number}/tcp",
                attrs=dict(
                    base,
                    address=address,
                    port=number,
                    service=service_name,
                    product=product,
                    version=version,
                    ai_service=ai_service,
                ),
            )
            edges[(port_key, service_key, "runs")] = Edge(
                src=port_key,
                dst=service_key,
                kind="runs",
                provenance="observed",
                confidence=CONFIDENCE_SERVICE,
                attrs=dict(base, basis="service banner or Photophore AI check; banners can lie"),
            )
    return (
        [nodes[key] for key in sorted(nodes)],
        [edges[key] for key in sorted(edges)],
        skipped,
    )


def _owned_clause() -> tuple[str, list]:
    """SQL that selects the nodes this import owns, with its parameters."""
    parts = []
    params: list = []
    for kind, prefix in OWNED:
        parts.append("(kind = ? AND substr(key, 1, ?) = ?)")
        params.extend([kind, len(prefix), prefix])
    return " OR ".join(parts), params


def import_observed(graph: Graph, path: str | Path) -> dict:
    """Replace the previous observed inventory in the store with the one in `path`."""
    source = Path(path)
    document, digest = _read(source)
    nodes, edges, skipped = build_observed(document)
    clause, params = _owned_clause()
    with graph.conn:
        conn = graph.conn
        owned = f"SELECT key FROM nodes WHERE {clause}"
        removed_edges = conn.execute(
            f"DELETE FROM edges WHERE src IN ({owned}) OR dst IN ({owned})", params + params
        ).rowcount
        removed_nodes = conn.execute(f"DELETE FROM nodes WHERE {clause}", params).rowcount
        for node in nodes:
            graph.upsert_node(node)
        for edge in edges:
            graph.upsert_edge(edge)
    counts = {kind: sum(1 for n in nodes if n.kind == kind) for kind in ("host", "port", "service")}
    return {
        "source": str(source),
        "sha256": digest,
        "site": cap(document.get("site")),
        "observed_at": document.get("observed_at") if isinstance(document.get("observed_at"), str) else None,
        "hosts": counts["host"],
        "ports": counts["port"],
        "services": counts["service"],
        "edges": len(edges),
        "removed_nodes": removed_nodes,
        "removed_edges": removed_edges,
        "skipped": skipped,
    }


# -- CLI ----------------------------------------------------------------------------------------


def add_commands(sub) -> None:
    """Register `import-observed` on the main parser's subparsers."""
    p_obs = sub.add_parser(
        "import-observed", help="read a Photophore observed inventory into host, port and service nodes"
    )
    p_obs.add_argument("file", help="observed-inventory.json written by Photophore")
    p_obs.add_argument("--json", action="store_true")


def _cmd_import_observed(args) -> int:
    if not Path(args.db).exists():
        print(f"phrour-repograph: no database at {args.db}", file=sys.stderr)
        print(f"next: phrour-repograph --db {args.db} init", file=sys.stderr)
        return 2
    from .storelock import writer_lock

    def waiting() -> None:
        print(f"phrour-repograph: another writer holds {args.db}; waiting", file=sys.stderr, flush=True)

    # An import is a write, like `index`: hold the store's one-writer lock so a
    # concurrent `watch` batch cannot interleave with it, and readers see one run.
    with writer_lock(args.db, on_wait=waiting):
        graph = Graph(args.db)
        try:
            summary = import_observed(graph, args.file)
        except (ObservedError, OSError) as exc:
            print(f"phrour-repograph: {printable(str(exc))}", file=sys.stderr)
            return 2
        finally:
            graph.close()
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    print(
        f"imported {summary['hosts']} host(s), {summary['ports']} port(s) and {summary['services']} "
        f"service(s) from {printable(summary['source'])} (sha256 {summary['sha256'][:12]}); "
        f"replaced {summary['removed_nodes']} observed node(s)"
    )
    for item in summary["skipped"]:
        print(f"skipped {printable(item['entry'])}: {printable(item['reason'])}")
    print(f"next: phrour-repograph --db {args.db} query --kind host")
    return 0


COMMANDS = {"import-observed": _cmd_import_observed}
