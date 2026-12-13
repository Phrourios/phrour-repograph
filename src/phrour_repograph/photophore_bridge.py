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
import sqlite3
import sys
import time
from pathlib import Path

from .graph import Graph, UncheckpointedStore, pending_sidecars
from .history import SEVERITY_RANK, HistoryError, HistoryStore, insert_event
from .model import Edge, Node, printable

SCHEMA = "photophore.observed-inventory"
SCHEMA_VERSION = "1.0"
TEXT_CAP = 120
MAX_BYTES = 32 * 1024 * 1024
CONFIDENCE_HOST_PORT = 1.0
CONFIDENCE_SERVICE = 0.8  # banners can lie
SOURCE = "photophore"
# The contract is 1.x: the same major version may add fields, and this reader ignores what it does
# not know. A different major is a different contract, so it is refused instead of half-read.
MAJOR = "1"
EXPOSURES = ("internet", "internal", "unknown")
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


def _exposure(value) -> str | None:
    """Which network an address belongs to: `internet`, `internal` or `unknown`.

    Photophore knows whether it found a host on the WAN side or inside the site, and that changes
    what an open port means. A value outside the three words is dropped rather than stored, so a
    consumer never reads a word it does not know.
    """
    if isinstance(value, str):
        text = value.strip().lower()
        if text in EXPOSURES:
            return text
    return None


def _major(version) -> str:
    """The major part of a `schema_version`, as text. `1.1` and `1` both give `1`."""
    if isinstance(version, bool) or not isinstance(version, (str, int, float)):
        return ""
    return str(version).strip().split(".", 1)[0]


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
    if not isinstance(version, str) or _major(version) != MAJOR:
        raise ObservedError(
            f"{source}: schema_version is {printable(str(version)[:80])!r}, "
            f"this tool reads {SCHEMA} text major {MAJOR}, such as \"1.0\" or \"1.1\"; refused"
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
        attrs = dict(
            base,
            address=address,
            mac=cap(host.get("mac"), 64),
            vendor=cap(host.get("vendor")),
            observed_at=observed_at,
        )
        exposure = _exposure(host.get("exposure"))
        if exposure:
            attrs["exposure"] = exposure
        nodes[host_key] = Node(kind="host", key=host_key, name=address, attrs=attrs)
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
            port_attrs = dict(base, address=address, port=number, protocol="tcp", service=service_name)
            port_exposure = _exposure(port.get("exposure")) or exposure
            if port_exposure:
                port_attrs["exposure"] = port_exposure
            nodes[port_key] = Node(
                kind="port", key=port_key, name=f"{number}/tcp", attrs=port_attrs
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


def _json_attrs(raw) -> dict:
    """Stored attrs as a dict, never a crash."""
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _attrs_of(node) -> dict:
    if isinstance(node, dict):
        return _json_attrs(node.get("attrs"))
    return dict(node.attrs or {})


def _key_of(node) -> str:
    return node.get("key", "") if isinstance(node, dict) else node.key


def _node_address(node) -> str:
    attrs = _attrs_of(node)
    address = attrs.get("address")
    if isinstance(address, str) and address:
        return address
    key = _key_of(node)
    prefix = "host:observed:"
    if key.startswith(prefix) and len(key) > len(prefix):
        return key[len(prefix):]
    name = node.get("name") if isinstance(node, dict) else node.name
    if isinstance(name, str) and name:
        return name
    return key.rsplit(":", 1)[-1]


def _service_label(node) -> str:
    attrs = _attrs_of(node)
    address = attrs.get("address")
    port = attrs.get("port")
    if isinstance(address, str) and address and isinstance(port, int):
        return f"{address}:{port}"
    parts = _key_of(node).split(":")
    if len(parts) >= 4:
        return f"{parts[2]}:{parts[3]}"
    return _key_of(node)


def has_observed_inventory(conn) -> bool:
    """True when the store holds a host that a Photophore inventory imported.

    `up` and the map view ask this one question to decide who owns the network answer, so the
    planner cannot start probing hosts while the hub already supplies them. The test is a range on
    the indexed key, so a store with a million code nodes answers it as fast as an empty one.
    """
    _kind, prefix = OWNED[0]  # host:observed:
    row = conn.execute(
        "SELECT 1 FROM nodes WHERE key >= ? AND key < ? LIMIT 1", (prefix, prefix + "\uffff")
    ).fetchone()
    return row is not None


def existing_observed(conn) -> list[dict]:
    """The observed nodes currently in the store, as plain dicts. Reads only."""
    clause, params = _owned_clause()
    rows = conn.execute(
        f"SELECT kind, key, name, attrs FROM nodes WHERE {clause} ORDER BY key", params
    ).fetchall()
    return [
        {"kind": row["kind"], "key": row["key"], "name": row["name"], "attrs": _json_attrs(row["attrs"])}
        for row in rows
    ]


def _host_event(severity: str, verb: str, address: str, observed_at: str | None) -> dict:
    detail = {"address": address}
    if observed_at:
        detail["observed_at"] = observed_at
    return {"repo": "", "subject": address, "owner": address, "severity": severity,
            "type": "observed.host", "title": f"{verb}: {printable(address)}", "detail": detail}


def _service_event(severity: str, verb: str, node) -> dict:
    attrs = _attrs_of(node)
    label = _service_label(node)
    detail = {"address": str(attrs.get("address") or ""), "port": attrs.get("port")}
    product = attrs.get("product")
    if isinstance(product, str) and product:
        detail["product"] = product[:TEXT_CAP]
    return {"repo": "", "subject": label, "owner": label, "severity": severity,
            "type": "observed.service", "title": f"{verb}: {printable(label)}", "detail": detail}


def diff_observed(existing: list[dict], incoming: dict) -> dict:
    """Drift between the observed nodes in the store and the next inventory. Pure, writes nothing.

    `existing` is a list of node dicts (kind, key, name, attrs); `incoming` is an observed
    inventory document. Returns sorted address and address:port lists, the event count and
    the event rows that an import would add to history.
    """
    nodes, _edges, _skipped = build_observed(incoming)
    old_hosts = {n["key"]: n for n in existing if n.get("kind") == "host"}
    new_hosts = {n.key: n for n in nodes if n.kind == "host"}
    old_ai = {n["key"]: n for n in existing
              if n.get("kind") == "service" and _attrs_of(n).get("ai_service") is True}
    new_ai = {n.key: n for n in nodes if n.kind == "service" and n.attrs.get("ai_service") is True}

    new_hosts_out = sorted(_node_address(new_hosts[key]) for key in new_hosts if key not in old_hosts)
    gone_hosts_out = sorted(_node_address(old_hosts[key]) for key in old_hosts if key not in new_hosts)
    new_pairs = sorted(((_service_label(node), node) for key, node in new_ai.items() if key not in old_ai),
                       key=lambda pair: pair[0])
    gone_pairs = sorted(((_service_label(node), node) for key, node in old_ai.items() if key not in new_ai),
                        key=lambda pair: pair[0])
    observed_at = incoming.get("observed_at") if isinstance(incoming.get("observed_at"), str) else None

    events = [_host_event("info", "Host appeared", address, observed_at) for address in new_hosts_out]
    events += [_host_event("low", "Host left", address, observed_at) for address in gone_hosts_out]
    events += [_service_event("medium", "AI service appeared", node) for _label, node in new_pairs]
    events += [_service_event("low", "AI service gone", node) for _label, node in gone_pairs]
    events.sort(key=lambda event: (SEVERITY_RANK[event["severity"]], event["type"],
                                   event["subject"], event["title"]))
    return {
        "new_hosts": new_hosts_out,
        "gone_hosts": gone_hosts_out,
        "new_services": [label for label, _node in new_pairs],
        "gone_services": [label for label, _node in gone_pairs],
        "events": len(events),
        "event_list": events,
    }


def _owned_clause() -> tuple[str, list]:
    """SQL that selects the nodes this import owns, with its parameters."""
    parts = []
    params: list = []
    for kind, prefix in OWNED:
        parts.append("(kind = ? AND substr(key, 1, ?) = ?)")
        params.extend([kind, len(prefix), prefix])
    return " OR ".join(parts), params


def stored_observed_site(conn) -> str | None:
    """The site the observed nodes in the store came from, or None when none are here.

    One inventory means one site. A second file from another site would mix two networks under the
    same keys, and the host nodes carry no site to tell them apart (item 8 adds that). So the import
    checks the site before it writes anything.
    """
    prefix = OWNED[0][1]
    row = conn.execute(
        "SELECT attrs FROM nodes WHERE substr(key, 1, ?) = ? ORDER BY key LIMIT 1",
        (len(prefix), prefix),
    ).fetchone()
    if row is None:
        return None
    site = _json_attrs(row["attrs"]).get("site")
    return site if isinstance(site, str) and site else None


def import_observed(graph: Graph, path: str | Path, *, replace_site: bool = False) -> dict:
    """Replace the previous observed inventory in the store with the one in `path`.

    `replace_site` allows an inventory from a different site than the stored one. Without it the
    import refuses, because the stored nodes would be deleted and replaced by another site's hosts.
    """
    source = Path(path)
    document, digest = _read(source)
    nodes, edges, skipped = build_observed(document)
    incoming_site = cap(document.get("site"))
    stored_site = stored_observed_site(graph.conn)
    if stored_site and incoming_site and stored_site != incoming_site and not replace_site:
        raise ObservedError(
            f"{source}: site is {incoming_site!r}, the store holds observed nodes from {stored_site!r}; "
            "the import would delete those hosts and their drift history. Pass --replace-site to "
            "accept the change, or import the right site"
        )
    clause, params = _owned_clause()
    # History lives beside the store, like `record` writes it. Open it before any graph
    # write so a bad history file aborts the import instead of leaving half a change.
    history = HistoryStore(graph.path.parent / "history.db")
    try:
        existing = existing_observed(graph.conn)
        drift = diff_observed(existing, document)
        at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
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
            # Worst first in the feed: insert the least severe first so the newest id leads.
            with history.conn:
                for event in reversed(drift["event_list"]):
                    insert_event(history.conn, event, at=at)
    finally:
        history.close()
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
        "drift": {key: drift[key] for key in
                  ("new_hosts", "gone_hosts", "new_services", "gone_services", "events")},
    }


# -- CLI ----------------------------------------------------------------------------------------


def add_commands(sub) -> None:
    """Register `import-observed` and `observed` on the main parser's subparsers."""
    p_obs = sub.add_parser(
        "import-observed", help="read a Photophore observed inventory into host, port and service nodes"
    )
    p_obs.add_argument("file", help="observed-inventory.json written by Photophore")
    p_obs.add_argument(
        "--replace-site",
        action="store_true",
        help="accept an inventory from another site than the stored observed hosts",
    )
    p_obs.add_argument("--json", action="store_true")
    p_seen = sub.add_parser(
        "observed", help="show what the graph knows from Photophore imports (read-only)"
    )
    p_seen.add_argument("--file", help="also validate an inventory and show the drift the next import would record")
    p_seen.add_argument("--json", action="store_true")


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
            summary = import_observed(graph, args.file, replace_site=args.replace_site)
        except (ObservedError, HistoryError, OSError) as exc:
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
    drift = summary["drift"]
    if drift["events"]:
        print(
            f"drift: +{len(drift['new_hosts'])} host(s), -{len(drift['gone_hosts'])} host(s), "
            f"+{len(drift['new_services'])} AI service(s), -{len(drift['gone_services'])} AI service(s); "
            f"{drift['events']} event(s)"
        )
    print(f"next: phrour-repograph --db {args.db} query --kind host")
    return 0


def observed_report(conn) -> dict:
    """What the store knows from observed imports: counts, observed_at window and per-host rows."""
    nodes = existing_observed(conn)
    rows: dict[str, dict] = {}
    ports = services = 0
    oldest = newest = None

    def row_for(address: str) -> dict:
        return rows.setdefault(
            address,
            {"address": address, "ports": [], "services": [], "ai_services": [], "observed_at": None},
        )

    for node in nodes:
        attrs = _attrs_of(node)
        address = _node_address(node)
        if node["kind"] == "host":
            row = row_for(address)
            stamp = attrs.get("observed_at")
            if isinstance(stamp, str) and stamp:
                row["observed_at"] = stamp
                oldest = stamp if oldest is None or stamp < oldest else oldest
                newest = stamp if newest is None or stamp > newest else newest
        elif node["kind"] == "port":
            ports += 1
            number = attrs.get("port")
            if isinstance(number, int):
                row_for(address)["ports"].append(number)
        elif node["kind"] == "service":
            services += 1
            row = row_for(address)
            name = node.get("name")
            if isinstance(name, str) and name:
                row["services"].append(name)
            number = attrs.get("port")
            if attrs.get("ai_service") is True and isinstance(number, int):
                row["ai_services"].append(number)
    out_rows = []
    for address in sorted(rows):
        row = rows[address]
        row["ports"] = sorted(set(row["ports"]))
        row["services"] = sorted(set(row["services"]))
        row["ai_services"] = sorted(set(row["ai_services"]))
        out_rows.append(row)
    # A count must match the rows it summarises: an orphan port node with unreadable attrs
    # cannot be listed, so it must not be counted either.
    ports = sum(len(row["ports"]) for row in out_rows)
    services = sum(len(row["services"]) for row in out_rows)
    return {
        "hosts": len(out_rows),
        "ports": ports,
        "services": services,
        "ai_services": sum(len(row["ai_services"]) for row in out_rows),
        "observed_at": {"oldest": oldest, "newest": newest},
        "rows": out_rows,
    }


_DRIFT_KEYS = ("new_hosts", "gone_hosts", "new_services", "gone_services", "events")


def _cmd_observed(args) -> int:
    if not Path(args.db).exists():
        print(f"phrour-repograph: no database at {args.db}", file=sys.stderr)
        print(f"next: phrour-repograph --db {args.db} init", file=sys.stderr)
        return 2
    try:
        # No sidecar data: open immutable, so the read creates no `-shm` and changes no mtime.
        # A pending WAL must be applied instead, or the report would show stale rows.
        immutable = None if pending_sidecars(args.db) else True
        graph = Graph.open_readonly(args.db, immutable=immutable)
    except UncheckpointedStore as exc:
        print(f"phrour-repograph: {printable(str(exc))}", file=sys.stderr)
        print("next: phrour-repograph --db %s doctor" % args.db, file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError, sqlite3.DatabaseError) as exc:
        print(f"phrour-repograph: cannot read {printable(str(args.db))}: {printable(str(exc))} -",
              file=sys.stderr)
        print("next: phrour-repograph --db %s init" % args.db, file=sys.stderr)
        return 2
    drift = None
    try:
        report = observed_report(graph.conn)
        if args.file is not None:
            try:
                document, _digest = _read(Path(args.file))
            except (ObservedError, OSError) as exc:
                print(f"phrour-repograph: {printable(str(exc))}", file=sys.stderr)
                return 2
            drift = diff_observed(existing_observed(graph.conn), document)
    finally:
        graph.close()
    if args.json:
        if drift is not None:
            report["drift"] = {key: drift[key] for key in _DRIFT_KEYS}
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    window = report["observed_at"]
    when = f"{window['oldest']} to {window['newest']}" if window["oldest"] else "none recorded"
    print(
        f"{report['hosts']} host(s), {report['ports']} port(s), {report['services']} service(s), "
        f"{report['ai_services']} AI service(s); observed_at {when}"
    )
    for row in report["rows"]:
        ports = ", ".join(str(number) for number in row["ports"]) or "-"
        services = ", ".join(printable(name) for name in row["services"]) or "-"
        ai = ", ".join(str(number) for number in row["ai_services"]) or "-"
        print(f"{printable(row['address'])}  ports {ports}  services {services}  ai {ai}")
    if drift is not None:
        print(
            f"drift on import: +{len(drift['new_hosts'])} host(s), -{len(drift['gone_hosts'])} host(s), "
            f"+{len(drift['new_services'])} AI service(s), -{len(drift['gone_services'])} AI service(s); "
            f"{drift['events']} event(s)"
        )
        for address in drift["new_hosts"]:
            print(f"  host appeared: {printable(address)}")
        for address in drift["gone_hosts"]:
            print(f"  host left: {printable(address)}")
        for label in drift["new_services"]:
            print(f"  AI service appeared: {printable(label)}")
        for label in drift["gone_services"]:
            print(f"  AI service gone: {printable(label)}")
    return 0


COMMANDS = {"import-observed": _cmd_import_observed, "observed": _cmd_observed}
