"""`declared`: what the repository files say the network should look like.

Photophore scans what is on the network. This document says what the infrastructure files declare,
so the hub can compare the two without opening Repograph's SQLite file (ROADMAP.md, Phase 0: it
replaces Photophore's direct reads of the store). Every service, port, image and host binding names
the file and line that declares it and carries the provenance and confidence the graph holds for it.

Keys that contain `:observed:` are Photophore's own answers, not declarations, so no declared list
holds one. The store counts cover the whole store, observed nodes included, and the document says
so in `limits`.

The bytes are deterministic: every list is sorted, JSON keys are sorted, and nothing reads the wall
clock. Two runs over one store give the same bytes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import __version__
from .bridge import store_content_sha256
from .graph import Graph
from .model import ONTOLOGY_VERSION, printable

APP = "phrour-repograph"
SCHEMA = "phrour-repograph.declared-inventory"
SCHEMA_VERSION = "1.0"
METHOD_SHA256 = "sha256 over Graph.export() as JSON, sort_keys, separators (',', ':')"

# What the indexers read, written in the file so a consumer never has to guess it (acceptance:
# a coverage block naming which IaC formats were read). Repograph reads no Ansible or Proxmox
# format today; a declared address from those files cannot appear until an indexer owns them.
IAC_READ = (
    "Dockerfile",
    "docker-compose.yml and its variants",
    "Kubernetes manifest",
    "Terraform",
    "CloudFormation",
)
IAC_NOT_READ = (
    "Ansible playbook or inventory",
    "Proxmox or QEMU configuration",
    "systemd unit",
    "firewall or router configuration",
)
LIMITS = (
    "the counts cover the whole store, Photophore's observed nodes included; the declared lists "
    "hold only what files declare",
    "a Compose port range or an IPv6 address in a mapping is skipped, as the indexers skip it",
    "a Compose mapping that names no host port publishes with a port chosen at run time, so its "
    "host_port is null",
    "only Compose ports: entries become host bindings; a Kubernetes Service, NodePort or Ingress "
    "is declared as a service and a port, not as a binding",
)
STORE_METHOD = "method"

# A port or image node is shared between files, so it carries no path of its own. The edge that
# declares it does, and that is the source every entry below reports.
EDGE_OF = {"port": "exposes", "image": "references"}


class DeclaredError(ValueError):
    """The store cannot answer the question; the message names what is missing."""


def _json_attrs(raw) -> dict:
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _source(path, line) -> dict | None:
    if not path:
        return None
    return {"path": path, "line": line if isinstance(line, int) else None}


def _observed(key) -> bool:
    return isinstance(key, str) and ":observed:" in key


def _repos(conn) -> list[str]:
    rows = conn.execute("SELECT DISTINCT repo FROM nodes WHERE repo IS NOT NULL AND repo <> ''")
    found = {row["repo"] for row in rows}
    rows = conn.execute("SELECT DISTINCT repo FROM files WHERE repo IS NOT NULL AND repo <> ''")
    found |= {row["repo"] for row in rows}
    return sorted(found)


def _declared_services(conn, repo: str) -> list[dict]:
    rows = conn.execute(
        "SELECT key, name, path, line, attrs FROM nodes"
        " WHERE kind = 'service' AND repo = ? ORDER BY name, key",
        (repo,),
    ).fetchall()
    services = []
    for row in rows:
        if _observed(row["key"]):
            continue
        defines = conn.execute(
            "SELECT provenance, confidence, path, line FROM edges"
            " WHERE dst = ? AND kind = 'defines' ORDER BY src",
            (row["key"],),
        ).fetchone()
        source = _source(row["path"], row["line"])
        if source is None and defines is not None:
            source = _source(defines["path"], defines["line"])
        services.append(
            {
                "name": row["name"],
                "key": row["key"],
                "declared_by": _json_attrs(row["attrs"]).get("source"),
                "source": source,
                "provenance": defines["provenance"] if defines is not None else None,
                "confidence": defines["confidence"] if defines is not None else None,
            }
        )
    return services


def _declared_targets(conn, repo: str, kind: str) -> list[dict]:
    """Ports and images of one repo, with the file and line that declares each one."""
    rows = conn.execute(
        "SELECT e.dst, e.provenance, e.confidence, e.path, e.line, e.attrs,"
        " n.key AS target_key, n.name AS target_name, n.attrs AS target_attrs,"
        " s.kind AS by_kind, s.name AS by_name"
        " FROM edges e JOIN nodes n ON n.key = e.dst"
        " LEFT JOIN nodes s ON s.key = e.src"
        " WHERE e.kind = ? AND n.kind = ? AND n.repo = ? ORDER BY n.name, e.path, e.line, e.src",
        (EDGE_OF[kind], kind, repo),
    ).fetchall()
    entries: list[dict] = []
    seen: set[tuple] = set()
    for row in rows:
        if _observed(row["target_key"]) or _observed(row["by_name"]):
            continue
        attrs = _json_attrs(row["attrs"])
        node_attrs = _json_attrs(row["target_attrs"])
        if kind == "port":
            number = attrs.get("container_port", node_attrs.get("number"))
            protocol = attrs.get("protocol") or node_attrs.get("protocol") or "tcp"
            entry = {
                "number": number if isinstance(number, int) else None,
                "protocol": protocol,
                "declared_by": row["by_name"],
                "declared_kind": row["by_kind"],
                "source": _source(row["path"], row["line"]),
                "provenance": row["provenance"],
                "confidence": row["confidence"],
            }
        else:
            entry = {
                "reference": row["target_name"],
                "key": row["target_key"],
                "used_by": row["by_name"],
                "source": _source(row["path"], row["line"]),
                "provenance": row["provenance"],
                "confidence": row["confidence"],
            }
        marker = json.dumps(entry, sort_keys=True, default=str)
        if marker in seen:
            continue
        seen.add(marker)
        entries.append(entry)
    return entries


def _declared_bindings(conn, repo: str) -> list[dict]:
    """Host side of a published port, as the Compose file writes it."""
    rows = conn.execute(
        "SELECT e.provenance, e.confidence, e.path, e.line, e.attrs,"
        " n.name AS port_name, s.name AS service_name, s.key AS service_key"
        " FROM edges e JOIN nodes n ON n.key = e.dst"
        " LEFT JOIN nodes s ON s.key = e.src"
        " WHERE e.kind = 'exposes' AND n.kind = 'port' AND n.repo = ?"
        " ORDER BY e.path, e.line, e.src, n.name",
        (repo,),
    ).fetchall()
    bindings = []
    for row in rows:
        attrs = _json_attrs(row["attrs"])
        if _observed(row["service_key"]) or ("host_ip" not in attrs and "host_port" not in attrs):
            continue
        number = attrs.get("container_port")
        bindings.append(
            {
                "address": attrs.get("host_ip") or "0.0.0.0",
                "host_port": attrs.get("host_port"),
                "container_port": number if isinstance(number, int) else None,
                "protocol": attrs.get("protocol") or "tcp",
                "service": row["service_name"],
                "source": _source(row["path"], row["line"]),
                "provenance": row["provenance"],
                "confidence": row["confidence"],
            }
        )
    return bindings


def _declared_hosts(conn, repo: str) -> list[dict]:
    rows = conn.execute(
        "SELECT key, name, path, line, attrs FROM nodes WHERE kind = 'host' AND repo = ?"
        " ORDER BY name, key",
        (repo,),
    ).fetchall()
    hosts = []
    for row in rows:
        if _observed(row["key"]):
            continue
        defines = conn.execute(
            "SELECT provenance, confidence, path, line FROM edges"
            " WHERE dst = ? AND kind = 'defines' ORDER BY src",
            (row["key"],),
        ).fetchone()
        source = _source(row["path"], row["line"])
        if source is None and defines is not None:
            source = _source(defines["path"], defines["line"])
        attrs = _json_attrs(row["attrs"])
        hosts.append(
            {
                "name": row["name"],
                "key": row["key"],
                "source": source,
                "provenance": defines["provenance"] if defines is not None else None,
                "confidence": defines["confidence"] if defines is not None else None,
                "attrs": {key: value for key, value in sorted(attrs.items()) if key != "env"},
            }
        )
    return hosts


def _count(conn, sql: str, params: tuple = ()) -> int:
    row = conn.execute(sql, params).fetchone()
    return int(row[0]) if row and row[0] is not None else 0


def _counts(conn, repos: list[dict]) -> dict:
    """Store-wide counts, the ones the hub shows. Observed nodes are included on purpose."""
    return {
        "repositories": len({row["repo"] for row in conn.execute(
            "SELECT DISTINCT repo FROM nodes WHERE repo IS NOT NULL AND repo <> ''"
        )}),
        "files": _count(conn, "SELECT COUNT(*) FROM files"),
        "nodes": _count(conn, "SELECT COUNT(*) FROM nodes"),
        "edges": _count(conn, "SELECT COUNT(*) FROM edges"),
        "dependencies": _count(conn, "SELECT COUNT(*) FROM nodes WHERE kind = 'dependency'"),
        "endpoints": _count(conn, "SELECT COUNT(*) FROM nodes WHERE kind = 'endpoint'"),
        "advisories": _count(conn, "SELECT COUNT(*) FROM nodes WHERE kind = 'vulnerability'"),
        "hosts": _count(conn, "SELECT COUNT(*) FROM nodes WHERE kind = 'host'"),
        "services": _count(conn, "SELECT COUNT(*) FROM nodes WHERE kind = 'service'"),
        "declared_ports": sum(len(repo["ports"]) for repo in repos),
        "declared_images": sum(len(repo["images"]) for repo in repos),
        "declared_bindings": sum(len(repo["bindings"]) for repo in repos),
    }


def build_declared(graph: Graph) -> dict:
    """The declared inventory document for one store. Reads only, deterministic bytes."""
    conn = graph.conn
    repos = []
    for name in _repos(conn):
        repos.append(
            {
                "repo": name,
                "services": _declared_services(conn, name),
                "ports": _declared_targets(conn, name, "port"),
                "images": _declared_targets(conn, name, "image"),
                "bindings": _declared_bindings(conn, name),
                "hosts": _declared_hosts(conn, name),
            }
        )
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": APP, "version": __version__, "ontology": ONTOLOGY_VERSION},
        "store": {"content_sha256": store_content_sha256(graph), STORE_METHOD: METHOD_SHA256},
        "coverage": {"iac_read": list(IAC_READ), "iac_not_read": list(IAC_NOT_READ)},
        "limits": list(LIMITS),
        "counts": _counts(conn, repos),
        "repos": repos,
    }


def declared_text(document: dict) -> str:
    """The document as bytes-stable text: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def add_commands(sub) -> None:
    """Register `declared` on the main parser's subparsers."""
    p_dec = sub.add_parser(
        "declared",
        help="write the declared inventory (Photophore contract 1.0): services, ports, images, bindings",
    )
    p_dec.add_argument("--out", help="write the JSON document here")
    p_dec.add_argument("--json", action="store_true", help="print the document (contract 1.0)")


def _cmd_declared(args) -> int:
    if not Path(args.db).exists():
        print(f"phrour-repograph: no database at {args.db}", file=sys.stderr)
        print(f"next: phrour-repograph --db {args.db} index PATH", file=sys.stderr)
        return 2
    graph = Graph.open_readonly(args.db)
    try:
        document = build_declared(graph)
    finally:
        graph.close()
    text = declared_text(document)
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    if args.json:
        sys.stdout.write(text)
        return 0
    counts = document["counts"]
    for repo in document["repos"]:
        print(
            f"{printable(repo['repo'])}: {len(repo['services'])} service(s),"
            f" {len(repo['ports'])} port(s), {len(repo['images'])} image(s),"
            f" {len(repo['bindings'])} binding(s), {len(repo['hosts'])} host(s)"
        )
    print(
        f"{counts['repositories']} repo(s), {counts['files']} file(s),"
        f" {counts['nodes']} node(s), {counts['edges']} edge(s),"
        f" {counts['advisories']} advisory node(s)"
    )
    print("not read: " + ", ".join(document["coverage"]["iac_not_read"]))
    if args.out:
        print(f"wrote {args.out}")
    return 0


COMMANDS = {"declared": _cmd_declared}
