"""The ExploitGraph bridge: the reach document out, ExploitGraph findings back in.

`build_reach` answers, per third-party package: which modules import it, which functions use
a name from it, and the shortest chains from an HTTP endpoint or an entrypoint function to it.
`import_findings` reads ExploitGraph output into `vulnerability` nodes and `affects` edges.
The contract is docs/exploitgraph-bridge.md; change both repositories together.

Read-only on the code: nothing here runs, imports or fetches what it describes. Output is
deterministic: sorted lists, no wall clock, the same store gives the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import deque
from pathlib import Path

from . import __version__, pydeps
from .graph import Graph
from .storelock import LockTimeout, writer_lock
from .indexers.python_indexer import _is_test_file
from .model import ONTOLOGY_VERSION, Edge, Node, printable

SCHEMA = "phrour-repograph.reach"
SCHEMA_VERSION = "1.0"
MAX_DEPTH = 8
MAX_CHAINS = 20
COVERED_ECOSYSTEMS = ["PyPI"]
CALL_USES = {"call", "decorator", "match"}
_FOLLOW = {"handles", "calls", "references", "imports"}
_LEVELS = ["endpoint-call", "endpoint-import", "entrypoint-call", "entrypoint-import", "imported", "test-only"]

LIMITS = [
    "Static evidence only: no code was run, and no vulnerability was tested.",
    "A 'call' chain shows that a function uses a name from the package, not that the vulnerable function is called.",
    "An 'import' chain shows that a module which imports the package is loaded; many packages run code at import.",
    "Dynamic imports (importlib, __import__), star imports and plugin entry points are not seen.",
    "Starts are endpoints the web indexer knows and functions with attrs.entrypoint; an unknown framework gives no start.",
    "The import-name to distribution mapping is proven only by a manifest in the repository (mapping.basis 'declared').",
]


class BridgeError(ValueError):
    """Bad input for the bridge: the message names what is wrong."""


# -- hashes -----------------------------------------------------------------------------------


def store_content_sha256(graph: Graph) -> str:
    data = json.dumps(graph.export(), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def file_set(graph: Graph, repo: str) -> tuple[int, str]:
    rows = graph.conn.execute("SELECT path, sha256 FROM files WHERE repo = ? ORDER BY path", (repo,)).fetchall()
    digest = hashlib.sha256()
    for path, sha in rows:
        digest.update(f"{path}\t{sha}\n".encode("utf-8"))
    return len(rows), digest.hexdigest()


# -- reach --------------------------------------------------------------------------------------


def _pick_repo(graph: Graph, repo: str | None) -> str:
    repos = [row[0] for row in graph.conn.execute("SELECT DISTINCT repo FROM files ORDER BY repo")]
    if repo:
        if repo not in repos:
            raise BridgeError(f"repository {repo!r} is not in the store (have: {', '.join(repos) or 'none'})")
        return repo
    if len(repos) != 1:
        raise BridgeError(f"the store holds {len(repos)} repositories; name one with --repo ({', '.join(repos)})")
    return repos[0]


def _attrs(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _basis(kind: str, attrs: dict) -> str:
    if kind == "defined_in":
        return "reverse of a defines edge: the code lives in this module, so the module is loaded"
    parts = []
    for field in ("recipe", "heuristic", "note", "mapping"):
        if attrs.get(field):
            parts.append(f"{field}={attrs[field]}")
    return "; ".join(parts) or "literal in source"


def _is_call_use(attrs: dict) -> bool:
    return any(entry.get("use") in CALL_USES for entry in attrs.get("cands", []) if isinstance(entry, dict))


def _hop(src: str, dst: str, kind: str, row: dict, attrs: dict, provenance=None, confidence=None) -> dict:
    return {
        "src": src,
        "dst": dst,
        "kind": kind,
        "provenance": provenance or row["provenance"],
        "confidence": float(row["confidence"] if confidence is None else confidence),
        "path": row.get("path") or None,
        "line": row.get("line"),
        "basis": _basis(kind, attrs),
    }


def build_reach(
    graph: Graph, repo: str | None = None, max_depth: int = MAX_DEPTH, *, store_sha256: str | None = None
) -> dict:
    """The reach document for one repository of the store (contract 1.0).

    `store_sha256` lets a caller that builds many documents from one unchanged store hash it once.
    """
    if max_depth < 1:
        raise BridgeError("max depth must be 1 or more")
    repo = _pick_repo(graph, repo)
    nodes = {
        row["key"]: dict(row)
        for row in graph.conn.execute("SELECT key, kind, name, path, line, attrs FROM nodes WHERE repo = ?", (repo,))
    }
    deps = {
        row["key"]: dict(row)
        for row in graph.conn.execute(
            "SELECT key, kind, name, path, line, attrs FROM nodes WHERE kind = 'dependency' AND key LIKE 'dependency:pypi:%'"
        )
    }
    rows = [
        dict(row)
        for row in graph.conn.execute(
            "SELECT e.src, e.dst, e.kind, e.provenance, e.confidence, e.path, e.line, e.attrs "
            "FROM edges e JOIN nodes n ON n.key = e.src WHERE n.repo = ? "
            "ORDER BY e.src, e.dst, e.kind, e.path",
            (repo,),
        )
    ]

    # Traversal graph: stored edges we follow, plus `defined_in` (reverse defines).
    adjacency: dict[str, list[dict]] = {}
    into_dep: dict[str, list[dict]] = {}
    importers: dict[str, list[dict]] = {}
    uses: dict[str, list[dict]] = {}

    def add(hop: dict, call_use: bool = False) -> None:
        hop = dict(hop)
        if hop["dst"] in deps:
            hop["_call"] = call_use
            into_dep.setdefault(hop["dst"], []).append(hop)
        else:
            adjacency.setdefault(hop["src"], []).append(hop)

    for row in rows:
        src, dst, kind = row["src"], row["dst"], row["kind"]
        attrs = _attrs(row["attrs"])
        src_node = nodes.get(src)
        if src_node is None or src_node["kind"] == "test":
            continue
        if dst not in nodes and dst not in deps:
            continue
        if kind == "defines":
            dst_node = nodes.get(dst)
            if dst_node and src_node["kind"] in {"module", "class"} and dst_node["kind"] in {"function", "class"}:
                add(_hop(dst, src, "defined_in", row, attrs, provenance="observed", confidence=1.0))
            continue
        if kind not in _FOLLOW:
            continue
        if kind == "calls" and attrs.get("note") == "same-module call":
            caller = attrs.get("caller")
            if not caller or caller not in nodes:
                continue  # no caller recorded: following the module would link every function
            add(_hop(caller, dst, kind, row, attrs))
            continue
        if dst in deps:
            if kind == "imports" and src_node["kind"] == "module":
                importers.setdefault(dst, []).append(
                    {
                        "key": src,
                        "path": row.get("path") or src_node.get("path"),
                        "line": row.get("line"),
                        "provenance": row["provenance"],
                        "confidence": float(row["confidence"]),
                        "test_only": _is_test_file(src_node.get("path") or ""),
                        "_attrs": attrs,
                    }
                )
            elif kind == "references" and src_node["kind"] == "function":
                for entry in attrs.get("cands", []):
                    if not isinstance(entry, dict):
                        continue
                    uses.setdefault(dst, []).append(
                        {
                            "key": src,
                            "path": row.get("path") or src_node.get("path"),
                            "line": entry.get("line"),
                            "name": entry.get("attribute") or entry.get("symbol"),
                            "use": entry.get("use"),
                            "confidence": float(row["confidence"]),
                        }
                    )
            call_use = kind == "references" and src_node["kind"] == "function" and _is_call_use(attrs)
            add(_hop(src, dst, kind, row, attrs), call_use=call_use)
            continue
        add(_hop(src, dst, kind, row, attrs))

    for hops in adjacency.values():
        hops.sort(key=lambda h: (h["dst"], h["kind"], h["path"] or "", h["line"] or 0))

    starts = []
    for key, node in sorted(nodes.items()):
        attrs = _attrs(node["attrs"])
        if node["kind"] == "endpoint":
            starts.append((key, "endpoint", node))
        elif node["kind"] == "function" and attrs.get("entrypoint") and not attrs.get("test_file"):
            starts.append((key, "entrypoint", node))

    chains: dict[str, list[dict]] = {}
    for start_key, start_kind, start_node in starts:
        parent: dict[str, dict | None] = {start_key: None}
        dist = {start_key: 0}
        queue = deque([start_key])
        while queue:
            current = queue.popleft()
            if dist[current] >= max_depth - 1:
                continue
            for hop in adjacency.get(current, []):
                if hop["dst"] in dist:
                    continue
                dist[hop["dst"]] = dist[current] + 1
                parent[hop["dst"]] = hop
                queue.append(hop["dst"])
        start_ref = {"key": start_key, "kind": start_kind, "name": start_node["name"]}
        for dep, incoming in into_dep.items():
            best: dict[str, tuple] = {}
            for hop in incoming:
                if hop["src"] not in dist:
                    continue
                grade = "call" if hop["_call"] else "import"
                if hop["kind"] == "references" and not hop["_call"]:
                    grade = "import"
                rank = (dist[hop["src"]], hop["src"], hop["kind"], hop["line"] or 0)
                if grade not in best or rank < best[grade][0]:
                    best[grade] = (rank, hop)
            for grade, (_, last) in best.items():
                trail = [last]
                node = last["src"]
                while parent.get(node) is not None:
                    trail.append(parent[node])
                    node = parent[node]["src"]
                trail.reverse()
                edges = [{k: v for k, v in hop.items() if not k.startswith("_")} for hop in trail]
                confidence = 1.0
                for hop in edges:
                    confidence *= hop["confidence"]
                chains.setdefault(dep, []).append(
                    {
                        "start": start_ref,
                        "grade": grade,
                        "length": len(edges),
                        "confidence": round(confidence, 4),
                        "provenance": "inferred" if any(h["provenance"] == "inferred" for h in edges) else "observed",
                        "edges": edges,
                    }
                )

    packages = []
    for dep in sorted(importers):
        node = deps[dep]
        found = sorted(importers[dep], key=lambda i: (i["path"] or "", i["line"] or 0, i["key"]))
        strongest = max(found, key=lambda i: (i["confidence"], i["key"]))["_attrs"]
        mapping = {
            "basis": strongest.get("mapping"),
            "provenance": max(found, key=lambda i: i["confidence"])["provenance"],
            "confidence": max(i["confidence"] for i in found),
            "declared_in": sorted(set(strongest.get("declared_in") or [])),
            "version": strongest.get("version"),
        }
        # Exposure first, then grade: an endpoint import outranks an entrypoint call.
        dep_chains = sorted(
            chains.get(dep, []),
            key=lambda c: (
                _LEVELS.index(f"{c['start']['kind']}-{c['grade']}"),
                c["length"],
                -c["confidence"],
                c["start"]["key"],
            ),
        )
        if dep_chains:
            evidence = f"{dep_chains[0]['start']['kind']}-{dep_chains[0]['grade']}"
        elif any(not i["test_only"] for i in found):
            evidence = "imported"
        else:
            evidence = "test-only"
        name = node["name"]
        packages.append(
            {
                "ecosystem": pydeps.ECOSYSTEM,
                "name": name,
                "key": dep,
                "purl": f"pkg:pypi/{name}",
                "import_names": sorted({i["_attrs"].get("import", "").split(".")[0] for i in found} - {""}),
                "mapping": mapping,
                "evidence": evidence,
                "importers": [{k: v for k, v in i.items() if not k.startswith("_")} for i in found],
                "uses": sorted(uses.get(dep, []), key=lambda u: (u["path"] or "", u["line"] or 0, u["key"], u["name"] or "")),
                "chains": dep_chains[:MAX_CHAINS],
                "chains_total": len(dep_chains),
            }
        )

    count, files_sha = file_set(graph, repo)
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": "phrour-repograph", "version": __version__, "ontology": ONTOLOGY_VERSION},
        "repo": repo,
        "store": {
            "content_sha256": store_sha256 or store_content_sha256(graph),
            "method": "sha256 over Graph.export() as JSON, sort_keys, separators (',', ':')",
        },
        "files": {
            "count": count,
            "sha256": files_sha,
            "method": "sha256 over '<path>\\t<sha256>\\n' per indexed file of the repo, sorted by path",
        },
        "coverage": {
            "ecosystems": list(COVERED_ECOSYSTEMS),
            "languages": ["python"],
            "start_kinds": ["endpoint", "entrypoint"],
            "max_depth": max_depth,
        },
        "starts": [
            {"key": key, "kind": kind, "name": node["name"], "path": node["path"], "line": node["line"]}
            for key, kind, node in starts
        ],
        "packages": packages,
        "limits": list(LIMITS),
    }


# -- import-findings ----------------------------------------------------------------------------

_VULN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$")


def _ecosystem(finding: dict) -> str | None:
    eco = finding.get("ecosystem")
    if isinstance(eco, str) and eco.strip():
        return eco.strip()
    purl = finding.get("purl")
    if isinstance(purl, str) and purl.startswith("pkg:pypi/"):
        return pydeps.ECOSYSTEM
    return None


def _read_findings(document) -> tuple[str, list[dict], dict]:
    """(format, findings, meta) from `assess --json` output or an ExploitGraph SEF record."""
    if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
        raise BridgeError("not ExploitGraph output: no 'findings' list")
    if "schema_version" in document:
        if document.get("project") != "exploitgraph":
            raise BridgeError("SEF record is not from ExploitGraph (project is not 'exploitgraph')")
        analysis = document.get("analysis") or {}
        meta = {
            "engine_version": analysis.get("engine_version"),
            "record_id": document.get("record_id"),
        }
        findings = []
        for item in document["findings"]:
            details = item.get("details") if isinstance(item, dict) else None
            if isinstance(details, dict) and details.get("vuln_id"):
                findings.append(dict(details, summary=None))
        return "sef", findings, meta
    findings = [item for item in document["findings"] if isinstance(item, dict)]
    return "assess-json", findings, {"engine_version": None, "record_id": None}


MAX_IMPORT_BYTES = 32 * 1024 * 1024


def import_findings(graph: Graph, path: str | Path) -> dict:
    """Replace the previous ExploitGraph import with the findings in `path`."""
    source = Path(path)
    try:
        size = source.stat().st_size
    except OSError as exc:
        raise BridgeError(f"{source}: cannot read: {exc}") from exc
    if size > MAX_IMPORT_BYTES:
        raise BridgeError(f"{source}: {size} bytes, over the {MAX_IMPORT_BYTES} byte limit")
    raw = source.read_bytes()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BridgeError(f"{source}: not JSON: {exc}") from exc
    fmt, findings, meta = _read_findings(document)
    digest = hashlib.sha256(raw).hexdigest()
    provenance = {
        "source": "exploitgraph",
        "source_file": source.name,
        "source_sha256": digest,
        "source_format": fmt,
        "engine_version": meta["engine_version"],
        "record_id": meta["record_id"],
    }
    skipped: list[dict] = []
    vulns: dict[str, Node] = {}
    affects: list[Edge] = []
    new_deps: dict[str, Node] = {}
    for finding in findings:
        vuln_id = finding.get("vuln_id")
        package = finding.get("package")
        if not isinstance(vuln_id, str) or not _VULN_ID.match(vuln_id):
            skipped.append({"vuln_id": str(vuln_id)[:128], "package": str(package)[:214], "reason": "bad advisory id"})
            continue
        if not isinstance(package, str) or not package.strip() or len(package) > 214:
            skipped.append({"vuln_id": vuln_id, "package": str(package)[:214], "reason": "bad package name"})
            continue
        eco = _ecosystem(finding)
        if eco is None:
            skipped.append({"vuln_id": vuln_id, "package": package, "reason": "no ecosystem"})
            continue
        dep = pydeps.dependency_key(package, eco)
        vuln_key = f"vulnerability:osv:{vuln_id}"
        summary = finding.get("summary")
        vulns.setdefault(
            vuln_key,
            Node(
                kind="vulnerability",
                key=vuln_key,
                name=vuln_id,
                repo="",
                path=None,
                attrs=dict(provenance, summary=summary[:200] if isinstance(summary, str) else None),
            ),
        )
        evidence = finding.get("code_evidence")
        level = evidence.get("level") if isinstance(evidence, dict) else None
        affects.append(
            Edge(
                src=vuln_key,
                dst=dep,
                kind="affects",
                provenance="inferred",
                confidence=0.9,
                attrs=dict(
                    provenance,
                    basis=(
                        "ExploitGraph matched the installed version against an OSV range; "
                        "the package is matched to this key by normalised name"
                    ),
                    ecosystem=eco,
                    package=package,
                    installed_version=finding.get("installed_version"),
                    classification=finding.get("classification"),
                    services=list(finding.get("services") or []),
                    code_evidence=level,
                ),
            )
        )
        if dep not in new_deps:
            name = dep.split(":", 2)[2]
            new_deps[dep] = Node(
                kind="dependency",
                key=dep,
                name=name,
                repo="",
                path=None,
                attrs={
                    "ecosystem": eco,
                    "purl": finding.get("purl") if isinstance(finding.get("purl"), str) else None,
                    "source": "exploitgraph",
                    "source_sha256": digest,
                },
            )

    created = 0
    with graph.conn:
        conn = graph.conn
        conn.execute(
            "DELETE FROM edges WHERE kind = 'affects' AND json_extract(attrs, '$.source') = 'exploitgraph'"
        )
        conn.execute(
            "DELETE FROM nodes WHERE kind = 'vulnerability' AND json_extract(attrs, '$.source') = 'exploitgraph'"
        )
        conn.execute(
            "DELETE FROM nodes WHERE kind = 'dependency' AND json_extract(attrs, '$.source') = 'exploitgraph' "
            "AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.dst = nodes.key)"
        )
        for key, node in sorted(new_deps.items()):
            if graph.get(key) is None:
                graph.upsert_node(node)
                created += 1
        for _, node in sorted(vulns.items()):
            graph.upsert_node(node)
        for edge in sorted(affects, key=lambda e: (e.src, e.dst)):
            graph.upsert_edge(edge)
    return {
        "source": str(source),
        "sha256": digest,
        "format": fmt,
        "findings": len(findings),
        "vulnerabilities": len(vulns),
        "affects": len({(e.src, e.dst) for e in affects}),
        "created_dependencies": created,
        "skipped": skipped,
    }


# -- CLI ----------------------------------------------------------------------------------------


def add_commands(sub) -> None:
    """Register `reach` and `import-findings` on the main parser's subparsers."""
    p_reach = sub.add_parser("reach", help="third-party packages and the chains that reach them (ExploitGraph input)")
    p_reach.add_argument("--repo", help="repository name, when the store holds more than one")
    p_reach.add_argument("--out", help="write the JSON document here")
    p_reach.add_argument("--max-depth", type=int, default=MAX_DEPTH)
    p_reach.add_argument("--json", action="store_true", help="print the reach document (contract 1.0)")

    p_imp = sub.add_parser("import-findings", help="read ExploitGraph findings into vulnerability nodes")
    p_imp.add_argument("file", help="exploit-graph assess --json output, or its SEF record")
    p_imp.add_argument("--json", action="store_true")


def _missing_db(args) -> int:
    print(f"phrour-repograph: no database at {args.db}", file=sys.stderr)
    print(f"next: phrour-repograph --db {args.db} index PATH", file=sys.stderr)
    return 2


def _cmd_reach(args) -> int:
    if not Path(args.db).exists():
        return _missing_db(args)
    graph = Graph.open_readonly(args.db)
    try:
        document = build_reach(graph, args.repo, args.max_depth)
    except BridgeError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    finally:
        graph.close()
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    if args.json:
        sys.stdout.write(text)
        return 0
    print(f"{len(document['packages'])} third-party package(s) in {printable(document['repo'])}, "
          f"{len(document['starts'])} start(s)")
    for package in document["packages"]:
        line = f"{package['evidence']:<17} {printable(package['name'])}  importers: {len(package['importers'])}"
        if package["chains"]:
            chain = package["chains"][0]
            line += f"  via {printable(chain['start']['name'])} ({chain['grade']}, {chain['length']} edges, {chain['confidence']})"
        print(line)
    if args.out:
        print(f"wrote {args.out}")
    print(f"next: exploit-graph assess --sbom SBOM --osv OSV --repograph {args.out or 'REACH.json'}")
    return 0


def _cmd_import_findings(args) -> int:
    if not Path(args.db).exists():
        return _missing_db(args)
    try:
        # An import replaces nodes and edges: it is a writer and must queue behind `watch` and
        # `index`, or a concurrent index can leave its `affects` edges pointing at no node.
        with writer_lock(Path(args.db)):
            graph = Graph(args.db)
            try:
                summary = import_findings(graph, args.file)
            finally:
                graph.close()
    except (BridgeError, OSError, LockTimeout) as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    print(
        f"imported {summary['vulnerabilities']} advisory node(s) and {summary['affects']} affects edge(s) "
        f"from {printable(summary['source'])} ({summary['format']}, sha256 {summary['sha256'][:12]})"
    )
    for item in summary["skipped"]:
        print(f"skipped {printable(item['vuln_id'])} {printable(item['package'])}: {item['reason']}")
    print(f"next: phrour-repograph --db {args.db} query --kind vulnerability")
    return 0


COMMANDS = {"reach": _cmd_reach, "import-findings": _cmd_import_findings}
