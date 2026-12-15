"""Command line interface for PhrourRepograph.

Every command that prints a result supports --json. Exit codes: 0 success, 1 a finding or a
failure the caller asked for, 2 a usage error.
"""

from __future__ import annotations

import argparse
import shlex
import json
import sys
import warnings
from pathlib import Path

from .private import set_private_umask
from . import (
    __version__,
    bridge,
    cli_history,
    cli_live,
    cli_review,
    declared,
    photophore_bridge,
)
from .graph import Graph, UncheckpointedStore
from .impact import HIGHLIGHT_KINDS, analyze, changed_files_from_git, is_security_highlight
from .index import canonical_path, index_repository, index_workspace, iter_files, repo_identity, sha256_file
from .trust import TrustConfig, TrustConfigError, load_trust
from .model import printable
from .paths import relative_path
from .recipes import detections, tests_for, uncovered
from .report import build_record, write_record
from .select_tests import select as select_tests

DEFAULT_DB = ".phrour-repograph/graph.db"


def _emit(data, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True, default=str))


def _node_line(node: dict) -> str:
    where = node.get("path") or ""
    if node.get("line"):
        where = f"{where}:{node['line']}"
    return f"{node['kind']:<12} {printable(str(node['name']))}  {printable(where)}".rstrip()


def _split_paths(text: str | None) -> list[str]:
    if not text:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


def _repo_relative(files: list[str], root: Path) -> list[str]:
    """Accept what a person pastes: an absolute path inside the repo, or Windows backslashes.

    Node paths in the graph are repo-relative and use "/". An absolute path outside the repo is
    kept as given, so the miss stays visible instead of silently matching another file.
    """
    out = []
    for raw in files:
        candidate = Path(raw)
        if candidate.is_absolute():
            try:
                candidate = relative_path(candidate, root)
            except (ValueError, OSError):
                pass  # outside the repo: kept as given, so the miss stays visible
        out.append(str(candidate).replace("\\", "/"))
    return out


def _confidence(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a number: {text}") from exc
    if not 0.0 <= value <= 1.0:
        raise argparse.ArgumentTypeError("confidence must be between 0 and 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phrour-repograph",
        description="Persistent cybersecurity code and infrastructure graph.",
    )
    parser.add_argument(
        "--db", default=DEFAULT_DB, help="graph database path (default: the per-user store)"
    )
    parser.add_argument("--version", action="version", version=f"phrour-repograph {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create the graph database")
    p_init.add_argument("--json", action="store_true")

    p_index = sub.add_parser("index", help="index a repository")
    p_index.add_argument("path", nargs="?", default=".")
    p_index.add_argument("--json", action="store_true")
    p_index.add_argument("--force", action="store_true", help="reindex unchanged files")
    p_index.add_argument("--now", help="timestamp to record, RFC 3339")
    p_index.add_argument(
        "--workspace",
        action="store_true",
        help="index every child git repository under the path as its own repo",
    )
    p_index.add_argument("--verbose", action="store_true", help="list per-file parse errors")
    p_index.add_argument(
        "--repo",
        help="name this checkout with, instead of the directory name (keeps same-named checkouts apart)",
    )
    _add_trust_flags(p_index)

    p_det = sub.add_parser("detections", help="rules that detect one technique")
    p_det.add_argument("technique", help="a MITRE id such as T1059, or a full technique key")
    p_det.add_argument("--json", action="store_true")

    p_uncovered = sub.add_parser("uncovered", help="modules that no test imports")
    p_uncovered.add_argument("--limit", type=int, default=100, help="maximum modules to list")
    p_uncovered.add_argument("--json", action="store_true")

    p_tests_for = sub.add_parser("tests-for", help="tests that reach one node")
    p_tests_for.add_argument("key", help="a graph key, for example file:repo:src/auth.py")
    p_tests_for.add_argument("--depth", type=int, default=3, help="walk depth from each test")
    p_tests_for.add_argument("--json", action="store_true")

    p_stats = sub.add_parser("stats", help="show graph counts")
    p_stats.add_argument("--json", action="store_true")

    p_doctor = sub.add_parser(
        "doctor", help="explain why a store or the UI is not working (read-only)"
    )
    p_doctor.add_argument(
        "--db",
        default=argparse.SUPPRESS,
        help="graph database path (overrides --db before the command)",
    )
    p_doctor.add_argument("--port", type=int, help="check that 127.0.0.1:PORT is free")
    p_doctor.add_argument("--json", action="store_true")

    p_query = sub.add_parser("query", help="find nodes")
    p_query.add_argument("--kind")
    p_query.add_argument("--name")
    p_query.add_argument("--path")
    p_query.add_argument("--repo")
    p_query.add_argument("--limit", type=int, default=200)
    p_query.add_argument("--json", action="store_true")

    p_search = sub.add_parser("search", help="full-text search over node name, path and attrs")
    p_search.add_argument("text")
    p_search.add_argument("--repo")
    p_search.add_argument("--limit", type=int, default=50)
    p_search.add_argument(
        "--semantic", action="store_true",
        help="rank by the side index from `embed` (results are labelled ranked)",
    )
    p_search.add_argument("--json", action="store_true")

    p_trace = sub.add_parser("trace", help="walk out from one node")
    p_trace.add_argument("key")
    p_trace.add_argument("--depth", type=int, default=2)
    p_trace.add_argument("--min-confidence", type=_confidence, default=0.0, help="skip edges below this confidence")
    p_trace.add_argument("--json", action="store_true")

    p_prov = sub.add_parser(
        "provenance",
        help="show why the store believes one node exists: file record, edges, run info",
    )
    p_prov.add_argument("key", help="a graph key, for example service:repo:default/api")
    p_prov.add_argument("--json", action="store_true")

    p_paths = sub.add_parser("paths", help="find paths between two nodes")
    p_paths.add_argument("src")
    p_paths.add_argument("dst")
    p_paths.add_argument("--max-depth", type=int, default=4)
    p_paths.add_argument("--limit", type=int, default=20)
    p_paths.add_argument("--min-confidence", type=_confidence, default=0.0, help="skip edges below this confidence")
    p_paths.add_argument("--json", action="store_true")

    p_impact = sub.add_parser("impact", help="analyse a change set")
    p_impact.add_argument("path", nargs="?", default=".")
    source = p_impact.add_mutually_exclusive_group()
    source.add_argument("--since", help="git ref to diff against, for example HEAD~1")
    source.add_argument("--files", help="comma separated repo-relative paths")
    p_impact.add_argument("--depth", type=int, default=2)
    p_impact.add_argument("--min-confidence", type=_confidence, default=0.0, help="skip edges below this confidence")
    p_impact.add_argument("--refresh", action="store_true", help="index the repository into the database first, then analyse")
    p_impact.add_argument("--no-index", action="store_true", help="deprecated: analysis is read-only without --refresh; kept one minor")
    _add_trust_flags(p_impact)
    p_impact.add_argument("--json", action="store_true")
    p_impact.add_argument("--record", help="write a SEF record to this path")

    p_tests = sub.add_parser("select-tests", help="pick tests that reach changed files")
    p_tests.add_argument("path", nargs="?", default=".")
    p_tests.add_argument("--files", help="comma separated repo-relative paths")
    p_tests.add_argument("--changed", action="append", default=[], help="changed node key, repeatable")
    p_tests.add_argument("--refresh", action="store_true", help="index the repository into the database first, then select")
    _add_trust_flags(p_tests)
    p_tests.add_argument("--depth", type=int, default=3)
    p_tests.add_argument("--min-confidence", type=_confidence, default=0.0,
                         help="do not follow edges below this confidence (0.9 keeps symbol-level links only)")
    p_tests.add_argument("--json", action="store_true")

    p_lens = sub.add_parser("lens", help="list security-relevant nodes")
    p_lens.add_argument("--repo")
    p_lens.add_argument("--limit", type=int, default=200)
    p_lens.add_argument("--json", action="store_true")

    p_export = sub.add_parser("export", help="export the graph as JSON")
    p_export.add_argument("--out")
    p_export.add_argument("--bundle", help="write a portable single-file SQLite copy here")
    p_export.add_argument("--json", action="store_true")

    p_mcp = sub.add_parser("mcp", help="serve the graph over MCP on stdio")
    p_mcp.add_argument("--json", action="store_true")

    from . import cli_up  # `up` (0.5): registers its parser and its COMMANDS entry
    cli_up.register(sub, COMMANDS)

    bridge.add_commands(sub)
    photophore_bridge.add_commands(sub)
    declared.add_commands(sub)
    cli_live.register(sub)
    cli_history.register(sub)
    cli_review.register(sub)
    return parser


def _cmd_init(args) -> int:
    graph = Graph(args.db)
    graph.close()
    if args.json:
        _emit({"db": str(Path(args.db)), "created": True}, True)
    else:
        print(f"created {args.db}")
        print(f"next: phrour-repograph --db {args.db} index .")
    return 0


def _add_trust_flags(parser) -> None:
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="PATTERN",
        help="skip paths matching this operator-side pattern (repeatable); see docs/trust-model.md",
    )
    parser.add_argument(
        "--trust-file",
        help="extra [trust]/[ignore] TOML layered over the operator config",
    )


def _build_trust(args) -> TrustConfig:
    """Operator config, then --trust-file, then --ignore patterns. Errors exit, never guess."""
    try:
        return load_trust(
            getattr(args, "trust_file", None), list(getattr(args, "ignore", []))
        )
    except TrustConfigError as exc:
        raise SystemExit(f"phrour-repograph: {exc}") from exc
    return TrustConfig()


def _cmd_index(args) -> int:
    try:
        trust = _build_trust(args)
    except SystemExit as exit_exc:
        print(f"phrour-repograph: {exit_exc.args[0] if exit_exc.args else ''}", file=sys.stderr)
        return 2
    from .storelock import writer_lock

    def waiting() -> None:
        print(f"phrour-repograph: another writer holds {args.db}; waiting", file=sys.stderr, flush=True)

    with writer_lock(args.db, on_wait=waiting):
        return _index_locked(args, trust)


def _index_locked(args, trust: TrustConfig) -> int:
    graph = Graph(args.db)
    try:
        if args.workspace:
            if args.repo:
                print("phrour-repograph: --repo names one checkout; drop --workspace to use it", file=sys.stderr)
                return 2
            summaries = index_workspace(graph, Path(args.path), now=args.now, force=args.force, trust=trust)
        else:
            summaries = [
                index_repository(
                    graph, Path(args.path), now=args.now, force=args.force, repo=args.repo, trust=trust
                ).as_dict()
            ]
    except (NotADirectoryError, OSError) as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        print("next: phrour-repograph index <existing directory>", file=sys.stderr)
        return 2
    finally:
        graph.close()
    if args.json:
        _emit(summaries if args.workspace else summaries[0], True)
        return 0
    if not summaries:
        print(f"no git repositories found under {Path(args.path).resolve()}")
        return 1
    for data in summaries:
        ignored = f", {data.get('skipped_ignore', 0)} ignored" if data.get("skipped_ignore") else ""
        print(
            f"indexed {data['indexed']} of {data['files']} files in {data['repo']} "
            f"({data['unchanged']} unchanged, {data['nodes']} nodes, {data['edges']} edges{ignored})"
        )
        if data.get("warning"):
            print(f"warning: {data['warning']}", file=sys.stderr)
        if data["failed"]:
            print(
                f"warning: {data['failed']} file(s) failed to parse; add --verbose for the list",
                file=sys.stderr,
            )
            if args.verbose:
                for message in data["errors"]:
                    print(f"  parse error: {printable(message)}", file=sys.stderr)
    print(f"next: phrour-repograph --db {args.db} stats")
    return 0


def _cmd_detections(args) -> int:
    graph = Graph(args.db)
    try:
        data = detections(graph, args.technique)
    finally:
        graph.close()
    if args.json:
        _emit(data, True)
    else:
        if not data["known"]:
            print(f"unknown technique: {printable(str(data['technique']))}")
            print("next: phrour-repograph query --kind technique")
            return 1
        print(f"{len(data['rules'])} rule(s) detect {data['technique']}")
        for rule in data["rules"]:
            print(f"  {_node_line(rule)}")
    return 0 if data["known"] else 1


def _cmd_uncovered(args) -> int:
    graph = Graph(args.db)
    try:
        data = uncovered(graph, limit=args.limit)
    finally:
        graph.close()
    if args.json:
        _emit(data, True)
    else:
        print(
            f"{data['uncovered']} of {data['modules']} modules are imported by no test "
            f"(static lower bound)"
        )
        for item in data["items"]:
            print(f"  {_node_line(item)}  ({item['functions']} definitions)")
        if data["uncovered"] > data["shown"]:
            print(f"  ... {data['uncovered'] - data['shown']} more, raise --limit")
    return 0


def _cmd_tests_for(args) -> int:
    graph = Graph(args.db)
    try:
        data = tests_for(graph, args.key, max_depth=args.depth)
    finally:
        graph.close()
    if args.json:
        _emit(data, True)
    else:
        if not data["known"]:
            print(f"unknown key: {printable(str(data['key']))}")
            return 1
        print(f"{len(data['tests'])} test(s) reach {printable(str(data['key']))}")
        for test in data["tests"]:
            print(f"  {printable(test['name'])}  {' -> '.join(printable(v) for v in test['via'])}")
    if not data["known"]:
        return 1
    return 0 if data["tests"] else 1


def _cmd_stats(args) -> int:
    graph = Graph(args.db)
    try:
        data = graph.stats()
    finally:
        graph.close()
    if args.json:
        _emit(data, True)
    else:
        print(f"files {data['files']}  ontology {data['ontology']}")
        for kind, count in data["nodes"].items():
            print(f"node {kind:<14} {count}")
        for kind, count in data["edges"].items():
            print(f"edge {kind:<14} {count}")
        print(f"next: phrour-repograph --db {args.db} query --kind function")
    return 0


def _cmd_doctor(args) -> int:
    from .doctor import run

    db = getattr(args, "db", None) or DEFAULT_DB
    report = run(db, port=getattr(args, "port", None))
    if args.json:
        _emit(report, True)
    else:
        for check in report["checks"]:
            print(f"{check['status']:<4} {check['name']:<8} {check['detail']}")
    return report["exit_code"]


def _cmd_query(args) -> int:
    graph = Graph(args.db)
    try:
        nodes = graph.query(
            kind=args.kind,
            name=args.name,
            path=args.path,
            repo=args.repo,
            limit=args.limit,
        )
    finally:
        graph.close()
    if args.json:
        _emit(nodes, True)
    else:
        for node in nodes:
            print(_node_line(node))
        print(f"{len(nodes)} node(s). next: phrour-repograph --db {args.db} trace <key>")
    return 0


def _cmd_search(args) -> int:
    if args.semantic:
        from .cli_live import semantic_search
        from .vectors import VectorError

        try:
            nodes = semantic_search(args.db, args.text, args.limit)
        except (VectorError, FileNotFoundError) as exc:
            print(f"phrour-repograph: {exc}", file=sys.stderr)
            return 2
        if args.repo:
            nodes = [node for node in nodes if node.get("repo") == args.repo]
        if args.json:
            _emit(nodes, True)
        else:
            for node in nodes:
                print(f"{node['score']:.3f}  {_node_line(node)}")
            print(f"{len(nodes)} node(s), ranked by the semantic side index.")
        return 0 if nodes else 1
    graph = Graph(args.db)
    try:
        try:
            nodes = graph.search_text(args.text, repo=args.repo, limit=args.limit)
        except RuntimeError as exc:
            print(f"phrour-repograph: {exc}", file=sys.stderr)
            return 2
    finally:
        graph.close()
    if args.json:
        _emit(nodes, True)
    else:
        for node in nodes:
            print(_node_line(node))
        print(f"{len(nodes)} node(s), best match first.")
    return 0 if nodes else 1


def _cmd_trace(args) -> int:
    graph = Graph(args.db)
    try:
        if graph.get(args.key) is None:
            print(f"phrour-repograph: unknown node key {printable(args.key)}", file=sys.stderr)
            print(f"next: phrour-repograph --db {args.db} query --name {printable(args.key)}", file=sys.stderr)
            return 2
        reached = graph.walk(args.key, depth=args.depth, min_confidence=args.min_confidence)
    finally:
        graph.close()
    if args.json:
        _emit(reached, True)
    else:
        for item in reached:
            print(f"{item['depth']}  {_node_line(item['node'])}  via {item['edge']['kind']}")
        print(f"{len(reached)} node(s) within depth {args.depth}.")
    return 0


def _cmd_paths(args) -> int:
    graph = Graph(args.db)
    try:
        for key in (args.src, args.dst):
            if graph.get(key) is None:
                print(f"phrour-repograph: unknown node key {printable(key)}", file=sys.stderr)
                print(f"next: phrour-repograph --db {args.db} query --name {printable(key)}", file=sys.stderr)
                return 2
        found = graph.paths(
            args.src,
            args.dst,
            max_depth=args.max_depth,
            limit=args.limit,
            min_confidence=args.min_confidence,
        )
    finally:
        graph.close()
    if args.json:
        _emit(found, True)
    else:
        for trail in found:
            print(" -> ".join(printable(step) for step in trail))
        print(f"{len(found)} path(s).")
    return 0 if found else 1


def _load_impact_files(args) -> list[str]:
    if args.files:
        return _split_paths(args.files)
    return changed_files_from_git(Path(args.path), args.since)


def _stale_paths(graph: Graph, root: Path, repo: str, ignore=None) -> list[str]:
    """Indexed files whose content no longer matches the store, or that are gone.

    One hash per indexed file, first mismatch wins: on the 1000-file bench fixture this
    stays far under the 0.3 s budget. A repository the store never saw is not stale here:
    the caller says it is unknown instead.
    """
    records = graph.index_records(repo)
    if not records:
        return []
    stale: list[str] = []
    seen: set[str] = set()
    for path in iter_files(root, ignore=ignore):
        try:
            raw_relative = relative_path(path, root).as_posix()
        except ValueError:
            continue
        # the store keys file records NFC-canonical (index.canonical_path): look them
        # up the same way, or a non-NFC name is never content-verified. Read the file
        # at its real path, report it as walked.
        relative = canonical_path(raw_relative)
        record = records.get(relative)
        if record is None:
            continue
        seen.add(relative)
        if sha256_file(path) != record["sha256"]:
            stale.append(raw_relative)
            break
    if not stale:
        for relative in sorted(records):
            if relative not in seen and not (root / relative).exists():
                stale.append(relative)
                break
    return stale


def _open_for_analysis(args, root: Path, name: str, trust: TrustConfig | None = None) -> tuple[Graph, bool, bool]:
    """Open the store the way analysis should read it: (graph, read_only, stale_index).

    Without --refresh the database is opened read-only: analysis writes nothing, ever.
    A store that is missing, old-schema or empty for this repo gets the fix named.
    The trust config follows the call: --refresh indexes under it, and staleness checks
    ignore exactly the paths indexing ignores, so operator rules cannot make a store
    look stale.
    """
    if getattr(args, "no_index", False):
        warnings.warn(
            "--no-index is deprecated: analysis is read-only by default; use --refresh to index first",
            DeprecationWarning,
            stacklevel=2,
        )
    if args.refresh:
        from .storelock import writer_lock

        # The same one-writer lock as `index` and `watch`: a refresh is a write.
        with writer_lock(args.db, on_wait=lambda: print(
            f"phrour-repograph: waiting for another writer on {args.db}", file=sys.stderr
        )):
            graph = Graph(args.db)
            index_repository(graph, root, trust=trust)
        return graph, False, False
    if not Path(args.db).exists():
        raise SystemExit(_missing_db(args.db))
    graph = Graph.open_readonly(args.db)
    if not graph.conn.execute("SELECT 1 FROM files WHERE repo = ? LIMIT 1", (name,)).fetchone():
        raise SystemExit(
            f"phrour-repograph: repository '{name}' is not indexed in {args.db}; "
            f"run: phrour-repograph --db {args.db} index {root}"
        )
    stale = bool(_stale_paths(graph, root, name, ignore=trust.ignore_set() if trust else None))
    if stale:
        print(f"phrour-repograph: index of '{name}' is stale: files changed since the last run"
              f" (stale_index: true); next: phrour-repograph --db {args.db} index {root}", file=sys.stderr)
    return graph, True, stale


def _missing_db(db: str) -> str:
    return (
        f"phrour-repograph: no database at {db}; create it with: "
        f"phrour-repograph --db {db} index PATH"
    )


def _cmd_impact(args) -> int:
    if not args.since and not args.files:
        print("phrour-repograph: impact needs --since REF or --files a.py,b.py", file=sys.stderr)
        print("next: phrour-repograph impact . --since HEAD~1 --json", file=sys.stderr)
        return 2
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"phrour-repograph: not a directory: {root}", file=sys.stderr)
        return 2
    try:
        trust = _build_trust(args)
    except SystemExit as exit_exc:
        print(f"phrour-repograph: trust config error: {exit_exc.args[0] if exit_exc.args else ''}", file=sys.stderr)
        return 2
    name = repo_identity(root, origin_filter=trust.origin_allowed)
    try:
        files = _load_impact_files(args)
    except RuntimeError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    files = _repo_relative(files, root)

    try:
        graph, _, stale_index = _open_for_analysis(args, root, name, trust=trust)
    except SystemExit as exit_exc:
        message = exit_exc.args[0] if exit_exc.args and isinstance(exit_exc.args[0], str) else ""
        print(message or "phrour-repograph: cannot open the database", file=sys.stderr)
        return 4
    try:
        impact = analyze(graph, name, files, depth=args.depth, min_confidence=args.min_confidence)
        record = None
        if args.record:
            command = (
                f"phrour-repograph impact {shlex.quote(str(root))} "
                f"--files {','.join(shlex.quote(name) for name in files)} --json"
            )
            record = build_record(
                graph, name, impact, since=args.since, command=command
            )
            write_record(args.record, record)
    finally:
        graph.close()

    if args.json:
        _emit({"impact": impact.as_dict(), "record": record, "stale_index": stale_index}, True)
    else:
        print(f"changed files: {len(impact.changed_files)}  affected: {len(impact.affected)}")
        for item in impact.affected:
            flag = "SECURITY " if item.get("security") else ""
            print(f"{item['depth']}  {flag}{_node_line(item)}")
        for test in impact.tests:
            print(f"test {printable(test['name'])}  {printable(test.get('path') or '')}")
        for unknown in impact.unknowns:
            print(f"unknown: {unknown}")
        if args.record:
            print(f"record: {args.record}")
        print(f"next: phrour-repograph --db {args.db} select-tests {root} --files <changed>")
    return 1 if impact.highlighted else 0


def _cmd_select_tests(args) -> int:
    root = Path(args.path).resolve()
    try:
        trust = _build_trust(args)
    except SystemExit as exit_exc:
        print(f"phrour-repograph: trust config error: {exit_exc.args[0] if exit_exc.args else ''}", file=sys.stderr)
        return 2
    name = repo_identity(root, origin_filter=trust.origin_allowed)
    try:
        graph, _, stale_index = _open_for_analysis(args, root, name, trust=trust)
    except SystemExit as exit_exc:
        message = exit_exc.args[0] if exit_exc.args and isinstance(exit_exc.args[0], str) else ""
        print(message or "phrour-repograph: cannot open the database", file=sys.stderr)
        return 4
    try:
        keys = list(args.changed)
        for path in _repo_relative(_split_paths(args.files), root):
            keys.extend(node["key"] for node in graph.query(repo=name, path=path, limit=10000))
        if not keys:
            print(
                "phrour-repograph: no changed keys; pass --files or --changed",
                file=sys.stderr,
            )
            print(f"next: phrour-repograph --db {args.db} impact {root} --since HEAD~1", file=sys.stderr)
            return 2
        tests = select_tests(graph, keys, max_depth=args.depth, min_confidence=args.min_confidence)
    finally:
        graph.close()
    if args.json:
        _emit({"tests": tests, "stale_index": stale_index}, True)
    else:
        for test in tests:
            print(f"{printable(test['name'])}  {printable(test.get('path') or '')}")
            print(f"  via {' -> '.join(printable(step) for step in test['chain'])}")
        print(f"{len(tests)} test(s) selected.")
    return 0


def _cmd_lens(args) -> int:
    graph = Graph(args.db)
    try:
        # One budget for the whole list, but a fair share per kind: a repo with a
        # hundred endpoints must not crowd rules and services out of the lens.
        groups: list[list[dict]] = []
        totals: dict[str, int] = {}
        for kind in sorted(HIGHLIGHT_KINDS):
            items = sorted(
                graph.query(kind=kind, repo=args.repo, limit=args.limit),
                key=lambda item: (item["name"], item["key"]),
            )
            if items:
                groups.append(items)
                totals[kind] = len(items)
        entrypoints = sorted(
            (
                node
                for node in graph.query(kind="function", repo=args.repo, limit=args.limit)
                if (node.get("attrs") or {}).get("entrypoint") and is_security_highlight(node)
            ),
            key=lambda item: (item["name"], item["key"]),
        )
        if entrypoints:
            groups.append(entrypoints)
            totals["function(entrypoint)"] = len(entrypoints)
        nodes = []
        while len(nodes) < args.limit and any(groups):
            for group in list(groups):
                if group and len(nodes) < args.limit:
                    nodes.append(group.pop(0))
                if not group:
                    groups.remove(group)
        available = sum(totals.values())
    finally:
        graph.close()
    if args.json:
        _emit(nodes, True)
    else:
        for node in nodes:
            print(_node_line(node))
        print(f"{len(nodes)} security node(s).")
        if available > len(nodes):
            shown: dict[str, int] = {}
            for node in nodes:
                shown[node["kind"]] = shown.get(node["kind"], 0) + 1
            detail = ", ".join(
                f"{kind} {shown.get(kind, 0)}/{count}" for kind, count in sorted(totals.items())
            )
            print(f"  ... {available - len(nodes)} more; raise --limit ({detail})", file=sys.stderr)
    return 0 if nodes else 1


def _cmd_export(args) -> int:
    graph = Graph(args.db)
    try:
        data = graph.export()
        bundle = None
        if args.bundle:
            try:
                bundle = str(graph.vacuum_into(args.bundle))
            except RuntimeError as exc:
                print(f"phrour-repograph: {exc}", file=sys.stderr)
                return 2
    finally:
        graph.close()
    if bundle:
        print(f"bundle: {bundle}")
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.json:
            _emit({"out": str(target), "nodes": len(data["nodes"]), "edges": len(data["edges"])}, True)
        else:
            print(f"wrote {len(data['nodes'])} nodes and {len(data['edges'])} edges to {target}")
    elif args.json:
        _emit(data, True)
    else:
        print(json.dumps(data, indent=2, sort_keys=True))
    return 0


def _cmd_provenance(args) -> int:
    """Everything the store knows about why one node exists. Read-only, deterministic."""
    if not Path(args.db).exists():
        print(_missing_db(args.db), file=sys.stderr)
        return 4
    graph = Graph.open_readonly(args.db)
    try:
        node = graph.get(args.key)
        if node is None:
            print(f"phrour-repograph: unknown node key {printable(args.key)}", file=sys.stderr)
            print(f"next: phrour-repograph --db {args.db} query --name {printable(args.key)}", file=sys.stderr)
            return 2
        file_record = None
        if node["repo"] and node["path"]:
            file_record = graph.file_record(node["repo"], node["path"])
        limit = 200
        edges_in = [item["edge"] for item in graph.neighbors(args.key, "in")[:limit]]
        edges_out = [item["edge"] for item in graph.neighbors(args.key, "out")[:limit]]
        data = {
            "key": args.key,
            "node": node,
            "file": file_record,
            "edges_in": edges_in,
            "edges_out": edges_out,
            "truncated": len(edges_in) >= limit or len(edges_out) >= limit,
            "run": {
                "tool_version": graph.meta_value("tool_version"),
                "ontology": graph.meta_value("ontology"),
                "repo_roots": graph.repo_roots(node["repo"]) if node["repo"] else [],
            },
        }
    finally:
        graph.close()
    if args.json:
        _emit(data, True)
        return 0
    print(f"key: {printable(str(data['key']))}")
    where = f"  {printable(str(node['repo']))}:{printable(str(node['path']))}"
    if node["line"] is not None:
        where += f":{node['line']}"
    # every store-derived value passes printable(): an exported database is untrusted
    # input too, and no column may forge the report an analyst is reading
    print(f"node: {printable(str(node['kind']))} {printable(str(node['name']))}{where}")
    if file_record:
        print(
            f"file: sha256={printable(str(file_record['sha256']))} size={file_record['size']}B "
            f"indexer={printable(str(file_record['indexer']))} "
            f"indexed_at={printable(str(file_record['indexed_at']))}"
        )
    else:
        print("file: none (repo-level or inferred node: provenance lives in the edges)")
    print(f"why: {len(edges_in)} edge(s) in, {len(edges_out)} edge(s) out")
    for edge in edges_in:
        _print_provenance_edge(edge, "<-")
    for edge in edges_out:
        _print_provenance_edge(edge, "->")
    if data["truncated"]:
        print("  ... edge list truncated; use --json (200 per direction)")
    print(
        f"run: tool {printable(str(data['run']['tool_version']))} "
        f"ontology {printable(str(data['run']['ontology']))} "
        f"roots: {', '.join(printable(r) for r in data['run']['repo_roots']) or '-'}"
    )
    return 0


def _print_provenance_edge(edge: dict, marker: str) -> None:
    other = edge["dst"] if marker == "->" else edge["src"]
    attrs = edge["attrs"] if isinstance(edge["attrs"], dict) else {}
    recipe = attrs.get("recipe")
    extra = f" recipe={printable(str(recipe))}" if recipe else ""
    if edge["path"]:
        extra += f" at {printable(str(edge['path']))}:{edge['line'] if edge['line'] is not None else '?'}"
    print(
        f"  {marker} {printable(str(edge['kind']))} {printable(str(other))} "
        f"[{printable(str(edge['provenance']))} conf={edge['confidence']:.2f}{extra}]"
    )


def _cmd_mcp(args) -> int:
    try:
        from .mcp import serve
    except ImportError:
        print("phrour-repograph: the MCP server is not installed yet", file=sys.stderr)
        print("next: phrour-repograph stats", file=sys.stderr)
        return 2
    try:
        trust = load_trust()
    except TrustConfigError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    serve(db=args.db, trust=trust)
    return 0


COMMANDS = {
    "init": _cmd_init,
    "index": _cmd_index,
    "stats": _cmd_stats,
    "doctor": _cmd_doctor,
    "query": _cmd_query,
    "search": _cmd_search,
    "trace": _cmd_trace,
    "paths": _cmd_paths,
    "provenance": _cmd_provenance,
    "impact": _cmd_impact,
    "select-tests": _cmd_select_tests,
    "detections": _cmd_detections,
    "uncovered": _cmd_uncovered,
    "tests-for": _cmd_tests_for,
    "lens": _cmd_lens,
    "export": _cmd_export,
    "mcp": _cmd_mcp,
    **bridge.COMMANDS,
    **photophore_bridge.COMMANDS,
    **declared.COMMANDS,
    **cli_live.COMMANDS,
    **cli_history.COMMANDS,
    **cli_review.COMMANDS,
}


def main(argv: list[str] | None = None) -> int:
    set_private_umask()
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "db", None) == DEFAULT_DB:
        # One default for every command: the per-user store that `up` and the service use.
        # A cwd-relative default made `doctor` miss a store the UI was serving.
        from .up import default_store

        args.db = str(default_store())
    try:
        return COMMANDS[args.command](args)
    except UncheckpointedStore as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
