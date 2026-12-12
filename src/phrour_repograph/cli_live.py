"""CLI commands for the 0.3.0 live layers: serve-ui, observe, embed, watch.

Kept apart from `cli.py` so the deterministic commands stay easy to audit. Only `watch` writes
`graph.db`, and it writes through `index_repository`, the same path as `index`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def _sibling(db: str, name: str, override: str | None) -> Path:
    return Path(override) if override else Path(db).parent / name


def register(sub) -> None:
    p_ui = sub.add_parser("serve-ui", help="serve a read-only web view on loopback")
    p_ui.add_argument("--host", default="127.0.0.1", help="loopback address to bind (default 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8765)
    p_ui.add_argument(
        "--allow-host", action="append", default=[],
        help="extra Host header to accept, e.g. the tailscale serve name (repeatable)",
    )
    p_ui.add_argument("--observations", help="observations file (default: next to the graph)")
    p_ui.add_argument("--vectors", help="vector index file (default: next to the graph)")

    p_obs = sub.add_parser("observe", help="probe the operator's [observe] targets once (TCP connect)")
    p_obs.add_argument("--config", help="config file with an [observe] table (default: operator config)")
    p_obs.add_argument("--out", help="observations file (default: next to the graph)")
    p_obs.add_argument("--dry-run", action="store_true", help="print the plan and the verdict per address; probe nothing")
    p_obs.add_argument("--keep-runs", type=int, default=200,
                       help="keep only the newest N runs in observations.db (0 keeps all; default 200)")
    p_obs.add_argument("--json", action="store_true")

    p_embed = sub.add_parser("embed", help="build the semantic side index (ranked, never in the answer path)")
    p_embed.add_argument("--backend", default="hash", choices=["hash", "fastembed"])
    p_embed.add_argument("--model", help="fastembed model name")
    p_embed.add_argument("--out", help="vector index file (default: next to the graph)")
    p_embed.add_argument("--json", action="store_true")

    from .watch import DEFAULT_DEBOUNCE, DEFAULT_INTERVAL

    p_watch = sub.add_parser("watch", help="keep the graph current while files change (stat polling)")
    p_watch.add_argument("paths", nargs="+", metavar="PATH", help="repository to watch (repeatable)")
    p_watch.add_argument(
        "--workspace", action="store_true",
        help="watch every child git repository under each PATH as its own repo, as index --workspace",
    )
    p_watch.add_argument(
        "--interval", type=float, default=DEFAULT_INTERVAL,
        help=f"seconds between idle polls (default {DEFAULT_INTERVAL:g})",
    )
    p_watch.add_argument(
        "--debounce", type=float, default=DEFAULT_DEBOUNCE,
        help=f"quiet seconds that close a batch of changes (default {DEFAULT_DEBOUNCE:g})",
    )
    p_watch.add_argument("--once", action="store_true", help="sync once against the tree and exit")
    p_watch.add_argument(
        "--ignore", action="append", default=[], metavar="PATTERN",
        help="skip paths matching this operator-side pattern (repeatable); see docs/trust-model.md",
    )
    p_watch.add_argument("--trust-file", help="extra [trust]/[ignore] TOML layered over the operator config")


def _cmd_serve_ui(args) -> int:
    from .ui.server import UsageError, serve

    try:
        return serve(args.db, args.host, args.port, args.allow_host, args.observations, args.vectors)
    except (UsageError, FileNotFoundError) as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2


def _open_graph_optional(db: str):
    from .graph import Graph

    if not Path(db).exists():
        return None
    return Graph.open_readonly(db)


def _cmd_observe(args) -> int:
    from . import observe

    try:
        config = observe.load_config(args.config)
    except observe.ObserveConfigError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    graph = _open_graph_optional(args.db)
    try:
        if args.dry_run:
            plan = []
            for target in observe.resolve_targets(config, graph):
                try:
                    ip = observe._resolve(target.address)
                    verdict = observe.address_verdict(ip, config) or "allowed"
                except OSError as exc:
                    ip, verdict = None, f"resolve failed: {exc}"
                plan.append({"target": target.address, "ip": ip, "ports": list(target.ports), "verdict": verdict})
            if args.json:
                print(json.dumps({"plan": plan}, indent=2, sort_keys=True))
            else:
                for row in plan:
                    print(f"{row['target']:<28} {row['ip'] or '-':<16} {','.join(map(str, row['ports'])) or '-':<20} {row['verdict']}")
            return 0
        if not config.targets:
            print("phrour-repograph: no [observe] targets in the operator config; nothing to probe", file=sys.stderr)
            return 2
        store = observe.ObservationStore(_sibling(args.db, "observations.db", args.out))
        try:
            summary = observe.run(config, store, graph, keep_runs=args.keep_runs)
        finally:
            store.close()
    finally:
        if graph is not None:
            graph.close()
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        states = ", ".join(f"{k} {v}" for k, v in summary["states"].items() if v)
        print(f"run {summary['run_id']}: {summary['probes']} probe(s) over {summary['targets']} target(s): {states or 'none'}")
    return 0


def _cmd_embed(args) -> int:
    from .vectors import VectorError, VectorStore, backend

    graph = _open_graph_optional(args.db)
    if graph is None:
        print(f"phrour-repograph: no database at {args.db}; run: phrour-repograph index", file=sys.stderr)
        return 4
    try:
        impl = backend(args.backend, args.model)
        store = VectorStore(_sibling(args.db, "vectors.db", args.out))
        try:
            summary = store.build(graph, impl)
        finally:
            store.close()
    except VectorError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    finally:
        graph.close()
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"{summary['embedded']} embedded, {summary['removed']} removed, {summary['nodes']} node(s) indexed ({summary['backend']}/{summary['model']})")
    return 0


def semantic_search(db: str, text: str, limit: int, vectors: str | None = None) -> list[dict]:
    """Ranked hits joined with their nodes. Raises VectorError when there is no index."""
    from .graph import Graph
    from .vectors import VectorStore

    store = VectorStore(_sibling(db, "vectors.db", vectors), readonly=True)
    try:
        hits = store.search(text, limit=limit)
    finally:
        store.close()
    graph = Graph.open_readonly(db)
    try:
        out = []
        for hit in hits:
            node = graph.get(hit["key"])
            if node:
                out.append(node | {"score": hit["score"], "label": "ranked"})
        return out
    finally:
        graph.close()


def _cmd_watch(args) -> int:
    from .trust import TrustConfigError, load_trust
    from .watch import run_watch

    if args.interval <= 0 or args.debounce < 0:
        print("phrour-repograph: --interval must be above 0 and --debounce 0 or more", file=sys.stderr)
        return 2
    try:
        trust = load_trust(args.trust_file, list(args.ignore))
    except TrustConfigError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    return run_watch(
        args.db, args.paths, trust=trust, workspace=args.workspace,
        interval=args.interval, debounce=args.debounce, once=args.once,
    )


COMMANDS = {"serve-ui": _cmd_serve_ui, "observe": _cmd_observe, "embed": _cmd_embed, "watch": _cmd_watch}
