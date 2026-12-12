"""CLI for the history layer: record, changes, history diff, history snapshots.

`record` writes `history.db` only; it opens `graph.db` and `observations.db` read-only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .history import SEVERITIES, HistoryError, HistoryStore, parse_since, record

MARK = {"critical": "!!", "high": "! ", "medium": "* ", "low": "- ", "info": "  "}


def _sibling(db: str, name: str, override: str | None) -> Path:
    return Path(override) if override else Path(db).parent / name


def register(sub) -> None:
    p_rec = sub.add_parser("record", help="record what changed since the last record into history.db")
    p_rec.add_argument("--history", help="history file (default: next to the graph)")
    p_rec.add_argument("--observations", help="observations file to read runs from (default: next to the graph)")
    p_rec.add_argument("--json", action="store_true")

    p_ch = sub.add_parser("changes", help="the ranked change feed: code, reach, advisories and network")
    p_ch.add_argument("--history", help="history file (default: next to the graph)")
    p_ch.add_argument("--since", help="only events since 90m, 24h, 7d or an ISO time")
    p_ch.add_argument("--min-severity", default="info", choices=SEVERITIES)
    p_ch.add_argument("--repo", help="only events for this repository key")
    p_ch.add_argument("--limit", type=int, default=50)
    p_ch.add_argument(
        "--unseen", metavar="CURSOR",
        help="only events newer than this named cursor (for a notifier: --unseen phone --mark)",
    )
    p_ch.add_argument("--mark", action="store_true", help="with --unseen: move the cursor to the newest event")
    fmt = p_ch.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--markdown", action="store_true", help="a digest for a chat, an issue or a mail")

    p_hist = sub.add_parser("history", help="snapshots and net diffs from history.db")
    p_hist.add_argument("--history", help="history file (default: next to the graph)")
    hsub = p_hist.add_subparsers(dest="history_command", required=True)
    p_snaps = hsub.add_parser("snapshots", help="list recorded snapshots, newest first")
    p_snaps.add_argument("--limit", type=int, default=20)
    p_snaps.add_argument("--json", action="store_true")
    p_diff = hsub.add_parser("diff", help="net node, edge and reach changes between two snapshots")
    p_diff.add_argument("start", type=int, metavar="FROM")
    p_diff.add_argument("end", type=int, metavar="TO")
    p_diff.add_argument("--json", action="store_true")


def _fail(exc: Exception, code: int = 2) -> int:
    print(f"phrour-repograph: {exc}", file=sys.stderr)
    return code


def _cmd_record(args) -> int:
    if not Path(args.db).exists():
        return _fail(f"no database at {args.db}; run: phrour-repograph index", 4)
    try:
        store = HistoryStore(_sibling(args.db, "history.db", args.history))
    except HistoryError as exc:
        return _fail(exc)
    try:
        summary = record(args.db, store, observations=_sibling(args.db, "observations.db", args.observations))
    finally:
        store.close()
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif summary["baseline"]:
        print(f"baseline: {summary['facts']} fact(s) recorded; changes start with the next record ({summary['ms']} ms)")
    else:
        snap = f"snapshot {summary['snapshot']}" if summary["snapshot"] else "no graph change"
        print(f"{snap}: {summary['changes']} change(s), {summary['events']} event(s),"
              f" {summary['observe_events']} network event(s) ({summary['ms']} ms)")
    return 0


def _open_read(args) -> HistoryStore | int:
    path = _sibling(args.db, "history.db", args.history)
    if not path.exists():
        return _fail(f"no history at {path}; run: phrour-repograph record", 4)
    try:
        return HistoryStore(path, readonly=True)
    except HistoryError as exc:
        return _fail(exc)


def _cmd_changes(args) -> int:
    if args.mark and not args.unseen:
        return _fail("--mark needs --unseen CURSOR")
    if args.limit < 1:
        return _fail("--limit must be 1 or more")
    try:
        since = parse_since(args.since)
    except HistoryError as exc:
        return _fail(exc)
    if args.mark:
        path = _sibling(args.db, "history.db", args.history)
        if not path.exists():
            return _fail(f"no history at {path}; run: phrour-repograph record", 4)
        store = HistoryStore(path)
    else:
        store = _open_read(args)
        if isinstance(store, int):
            return store
    try:
        after = (store.cursor(args.unseen) or 0) if args.unseen else 0
        events = store.events(after=after, since=since, min_severity=args.min_severity, repo=args.repo,
                              limit=args.limit)
        newest = store.latest_event_id()
        if args.mark:
            store.set_cursor(args.unseen, newest)
    except HistoryError as exc:
        return _fail(exc)
    finally:
        store.close()
    if args.json:
        print(json.dumps({"events": events, "newest": newest}, indent=2, sort_keys=True))
    elif args.markdown:
        print(markdown_digest(events, since=args.since))
    else:
        for event in events:
            print(f"{MARK[event['severity']]} {event['at'][:16].replace('T', ' ')}  {event['severity']:<8} {event['title']}")
    return 0


def markdown_digest(events: list[dict], since: str | None = None) -> str:
    head = f"## Repograph changes{' in the last ' + since if since and since[-1] in 'mhd' else ''}"
    if not events:
        return head + "\n\nNo changes."
    lines = [head, ""]
    for severity in SEVERITIES:
        group = [e for e in events if e["severity"] == severity]
        if not group:
            continue
        lines.append(f"### {severity.capitalize()} ({len(group)})")
        lines.extend(f"- {e['title']} ({e['at'][:16].replace('T', ' ')} UTC)" for e in group)
        lines.append("")
    return "\n".join(lines).rstrip()


def _cmd_history(args) -> int:
    store = _open_read(args)
    if isinstance(store, int):
        return store
    try:
        if args.history_command == "snapshots":
            rows = store.snapshots(limit=args.limit)
            if args.json:
                print(json.dumps({"snapshots": rows}, indent=2, sort_keys=True))
            else:
                for row in rows:
                    kind = "baseline" if row["baseline"] else f"{row['changes']} change(s), {row['events']} event(s)"
                    print(f"{row['id']:>5}  {row['taken']}  {row['nodes']} nodes  {row['edges']} edges  {kind}")
            return 0
        diff = store.diff(args.start, args.end)
    except HistoryError as exc:
        return _fail(exc)
    finally:
        store.close()
    if args.json:
        print(json.dumps(diff, indent=2, sort_keys=True))
    else:
        print(f"snapshot {diff['from']} -> {diff['to']}: {diff['total']} net change(s)")
        for label, count in diff["summary"].items():
            print(f"  {label:<10} {count}")
        for item in diff["changes"][:40]:
            print(f"  {item['op']} {item['what']:<5} {item['kind']:<12} {item['name']}")
        if diff["total"] > 40:
            print(f"  ... {diff['total'] - 40} more; use --json")
    return 0


COMMANDS = {"record": _cmd_record, "changes": _cmd_changes, "history": _cmd_history}
