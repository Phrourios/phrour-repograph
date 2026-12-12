"""CLI for `up`: index, record, watch, observe and serve the UI from one command.

The logic lives in `up.py`; this module only parses flags. `register` also adds the command to
the caller's COMMANDS table, so `cli.py` needs one small block.
"""

from __future__ import annotations

import sys
from pathlib import Path

from .up import DEFAULT_PORT, DEFAULT_OBSERVE_EVERY, DEFAULT_RECORD_EVERY, MIN_OBSERVE_EVERY, UpOptions, default_store, run_up, service_unit
from .watch import DEFAULT_DEBOUNCE, DEFAULT_INTERVAL


def register(sub, commands: dict) -> None:
    p_up = sub.add_parser(
        "up",
        help="index the paths, record a baseline, then watch, record and serve the UI until Ctrl-C",
    )
    p_up.add_argument("paths", nargs="*", default=["."], metavar="PATH",
                      help="repository or workspace folder (default: the current folder)")
    p_up.add_argument("--db", dest="up_db", metavar="DB",
                      help="graph database (default: the per-user data dir, printed at start)")
    p_up.add_argument("--host", default="127.0.0.1", help="address for the UI (default 127.0.0.1)")
    p_up.add_argument("--port", type=int, default=DEFAULT_PORT,
                      help=f"first port to try; the next free one is used if it is taken (default {DEFAULT_PORT})")
    p_up.add_argument("--allow-host", action="append", default=[],
                      help="extra Host header to accept, e.g. the tailscale serve name (repeatable)")
    p_up.add_argument("--record-every", type=float, default=DEFAULT_RECORD_EVERY, metavar="SECONDS",
                      help=f"seconds between history records (default {DEFAULT_RECORD_EVERY:g})")
    p_up.add_argument("--observe-every", type=float, default=DEFAULT_OBSERVE_EVERY, metavar="SECONDS",
                      help=f"seconds between observe runs, at least {MIN_OBSERVE_EVERY:g} "
                           f"(default {DEFAULT_OBSERVE_EVERY:g})")
    p_up.add_argument("--interval", type=float, default=DEFAULT_INTERVAL, help="watch: seconds between polls")
    p_up.add_argument("--debounce", type=float, default=DEFAULT_DEBOUNCE, help="watch: quiet seconds per batch")
    p_up.add_argument("--open", action="store_true", help="open the UI in a browser")
    p_up.add_argument("--once", action="store_true", help="index and record a baseline, then exit")
    p_up.add_argument("--print-service", action="store_true",
                      help="print a systemd user unit that runs this command, and do nothing else")
    p_up.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                      help="skip paths matching this operator-side pattern (repeatable)")
    p_up.add_argument("--trust-file", help="extra [trust]/[ignore] TOML layered over the operator config")
    commands["up"] = _cmd_up


def _store(args) -> Path:
    from .cli import DEFAULT_DB

    if args.up_db:
        return Path(args.up_db).expanduser().resolve()
    if args.db != DEFAULT_DB:
        return Path(args.db).expanduser().resolve()
    return default_store()


def _service_args(args, db: Path, paths: list[Path]) -> list[str]:
    out = ["up", "--db", str(db)]
    if args.host != "127.0.0.1":
        out += ["--host", args.host]
    if args.port != DEFAULT_PORT:
        out += ["--port", str(args.port)]
    for host in args.allow_host:
        out += ["--allow-host", host]
    if args.record_every != DEFAULT_RECORD_EVERY:
        out += ["--record-every", f"{args.record_every:g}"]
    if args.observe_every != DEFAULT_OBSERVE_EVERY:
        out += ["--observe-every", f"{args.observe_every:g}"]
    for pattern in args.ignore:
        out += ["--ignore", pattern]
    if args.trust_file:
        out += ["--trust-file", str(Path(args.trust_file).expanduser().resolve())]
    return out + [str(path) for path in paths]


def _cmd_up(args) -> int:
    from .trust import TrustConfigError, load_trust

    if args.record_every <= 0 or args.interval <= 0 or args.debounce < 0:
        print("phrour-repograph: --record-every and --interval must be above 0", file=sys.stderr)
        return 2
    if args.observe_every < MIN_OBSERVE_EVERY:
        print(f"phrour-repograph: --observe-every must be at least {MIN_OBSERVE_EVERY:g} s", file=sys.stderr)
        return 2
    if not 0 <= args.port <= 65535:
        print("phrour-repograph: --port must be 0 to 65535", file=sys.stderr)
        return 2
    db = _store(args)
    paths = [Path(item).expanduser().resolve() for item in args.paths]
    if args.print_service:
        if not sys.platform.startswith("linux"):
            print("phrour-repograph: --print-service writes a systemd unit, for Linux only", file=sys.stderr)
            return 2
        sys.stdout.write(service_unit(_service_args(args, db, paths)))
        return 0
    try:
        trust = load_trust(args.trust_file, list(args.ignore))
    except TrustConfigError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    options = UpOptions(
        db=db, paths=paths, trust=trust, host=args.host, port=args.port, allow_hosts=args.allow_host,
        record_every=args.record_every, observe_every=args.observe_every, interval=args.interval, debounce=args.debounce,
        open_browser=args.open, once=args.once,
    )
    try:
        return run_up(options)
    except OSError as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
