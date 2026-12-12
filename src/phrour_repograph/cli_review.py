"""CLI for `review`: what a change set does to the graph, for a pull request or a pre-push look."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .history import SEVERITIES


def register(sub) -> None:
    p = sub.add_parser(
        "review",
        help="what BASE..HEAD does to the graph: ranked security events, blast radius, tests to run",
    )
    p.add_argument(
        "range", nargs="?", default="origin/HEAD...",
        help="BASE..HEAD, BASE...HEAD (from the merge base, as a PR shows it) or BASE (default: origin/HEAD...)",
    )
    p.add_argument("--path", default=".", help="the git repository (default: the current directory)")
    p.add_argument("--repo", help="repository key to use (default: the one index gives this checkout)")
    p.add_argument("--depth", type=int, default=2, help="blast radius depth (default 2)")
    p.add_argument(
        "--fail-on", choices=SEVERITIES, metavar="SEVERITY",
        help="exit 3 when an event at this severity or worse is found (for CI): " + ", ".join(SEVERITIES),
    )
    p.add_argument("--full", action="store_true",
                   help="index the head commit from scratch (slower; the default re-indexes changed files only)")
    p.add_argument("--cache", help="directory for indexed base commits (default: the user cache dir)")
    p.add_argument("--no-cache", action="store_true", help="index the base commit every time")
    p.add_argument("--output", help="also write the Markdown to this file (for a CI comment step)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                   help="skip paths matching this operator-side pattern (repeatable)")
    p.add_argument("--trust-file", help="extra [trust]/[ignore] TOML layered over the operator config")


def _cmd_review(args) -> int:
    from .review import ReviewError, default_cache, fails, parse_range, run_review, to_markdown
    from .trust import TrustConfigError, load_trust

    try:
        trust = load_trust(args.trust_file, list(args.ignore))
        base, head = parse_range(args.range)
        print(f"phrour-repograph: indexing {base.rstrip('.')} and {head} ...", file=sys.stderr)
        review = run_review(Path(args.path), base, head, depth=args.depth, trust=trust, repo=args.repo,
                            full=args.full,
                            cache=None if args.no_cache else Path(args.cache) if args.cache else default_cache())
    except (ReviewError, TrustConfigError, ValueError) as exc:
        print(f"phrour-repograph: {exc}", file=sys.stderr)
        return 2
    markdown = to_markdown(review)
    if args.output:
        Path(args.output).write_text(markdown, encoding="utf-8")
    if args.json:
        print(json.dumps(review.to_dict(), indent=2, sort_keys=True))
    else:
        sys.stdout.write(markdown)
    return 3 if fails(review, args.fail_on) else 0


COMMANDS = {"review": _cmd_review}
