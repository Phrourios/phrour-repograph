"""Trust model: operator-side ignore rules and an origin allowlist.

The repository being indexed is untrusted input. It configures nothing: a committed
`repograph.toml` or `.repographignore` would let a project hide its own manifests from
the graph, which is exactly the answer a security reader paid for. Rules come from the
operator instead, in this order, last match winning:

1. The operator config file: `$PHROUR_REPOGRAPH_CONFIG`, else
   `$XDG_CONFIG_HOME/phrour-repograph/config.toml`, else `~/.config/phrour-repograph/config.toml`.
2. A file passed with `index --trust-file`.
3. Patterns repeated on `index --ignore`.

Config shape (tomllib, stdlib):

    [trust]
    allowed_origins = ["github.com/Phrourios/*", "gitlab.example.com/team/app"]

    [ignore]
    paths = ["tests/fixtures/**", "third_party/", "*.min.js", "!tests/fixtures/real.yaml"]

Ignore pattern semantics, documented in docs/trust-model.md and pinned by tests:
matching runs against the repo-relative POSIX path. A pattern with no `/` must match a
single path segment (a name pattern, like a bare gitignore rule). A pattern with `/`
matches the whole path; a leading `/` anchors to the repository root; `**` spans
segments, `*` and `?` do not. A trailing `/` means that directory and everything under
it. `!` re-includes what a previous pattern excluded; the last pattern that matches
decides. Origin patterns are an exact slug, a bare host, or a slug ending in `/*`.
Bad syntax is an error at load time: a silently dropped rule is a rule the operator
believes is on.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .paths import relative_path

CONFIG_ENV = "PHROUR_REPOGRAPH_CONFIG"
XDG_DIR_ENV = "XDG_CONFIG_HOME"
CONFIG_RELPATH = ("phrour-repograph", "config.toml")

# Origin pattern characters: slug characters plus one trailing wildcard. '@', spaces and
# control bytes never belong here: an origin slug is attacker-authored data once a
# submodule carries it, and a pattern is a rule about that data.
_ORIGIN_RE = re.compile(r"^[A-Za-z0-9._~/-]+(?:/\*)?$")
# Ignore patterns may name any real path, including accented or non-Latin directories.
# What stays out: control bytes (a crafted config must not forge terminals),
# whitespace (almost always a paste mistake), backslash (paths are POSIX here) and
# quotes. No bracket classes: their character-level semantics would not survive the
# `**` segment rules anyway.
_IGNORE_RE = re.compile(r"^!?[^\s\\'\"\x00-\x1f\x7f-\x9f]+$")


class TrustConfigError(ValueError):
    """The operator config or a CLI pattern is unusable. Indexing must not proceed."""


def config_path() -> Path:
    """Where the operator config is read from, whether or not it exists."""
    override = os.environ.get(CONFIG_ENV)
    if override:
        return Path(override).expanduser()
    base = os.environ.get(XDG_DIR_ENV) or (Path.home() / ".config")
    return Path(base) / Path(*CONFIG_RELPATH)


def _segment_regex(segment: str, pattern: str) -> str:
    if segment == "**":
        return "\x00"  # marker: spans whole segments; joined by hand below
    if "**" in segment:
        raise TrustConfigError(
            f"bad ignore pattern {pattern!r}: '**' must be a whole path segment"
        )
    piece = []
    for ch in segment:
        if ch == "*":
            piece.append("[^/]*")
        elif ch == "?":
            piece.append("[^/]")
        else:
            piece.append(re.escape(ch))
    return "".join(piece)


def _compile_ignore(pattern: str) -> tuple[re.Pattern[str], re.Pattern[str] | None]:
    """Translate one ignore pattern to (file regex, directory regex) over repo-relative POSIX paths.

    The file regex decides whether a walked file is ignored; the directory regex says
    whether a whole subtree can be skipped. Rules, pinned by tests/test_trust.py:

        '*.min.js'      any path segment may match; a matched directory takes its subtree
        'vendor/'       any directory named vendor, and everything under it
        '/docs/'        only the root-level docs directory and everything under it
        'a/b.yaml'      exact path: any pattern containing '/' is anchored at the root
        'gen/**'        everything under gen
        '**/snapshots'  a snapshots directory (or file) at any depth
    """
    body = pattern[1:] if pattern.startswith("!") else pattern
    anchored = body.startswith("/")
    body = body.lstrip("/")
    trailing = body.endswith("/")
    body = body.rstrip("/")
    if not body:
        raise TrustConfigError(f"empty ignore pattern: {pattern!r}")
    if body == "**":
        return re.compile(r".+"), re.compile(r".+")
    segments = body.split("/")
    if any(not segment for segment in segments):
        raise TrustConfigError(f"bad ignore pattern {pattern!r}: empty path segment")
    pieces = [_segment_regex(segment, pattern) for segment in segments]
    # A pattern is a name rule only when one bare segment carries it and nothing anchors
    # it: 'vendor', 'vendor/', '*.min.js'. A '/' anywhere, even before '**', anchors.
    name_rule = "/" not in body and not anchored

    if "**" in segments:
        first = segments.index("**")
        head = pieces[:first]
        tail = pieces[first + 1:]
        prefix_regex = "/".join(head)
        if not tail:  # 'a/**' or 'a/**/' : everything under a
            file_regex = rf"(?:[^/]*/)*{prefix_regex}/.+$" if name_rule else rf"^{prefix_regex}/.+$"
            dir_regex = rf"(?:[^/]*/)*{prefix_regex}$" if name_rule else rf"^{prefix_regex}$"
            return re.compile(file_regex), re.compile(dir_regex)
        tail_regex = "/".join(tail)
        if not head:  # '**/x' : x at any depth, and a matched directory's subtree
            file_regex = rf"(?:[^/]+/)*{tail_regex}(?:/.*)?$"
            dir_regex = rf"(?:[^/]+/)*{tail_regex}$"
            if len(tail) == 1:
                return re.compile(file_regex), re.compile(dir_regex)
            return re.compile(file_regex), None
        joined = f"{prefix_regex}/(?:[^/]+/)*{tail_regex}"
        return re.compile(rf"^{joined}$"), None

    if trailing:
        prefix_regex = "/".join(pieces)
        file_regex = rf"(?:[^/]*/)*{prefix_regex}/.+$" if name_rule else rf"^{prefix_regex}/.+$"
        dir_regex = rf"(?:[^/]*/)*{prefix_regex}$" if name_rule else rf"^{prefix_regex}$"
        return re.compile(file_regex), re.compile(dir_regex)

    if name_rule:
        # bare name: matches that segment at any depth; a matched directory prunes.
        file_regex = rf"(?:[^/]*/)*{pieces[0]}$"
        return re.compile(file_regex), re.compile(file_regex)
    return re.compile(rf"^{'/'.join(pieces)}$"), None


class IgnoreSet:
    """Ordered ignore rules; the last match decides."""

    def __init__(self, patterns: list[str]):
        self.patterns = list(patterns)
        self._compiled: list[tuple[bool, re.Pattern[str], re.Pattern[str] | None]] = []
        self._has_negation = False
        for pattern in self.patterns:
            if not _IGNORE_RE.fullmatch(pattern):
                raise TrustConfigError(
                    f"bad ignore pattern {pattern!r}: no whitespace, control bytes, '\\' or quotes; "
                    "'*', '?' and '**' are the only wildcards"
                )
            self._compiled.append((pattern.startswith("!"), *_compile_ignore(pattern)))
            if pattern.startswith("!"):
                self._has_negation = True

    def matches(self, relative: str) -> bool:
        """True when the repo-relative POSIX file path is ignored."""
        decision = False
        for negate, file_regex, _ in self._compiled:
            if file_regex.fullmatch(relative):
                decision = not negate
        return decision

    def prunes(self, relative_dir: str) -> bool:
        """True when a directory (repo-relative, no trailing slash) will not be walked.

        With any `!` rule present nothing prunes at all: a re-included file may live
        below a matched directory, and proving which subtrees no negation can reach is
        not worth the bug surface. Files below are still checked per file.
        """
        if self._has_negation:
            return False
        return any(
            dir_regex is not None and dir_regex.fullmatch(relative_dir)
            for _, _, dir_regex in self._compiled
        )


@dataclass
class TrustConfig:
    allowed_origins: list[str] = field(default_factory=list)
    ignore: list[str] = field(default_factory=list)
    source: str | None = None
    _origin_cache: list[re.Pattern[str]] | None = field(default=None, repr=False, compare=False)

    def _origin_regexes(self) -> list[re.Pattern[str]]:
        if self._origin_cache is None:
            out: list[re.Pattern[str]] = []
            for pattern in self.allowed_origins:
                if not _ORIGIN_RE.fullmatch(pattern):
                    raise TrustConfigError(
                        f"bad allowed_origins entry {pattern!r}: use 'host', 'host/org/repo' "
                        "or a trailing '/*'"
                    )
                if pattern.endswith("/*"):
                    out.append(re.compile(r"^" + re.escape(pattern[:-2]) + r"/[A-Za-z0-9._~/-]+$"))
                else:
                    out.append(re.compile(r"^" + re.escape(pattern) + r"$"))
            self._origin_cache = out
        return self._origin_cache

    def origin_allowed(self, slug: str) -> bool:
        """False when an allowlist is set and the slug is outside it. No list: nothing is gated."""
        if not self.allowed_origins:
            return True
        return any(regex.fullmatch(slug) for regex in self._origin_regexes())

    def ignore_set(self, extra: list[str] | None = None) -> IgnoreSet | None:
        patterns = list(self.ignore) + list(extra or [])
        if not patterns:
            return None
        return IgnoreSet(patterns)

    def validate(self) -> None:
        """Compile every rule now: a bad rule must be an error before any walk starts."""
        if self.ignore:
            IgnoreSet(self.ignore)
        if self.allowed_origins:
            self._origin_regexes()


def _validate_strings(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise TrustConfigError(f"{where} must be a list of non-empty strings")
    return list(value)


def load_toml(path: Path) -> TrustConfig:
    """Parse one trust file. A broken file is an error, never a silently empty config."""
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except OSError as exc:
        raise TrustConfigError(f"cannot read trust file {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise TrustConfigError(f"bad TOML in trust file {path}: {exc}") from exc
    # [observe] belongs to phrour_repograph.observe, which parses and validates it.
    unknown = set(data) - {"trust", "ignore", "observe"}
    if unknown:
        raise TrustConfigError(
            f"unknown section(s) in {path}: {', '.join(sorted(unknown))}; "
            "expected [trust], [ignore] or [observe]"
        )
    trust = data.get("trust", {})
    ignore = data.get("ignore", {})
    if not isinstance(trust, dict) or not isinstance(ignore, dict):
        raise TrustConfigError(f"{path}: [trust] and [ignore] must be tables")
    unknown_keys = set(trust) - {"allowed_origins"}
    unknown_keys |= set(ignore) - {"paths"}
    if unknown_keys:
        raise TrustConfigError(
            f"unknown key(s) in {path}: {', '.join(sorted(unknown_keys))}; "
            "expected trust.allowed_origins or ignore.paths"
        )
    allowed = _validate_strings(trust.get("allowed_origins", []), f"trust.allowed_origins in {path}")
    paths = _validate_strings(ignore.get("paths", []), f"ignore.paths in {path}")
    config = TrustConfig(allowed_origins=allowed, ignore=paths, source=str(path))
    # Compile now so a bad pattern fails at load, not mid-walk.
    if paths:
        IgnoreSet(paths)
    if allowed:
        config._origin_regexes()
    return config


def load_operator_config() -> TrustConfig:
    """The operator config if present, else an empty config. Discovery is silent; parsing is not."""
    path = config_path()
    if not path.exists():
        return TrustConfig()
    return load_toml(path)


def load_trust(trust_file: str | Path | None = None, cli_ignore: list[str] | None = None) -> TrustConfig:
    """One entry for every caller (CLI, MCP server): operator config, then --trust-file, then CLI patterns."""
    base = load_operator_config()
    extra = load_toml(Path(trust_file)) if trust_file else None
    config = merge(base, extra, list(cli_ignore or []))
    config.validate()
    return config


def merge(base: TrustConfig, extra: TrustConfig | None = None, cli_ignore: list[str] | None = None) -> TrustConfig:
    """Layer configs: base first, then `extra`, then CLI patterns. Order = priority."""
    return TrustConfig(
        allowed_origins=list(base.allowed_origins) + list(extra.allowed_origins if extra else []),
        ignore=list(base.ignore) + list(extra.ignore if extra else []) + list(cli_ignore or []),
        source=base.source,
    )


def relative_posix(path: Path, root: Path) -> str:
    """Repo-relative POSIX form of a walked path: the only form patterns match."""
    return PurePosixPath(relative_path(path, root).as_posix()).as_posix()
