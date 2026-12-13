"""Index a repository or a workspace into the graph.

One pass builds the file list and the module map; each file is then handled by one indexer.
Unchanged files are skipped by content hash. Files that look like secrets are never read.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import pydeps
from .graph import Graph
from .indexers import docs, infra, python_indexer, rules
from .model import Edge, Node, printable, repo_key
from .modulemap import canonical_dotted
from .paths import relative_path
from .trust import TrustConfig, TrustConfigError  # noqa: F401 (re-exported for cli)

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".phrour-repograph",
    "target",
}
SECRET_NAMES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "id_ecdsa"}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
MAX_FILE_BYTES = 1024 * 1024
INDEXERS = (python_indexer, infra, rules, docs)


@dataclass
class Context:
    repo: str
    root: Path
    files: list[Path] = field(default_factory=list)
    module_keys: dict[str, str] = field(default_factory=dict)
    # Dotted names two or more files claim (parallel src roots). Nothing resolves through
    # them at symbol level: the graph cannot say which file `import x` really loads.
    collisions: set[str] = field(default_factory=set)
    # Python manifests (pydeps.scan_manifests): declared distributions and console scripts.
    py_declared: dict[str, dict] = field(default_factory=dict)
    py_scripts: dict[str, str] = field(default_factory=dict)


@dataclass
class Summary:
    repo: str
    files: int = 0
    indexed: int = 0
    unchanged: int = 0
    skipped_secret: int = 0
    skipped_large: int = 0
    skipped_ignore: int = 0
    skipped_ignore_dirs: int = 0
    failed: int = 0
    nodes: int = 0
    edges: int = 0
    errors: list[str] = field(default_factory=list)
    warning: str | None = None

    def as_dict(self) -> dict:
        return {
            "repo": self.repo,
            "files": self.files,
            "indexed": self.indexed,
            "unchanged": self.unchanged,
            "skipped_secret": self.skipped_secret,
            "skipped_large": self.skipped_large,
            "skipped_ignore": self.skipped_ignore,
            "skipped_ignore_dirs": self.skipped_ignore_dirs,
            "failed": self.failed,
            "nodes": self.nodes,
            "edges": self.edges,
            "errors": list(self.errors),
            "warning": self.warning,
        }


def _printable(text: str) -> str:
    """Escape control bytes and non-ASCII: safe to print, cannot forge output."""
    return printable(text)


def skip_dir(path) -> bool:
    """True for a directory the walk never enters: a fixed build or VCS name, or a Python
    virtual environment under any name (it holds `pyvenv.cfg`, as `.venv-docs` does).
    Installed site-packages are third-party code, not the repository's own."""
    name = os.path.basename(os.fspath(path))
    return name in SKIP_DIRS or os.path.isfile(os.path.join(os.fspath(path), "pyvenv.cfg"))


def _secret_like(path: Path) -> bool:
    return path.name in SECRET_NAMES or path.suffix.lower() in SECRET_SUFFIXES


def _dotted(path: Path, root: Path) -> str | None:
    return canonical_dotted(relative_path(path, root).as_posix())


def iter_files(root: Path, ignore=None, on_ignore=None, on_ignore_dir=None):
    """Walk the tree once, skipping build, VCS and nested-repository directories.

    A child directory that holds its own `.git` is a separate repository: it is indexed on its own
    with `--workspace`, never folded into this repository's file set.

    `ignore` (an `IgnoreSet`) drops operator-ignored paths: matching directories are not walked
    and matching files are never read or hashed. Patterns are matched against both the raw
    walked path and its NFC canonical form, so a name cannot dodge a rule by changing
    Unicode normalisation form. `on_ignore(relative_path)` is called for each dropped file
    and `on_ignore_dir(relative_dir)` for each pruned directory: pruned contents are never
    read, so they are counted as directories, never as an invented file total.
    """
    for current, dirs, files in os.walk(root):
        current_path = Path(current)
        rel_dir = current_path.relative_to(root)
        prefix = "" if rel_dir == Path(".") else rel_dir.as_posix() + "/"
        kept = []
        for name in sorted(dirs):
            child = current_path / name
            if skip_dir(child) or child.is_symlink():
                continue
            if (child / ".git").exists():
                continue
            if ignore is not None:
                rel_child = prefix + name
                if ignore.prunes(rel_child) or ignore.prunes(canonical_path(rel_child)):
                    if on_ignore_dir is not None:
                        on_ignore_dir(rel_child)
                    continue
            kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                continue
            if ignore is not None:
                rel_file = prefix + name
                if ignore.matches(rel_file) or ignore.matches(canonical_path(rel_file)):
                    if on_ignore is not None:
                        on_ignore(rel_file)
                    continue
            yield path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(256 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def now_iso(explicit: str | None = None) -> str:
    """UTC stamp for this run. SOURCE_DATE_EPOCH pins it for reproducible exports."""
    if explicit:
        parsed = datetime.fromisoformat(explicit.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and epoch.isdigit():
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return datetime.now(tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_path(path: str) -> str:
    """Repo-relative POSIX NFC path: the one path form this store keeps."""
    return unicodedata.normalize("NFC", path.replace("\\", "/"))


def _resolve_import_bindings(graph: Graph, repo: str, collisions: set[str] = frozenset()) -> None:
    """Turn literal import bindings into symbol-level `calls`, `references` and `tests` edges.

    The Python indexer records what each import binds (`attrs.symbol`) and where bound names
    are used (`attrs.use`: call, decorator, match, first-class, test-binding). Once every
    file is indexed, the full symbol table is known, so this pass materialises the precise
    edges. Confidence is flat, per the 0.2.0 review: a statically bound use is 0.95; a use
    that crosses a re-export chain or is import-only (a test binding, a first-class
    reference) is 0.90. Both clear the 0.9 CI floor; anything weaker stays a candidate.
    A name not defined in the bound module is followed through at most five re-export
    hops. A module defines a name once, so a symbol target is never ambiguous; a name
    found nowhere gets no symbol edge, and the conservative module-level edge stays.
    Names that two files claim in one repo (`collisions`) never materialise: the graph
    cannot say which file the import really loads.

    Materialised edges are derived data: every run deletes the repo's materialised edges
    and recomputes them, so a change to an unchanged importer still re-resolves.
    """
    conn = graph.conn
    with conn:
        conn.execute(
            "DELETE FROM edges WHERE dst IN (SELECT key FROM nodes WHERE repo=?) "
            "AND json_extract(attrs, '$.recipe') IN "
            "('PY-IMP-1', 'PY-ATT-1', 'PY-REF-1', 'TS-SYM-1', 'TS-IMP-1')",
            (repo,),
        )
        symbols: dict[tuple[str, str], str] = {}
        for key, name, module in conn.execute(
            "SELECT n.key, n.name, e.src FROM nodes n JOIN edges e ON e.dst = n.key AND e.kind = 'defines' "
            "WHERE n.repo = ? AND n.kind IN ('function', 'class', 'test')",
            (repo,),
        ):
            if name and "." not in name:  # top-level definitions only
                symbols[(module, name)] = key
        test_keys = {row[0] for row in conn.execute("SELECT key FROM nodes WHERE repo = ? AND kind = 'test'", (repo,))}
        chains: dict[tuple[str, str], str] = {}
        candidates: list[tuple[str, str, dict, str | None, int | None]] = []
        rows = conn.execute(
            "SELECT src, dst, path, line, attrs FROM edges "
            "WHERE kind = 'references' AND dst IN (SELECT key FROM nodes WHERE repo = ?)",
            (repo,),
        )
        for src, dst, path, line, raw in rows:
            attrs = json.loads(raw)
            # Literal import bindings (`bindings`) feed the re-export chains; every recorded
            # use (`cands`) is a candidate the symbol table can now make precise.
            for entry in attrs.get("bindings", []):
                bound = entry.get("symbol")
                if bound:
                    chains[(src, bound)] = dst
            for entry in attrs.get("cands", []):
                name = entry.get("symbol") or entry.get("attribute")
                if name and entry.get("use"):
                    candidates.append((src, dst, entry, path, line))

        memo: dict[tuple[str, str], tuple[str, int] | None] = {}

        def follow(module: str, name: str) -> tuple[str, int] | None:
            """(module defining the name, hops) through binding chains, or None."""
            walked: list[tuple[str, str]] = []
            seen_modules = {module}
            hops = 0
            while (module, name) not in symbols:
                if (module, name) in memo:
                    cached = memo[(module, name)]
                    if cached is None:
                        memo.update({k: None for k in walked})
                        return None
                    module, extra = cached
                    hops += extra
                    break
                step = chains.get((module, name))
                if step is None or step in seen_modules or hops >= 5 or step in collisions:
                    memo.update({k: None for k in walked})
                    return None
                seen_modules.add(step)
                walked.append((module, name))
                module, hops = step, hops + 1
            memo.update({k: (module, hops - i) for i, k in enumerate(walked)})
            return module, hops

        for src, base, attrs, path, line in candidates:
            name = attrs.get("symbol") or attrs.get("attribute")
            if base in collisions or attrs.get("ambiguous"):
                continue
            resolved = follow(base, name)
            if resolved is None:
                continue
            module, hops = resolved
            target = symbols.get((module, name))
            if target is None:
                continue
            use = attrs.get("use")
            is_test = src in test_keys
            if use == "test-binding":
                recipe, kind, confidence = "TS-IMP-1", "tests", 0.90
            elif use == "first-class":
                recipe, kind, confidence = "PY-REF-1", "references", 0.90
            else:
                recipe = "TS-SYM-1" if is_test else ("PY-IMP-1" if attrs.get("symbol") else "PY-ATT-1")
                kind = "tests" if is_test else "calls"
                confidence = 0.95 if hops == 0 else 0.90
            graph.upsert_edge(
                Edge(
                    src=src,
                    dst=target,
                    kind=kind,
                    provenance="inferred",
                    confidence=confidence,
                    path=path,
                    line=line,
                    attrs={"recipe": recipe, "use": use, "via": base, "name": name, "hops": hops},
                )
            )


def _link_web_endpoints(graph: Graph, repo: str) -> None:
    """Link a repository's web endpoints and middleware to the one service that serves them.

    Services are named by compose and Kubernetes manifests; application code is not. When a
    repository defines exactly one real service, the app's routes serve it: `exposes` at 0.9
    (`WEB-SVC-1`), and each middleware `sits_before` that service at the same tier
    (`WEB-MW-1`). With two or more services the graph cannot say which app serves which, so
    every endpoint keeps standing alone: a refusal the reader can see, not a silence.
    Endpoints a manifest already routes are left alone.
    """
    conn = graph.conn
    with conn:
        conn.execute(
            "DELETE FROM edges WHERE src IN (SELECT key FROM nodes WHERE repo=?) "
            "AND json_extract(attrs, '$.recipe') IN ('WEB-SVC-1', 'WEB-MW-1')",
            (repo,),
        )
        _fold_ingress_backends(conn, repo)
        services = sorted(
            row[0]
            for row in conn.execute(
                "SELECT key FROM nodes WHERE repo = ? AND kind = 'service' "
                "AND path <> '' AND json_extract(attrs, '$.source') IN ('docker-compose', 'kubernetes')",
                (repo,),
            )
        )
        if len(services) != 1:
            return
        service = services[0]
        routed = {
            row[0]
            for row in conn.execute(
                "SELECT DISTINCT e.dst FROM edges e JOIN nodes n ON n.key = e.dst "
                "WHERE n.repo = ? AND e.kind IN ('exposes', 'routes_to')",
                (repo,),
            )
        }
        for key, in conn.execute("SELECT key FROM nodes WHERE repo = ? AND kind = 'endpoint'", (repo,)):
            if key in routed:
                continue
            graph.upsert_edge(
                Edge(
                    src=service,
                    dst=key,
                    kind="exposes",
                    provenance="inferred",
                    confidence=0.9,
                    attrs={"recipe": "WEB-SVC-1", "basis": "single service in repository"},
                )
            )
        covered = {
            row[0]
            for row in conn.execute(
                "SELECT DISTINCT e.src FROM edges e JOIN nodes n ON n.key = e.src "
                "WHERE n.repo = ? AND e.kind = 'sits_before'",
                (repo,),
            )
        }
        for key, in conn.execute("SELECT key FROM nodes WHERE repo = ? AND kind = 'middleware'", (repo,)):
            if key in covered:
                continue
            graph.upsert_edge(
                Edge(
                    src=key,
                    dst=service,
                    kind="sits_before",
                    provenance="inferred",
                    confidence=0.9,
                    attrs={"recipe": "WEB-MW-1", "basis": "single service in repository"},
                )
            )


def _fold_ingress_backends(conn, repo: str) -> None:
    """Move Ingress `routes_to` edges from the plain backend stub to the real Service node.

    The Kubernetes indexer keys Services as `namespace/Service/name`; an Ingress backend
    names one plainly (`gateway`). When exactly one real Service in the repository carries
    that name, the stub is folded onto it; with zero or two the stub keeps the edge, and a
    reader sees the loose end.
    """
    stubs = list(
        conn.execute(
            "SELECT n.key, n.name FROM nodes n WHERE n.repo = ? AND n.kind = 'service' "
            "AND json_extract(n.attrs, '$.source') = 'referenced' "
            "AND EXISTS (SELECT 1 FROM edges e WHERE e.dst = n.key AND e.kind = 'routes_to')",
            (repo,),
        )
    )
    if not stubs:
        return
    # One pass over the real services, grouped by name: per-stub lookup is a dict read,
    # so a manifest with a thousand backends stays linear.
    by_name: dict[str, list[str]] = {}
    for key, name in conn.execute(
        "SELECT key, name FROM nodes WHERE repo = ? AND kind = 'service' "
        "AND json_extract(attrs, '$.source') IN ('docker-compose', 'kubernetes')",
        (repo,),
    ):
        by_name.setdefault(name, []).append(key)
    for stub_key, stub_name in stubs:
        real = by_name.get(stub_name, [])
        if len(real) != 1:
            continue
        target = real[0]
        rows = list(
            conn.execute(
                "SELECT src, provenance, confidence, path, line, attrs FROM edges WHERE dst = ? AND kind = 'routes_to'",
                (stub_key,),
            )
        )
        for src, provenance, confidence, path, line, attrs in rows:
            conn.execute(
                "INSERT OR IGNORE INTO edges(src, dst, kind, provenance, confidence, path, line, attrs) "
                "VALUES(?, ?, 'routes_to', ?, ?, ?, ?, ?)",
                (src, target, provenance, confidence, path, line, attrs),
            )
        conn.execute("DELETE FROM edges WHERE dst = ? AND kind = 'routes_to'", (stub_key,))
        used = conn.execute(
            "SELECT 1 FROM edges WHERE src = ? OR dst = ? LIMIT 1", (stub_key, stub_key)
        ).fetchone()
        if used is None:
            conn.execute("DELETE FROM nodes WHERE key = ?", (stub_key,))


_HOST_RE = re.compile(r"^[A-Za-z0-9._-]*[A-Za-z0-9.-]\.[A-Za-z0-9.-]+$")
# Everything a real repo path contains. Deliberately excludes '@', whitespace, quotes,
# backslashes and every control character: an origin URL is attacker-authored data once
# a submodule carries it, and the slug lands in node keys, CLI output and SEF records.
_PATH_RE = re.compile(r"^[A-Za-z0-9._~%+/-]+$")


def _normalize_origin(url: str) -> str | None:
    """Turn a git origin URL into `host/org/repo`. Credentials never survive.

    Accepts `git@host:org/repo.git`, `ssh://git@host/org/repo.git` and
    `https://[user[:token]@]host/org/repo.git`; strips `.git`, trailing slashes, and
    everything a `?` or `#` starts (query strings and fragments have carried private
    tokens). Subgroups keep their path. Hosts and paths are validated against strict
    allowlists, so control sequences, embedded `@` and stray syntax return None:
    `file://` remotes, bare hosts and anything else unparseable fall back to the path hash.
    """
    text = url.strip()
    if not text or text.startswith("file://"):
        return None
    for scheme in ("ssh://", "https://", "http://", "git://"):
        if text.startswith(scheme):
            text = text[len(scheme) :]
            break
    # Git reads everything after the first `?` or `#` as parameters, not identity.
    for separator in ("?", "#"):
        index = text.find(separator)
        if index >= 0:
            text = text[:index]
    # Userinfo is every byte up to the last `@` before the first `/`: a password that
    # itself contains `@` is still fully dropped.
    head = text.find("/")
    at = text.rfind("@", 0, len(text) if head < 0 else head)
    if at >= 0:
        text = text[at + 1 :]
    if text.endswith("/"):
        text = text[:-1]
    if text.endswith(".git"):
        text = text[:-4]
    if ":" in text and (text.find(":") < (text.find("/") if "/" in text else len(text))):
        host, _, path = text.partition(":")
        if path.split("/")[0].isdigit():
            path = path.split("/", 1)[1] if "/" in path else ""  # host:port/path
    else:
        host, _, path = text.partition("/")
    host = host.lower()
    path = path.strip("/")
    if not path or "/" not in path:
        return None  # a host alone, or a bare repo name, is not an identity
    if not _HOST_RE.fullmatch(host) or not _PATH_RE.fullmatch(path):
        return None
    return f"{host}/{path}"


def repo_identity(root: Path, *, trust_origin: bool = True, origin_filter=None) -> str:
    """The repository's stable name: origin slug, or directory name plus path hash.

    A git checkout with a remote is that remote: two checkouts of one project share keys
    wherever they live, and two different projects both named `api` do not merge. A git
    checkout without a remote gets the directory name plus a short hash of the resolved
    path: distinct paths never collide, the same path stays stable across runs. Plain
    directories (no `.git`) keep the bare directory name, as before: they are not checkouts.

    `origin_filter(slug) -> bool` (the trust allowlist) gates the slug: an origin outside
    the allowlist falls back to the name+hash identity, so an unapproved host can never
    merge a checkout into a project's key space.
    """
    root = root.resolve()
    if (root / ".git").exists():
        url = ""
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "config", "--get", "remote.origin.url"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                url = proc.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            url = ""
        slug = _normalize_origin(url) if (url and trust_origin) else None
        if slug and origin_filter is not None and not origin_filter(slug):
            slug = None
        if slug:
            return slug
        digest = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:8]
        # The directory name is the operator's choice, but it still reaches terminals
        # and keys: keep printable ASCII and let the hash carry identity.
        safe = _printable(root.name) or "checkout"
        return f"{safe}-{digest}"
    return _printable(root.name) or "directory"


def repo_name(
    root: Path, *, repo: str | None = None, trust_origin: bool = True, trust: TrustConfig | None = None
) -> str:
    """The repository key `index_repository` gives `root`: the one rule, shared with `watch`."""
    # --repo overrides; otherwise the origin slug, or name+hash for remote-less
    # checkouts. trust_origin=False is for trees nobody named by hand (workspace
    # children, submodules): their origin is data inside the indexed tree, so a
    # repository can otherwise claim any other project's key by shipping a
    # .gitmodules that points elsewhere, and merge its nodes into that project.
    # `trust` adds the operator's allowlist: an origin outside it never yields the slug.
    if repo:
        return unicodedata.normalize("NFC", repo)
    if trust_origin:
        origin_filter = trust.origin_allowed if trust is not None else None
        identity = repo_identity(root, origin_filter=origin_filter)
    else:
        identity = repo_identity(root, trust_origin=False)
    return unicodedata.normalize("NFC", identity)


def _dependents(root: Path, candidates: list[Path], context: Context, previous: set[str], only: set[str]) -> set[str]:
    """Unchanged files whose index output can change because the file set changed.

    The Python indexer resolves imports against the module map and its set of local name
    parts, and the docs indexer links only to files that exist. When a batch adds or removes
    files, a file whose bytes name an added or removed path, module or part re-indexes too,
    and so does every module inside a package whose module key came or went (relative
    imports bind the package without naming it). A byte search over-selects; it never
    misses a name the indexers would resolve.
    """
    current = {canonical_path(relative_path(path, root).as_posix()) for path in candidates}
    gone_or_new = current ^ previous
    if not gone_or_new:
        return set()
    old_dotted = {dotted for item in previous if (dotted := canonical_dotted(item))}
    new_dotted = {canonical_path(dotted) for dotted in context.module_keys}
    changed_dotted = old_dotted ^ new_dotted
    # An import that resolves through a module key names that key's last part; a top-level
    # import that the local-parts rule decides names the part itself; a doc link names the
    # file. Parts that stay in use somewhere (a package name) are not a token.
    old_parts = {part for dotted in old_dotted for part in dotted.split(".")}
    new_parts = {part for dotted in new_dotted for part in dotted.split(".")}
    tokens = {item.rsplit("/", 1)[-1] for item in gone_or_new}
    tokens |= {dotted.rsplit(".", 1)[-1] for dotted in changed_dotted}
    tokens |= old_parts ^ new_parts
    needles = [token.encode("utf-8", "surrogateescape") for token in sorted(tokens) if token]
    selected: set[str] = set()
    for path in candidates:
        relative = canonical_path(relative_path(path, root).as_posix())
        if relative in only:
            continue
        dotted = canonical_dotted(relative)
        if dotted and any(dotted.startswith(name + ".") for name in changed_dotted):
            selected.add(relative)
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if any(needle in data for needle in needles):
            selected.add(relative)
    return selected


def index_repository(
    graph: Graph,
    root: Path,
    *,
    now: str | None = None,
    force: bool = False,
    repo: str | None = None,
    trust_origin: bool = True,
    trust: TrustConfig | None = None,
    files: list[Path] | None = None,
    only: set[str] | None = None,
) -> Summary:
    """Index one tree. `files` and `only` serve `watch`; plain callers leave both out.

    `files` is the tree's file list from the caller's own walk, which applied the same
    ignore rules as `iter_files`. `only` holds the canonical paths the caller saw change:
    every other file with a record counts as unchanged without a hash. With `files`, a
    file whose output a changed file set or manifest makes stale re-indexes too.
    """
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    repo = repo_name(root, repo=repo, trust_origin=trust_origin, trust=trust)
    summary = Summary(repo=repo)
    stamp = now_iso(now)
    context = Context(repo=repo, root=root)

    previous = graph.index_records(repo)
    seen: set[str] = set()

    # Pass 1: file list and module map, before any parsing.
    candidates: list[Path] = []
    ignore_set = trust.ignore_set() if trust is not None else None
    walked = files if files is not None else iter_files(
        root,
        ignore=ignore_set,
        on_ignore=lambda _rel: _bump(summary, "skipped_ignore"),
        on_ignore_dir=lambda _rel: _bump(summary, "skipped_ignore_dirs"),
    )
    for path in walked:
        if _secret_like(path):
            summary.skipped_secret += 1
            continue
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            if files is None:
                raise
            continue  # gone since the caller's walk: the removal pass drops it
        if size > MAX_FILE_BYTES:
            summary.skipped_large += 1
            continue
        candidates.append(path)
        dotted = _dotted(path, root)
        if dotted:
            if dotted in context.module_keys:
                context.collisions.add(dotted)
            context.module_keys[dotted] = f"module:{repo}:{dotted}"

    summary.files = len(candidates)
    # Manifests decide the import-name to distribution mapping. When they change, every
    # Python file re-indexes, so no `imports` edge keeps a stale mapping tier.
    context.py_declared, context.py_scripts, manifest_digest = pydeps.scan_manifests(root, candidates)
    manifest_meta = f"pydeps:{repo}"
    manifests_changed = graph.meta_value(manifest_meta) != manifest_digest
    repo_node = Node(kind="repository", key=repo_key(repo), name=repo, repo=repo, attrs={"root": str(root)})
    graph.upsert_node(repo_node)
    # For `watch` (a caller-supplied file list), files whose output depends on the changed
    # file set re-index even when their own bytes did not change.
    stale_set: set[str] = set()
    if files is not None:
        stale_set = _dependents(root, candidates, context, set(previous), only or set())
        if only is not None:
            only = set(only) | stale_set

    # Pass 2: hash, skip unchanged, index changed.
    # Two distinct files can canonicalise onto one key: on POSIX a literal `a\b.py` sits next to
    # `a/b.py`, and a precomposed name sits next to its decomposed twin. The second is refused
    # with an error, never silently written over the first: a crafted repository must not be able
    # to hide a file from the graph.
    first_raw: dict[str, str] = {}
    for path in candidates:
        raw_relative = relative_path(path, root).as_posix()
        relative = canonical_path(raw_relative)
        clash = first_raw.get(relative)
        if clash is not None and clash != raw_relative:
            summary.failed += 1
            if len(summary.errors) < 100:
                summary.errors.append(
                    f"{raw_relative}: collision: {clash!r} and {raw_relative!r} "
                    f"both canonicalise to {relative!r}; only the first is indexed"
                )
            seen.add(relative)
            continue
        first_raw[relative] = raw_relative
        seen.add(relative)
        record = previous.get(relative)
        stale_mapping = manifests_changed and path.suffix == ".py"
        if only is not None and relative not in only and record and not stale_mapping:
            summary.unchanged += 1
            continue
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                summary.skipped_large += 1
                continue
            digest = sha256_file(path)
        except FileNotFoundError:
            if files is None:
                raise
            seen.discard(relative)
            continue
        # A file that failed to parse is retried on the next run, so its warning repeats.
        stale = stale_mapping or relative in stale_set
        if record and record["sha256"] == digest and record["indexer"] != "failed" and not force and not stale:
            summary.unchanged += 1
            continue

        nodes: list[Node] = [
            Node(kind="file", key=f"file:{repo}:{relative}", name=path.name, repo=repo, path=relative)
        ]
        edges: list[Edge] = [
            Edge(src=repo_key(repo), dst=f"file:{repo}:{relative}", kind="contains", path=relative)
        ]
        used = "base"
        for module in INDEXERS:
            if module.matches(path):
                try:
                    extra_nodes, extra_edges = module.index(path, context, relative)
                except RecursionError:
                    summary.failed += 1
                    if len(summary.errors) < 100:
                        summary.errors.append(f"{relative}: {module.NAME}: recursion limit hit")
                    extra_nodes, extra_edges = [], []
                    used = "failed"
                except Exception as exc:  # one hostile file must not end the run
                    summary.failed += 1
                    if len(summary.errors) < 100:
                        summary.errors.append(f"{relative}: {module.NAME}: {exc}")
                    extra_nodes, extra_edges = [], []
                    used = "failed"
                else:
                    nodes.extend(extra_nodes)
                    edges.extend(extra_edges)
                    used = module.NAME
                break

        graph.replace_file(repo, relative, digest, size, used, nodes, edges, stamp)
        summary.indexed += 1
        summary.nodes += len(nodes)
        summary.edges += len(edges)

    # Files that disappeared take their nodes with them - but only while one working
    # tree owns the key. A second checkout of the same origin (two clones, a submodule
    # of the same project) indexes different paths under the same repo name; deleting
    # what it does not carry would erase the other tree's files, nodes and the edges
    # that justify a security answer. The reader must never see a silently clean graph.
    roots = graph.repo_roots(repo)
    other_trees = [item for item in roots if item != str(root)]
    if other_trees:
        # Paths can arrive through submodules, so even this message is filtered: an
        # escape byte in a name must not rewrite the terminal it is printed in.
        summary.warning = (
            f"'{_printable(repo)}' has more than one working tree: indexing {_printable(str(root))} "
            f"while {', '.join(_printable(item) for item in other_trees)} "
            "is also recorded. Files missing here were NOT deleted (they belong to the other tree). "
            "To index both apart, give one a name: index --repo NAME PATH"
        )
    else:
        for relative in sorted(set(previous) - seen):
            graph.remove_file(repo, relative)
    graph.add_repo_root(repo, str(root))

    # Import bindings resolve only once the whole symbol table is in, and orphan edges can
    # exist while files are indexed in order; both resolve once at the end.
    _resolve_import_bindings(graph, repo, {f"module:{repo}:{d}" for d in context.collisions})
    _link_web_endpoints(graph, repo)
    graph.prune()
    _drop_orphan_dependencies(graph)
    with graph.conn:
        graph.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (manifest_meta, manifest_digest)
        )
    return summary


def _drop_orphan_dependencies(graph: Graph) -> None:
    """Drop shared `dependency:pypi:*` nodes that nothing points at any more.

    The nodes have no repository and no owning file (two repositories share one), so the
    per-file cleanup never removes them. A node with no incoming edge is stale.
    """
    with graph.conn:
        graph.conn.execute(
            "DELETE FROM nodes WHERE kind = 'dependency' AND key LIKE 'dependency:pypi:%' "
            "AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.dst = nodes.key)"
        )


def index_workspace(
    graph: Graph, root: Path, *, now: str | None = None, force: bool = False, trust: TrustConfig | None = None
) -> list[dict]:
    """Index the root repository, when it is one, and every child git repository.

    Nested repositories are never folded into the parent: each keeps its own name and keys, so a
    query can tell which project an answer comes from. The operator trust config applies to
    every tree the call touches: ignore rules especially, so one run cannot half-obey them.
    """
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    summaries: list[Summary] = []
    if (root / ".git").exists():
        # The root was named by the operator, so its own origin is theirs.
        summaries.append(index_repository(graph, root, now=now, force=force, trust=trust))
    for child in sorted(root.iterdir()):
        if child.is_dir() and (child / ".git").exists() and child.name not in SKIP_DIRS:
            summaries.append(
                index_repository(graph, child, now=now, force=force, trust_origin=False, trust=trust)
            )
    return [summary.as_dict() for summary in summaries]


def _bump(summary: Summary, field_name: str) -> None:
    setattr(summary, field_name, getattr(summary, field_name) + 1)


def summary_json(summaries: list[dict]) -> str:
    return json.dumps(summaries, indent=2, sort_keys=True)
