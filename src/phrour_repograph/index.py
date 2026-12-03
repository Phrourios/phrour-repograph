"""Index a repository or a workspace into the graph.

One pass builds the file list and the module map; each file is then handled by one indexer.
Unchanged files are skipped by content hash. Files that look like secrets are never read.
"""

from __future__ import annotations

import hashlib
import json
import os
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .graph import Graph
from .indexers import docs, infra, python_indexer, rules
from .model import Edge, Node, repo_key
from .modulemap import canonical_dotted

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


@dataclass
class Summary:
    repo: str
    files: int = 0
    indexed: int = 0
    unchanged: int = 0
    skipped_secret: int = 0
    skipped_large: int = 0
    failed: int = 0
    nodes: int = 0
    edges: int = 0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "repo": self.repo,
            "files": self.files,
            "indexed": self.indexed,
            "unchanged": self.unchanged,
            "skipped_secret": self.skipped_secret,
            "skipped_large": self.skipped_large,
            "failed": self.failed,
            "nodes": self.nodes,
            "edges": self.edges,
            "errors": list(self.errors),
        }


def _secret_like(path: Path) -> bool:
    return path.name in SECRET_NAMES or path.suffix.lower() in SECRET_SUFFIXES


def _dotted(path: Path, root: Path) -> str | None:
    return canonical_dotted(path.relative_to(root).as_posix())


def iter_files(root: Path):
    """Walk the tree once, skipping build, VCS and nested-repository directories.

    A child directory that holds its own `.git` is a separate repository: it is indexed on its own
    with `--workspace`, never folded into this repository's file set.
    """
    for current, dirs, files in os.walk(root):
        current_path = Path(current)
        kept = []
        for name in sorted(dirs):
            child = current_path / name
            if name in SKIP_DIRS or child.is_symlink():
                continue
            if (child / ".git").exists():
                continue
            kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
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


def _resolve_import_bindings(graph: Graph, repo: str) -> None:
    """Turn literal import bindings into symbol-level `calls` and `tests` edges.

    The Python indexer records what each import binds (`attrs.symbol`) and which names are
    called (`attrs.call`). Once every file is indexed, the full symbol table is known, so
    this pass materialises the precise edges: module -> symbol at 0.95 (the binding is
    written literally; only the cross-module link is inferred). A name that is not defined
    in the bound module is followed through at most three re-export hops (package facades),
    losing 0.05 per hop and stopping below 0.8. A module defines a name once, so a symbol
    target is never ambiguous; a name found nowhere gets no symbol edge at all, and the
    conservative module-level edge stays.

    Materialised edges are derived data: every run deletes the repo's materialised edges
    and recomputes them, so a change to an unchanged importer still re-resolves.
    """
    conn = graph.conn
    with conn:
        conn.execute(
            "DELETE FROM edges WHERE dst IN (SELECT key FROM nodes WHERE repo=?) "
            "AND json_extract(attrs, '$.recipe') IN ('PY-IMP-1', 'PY-ATT-1', 'TS-SYM-1')",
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
            "WHERE kind = 'references' AND dst IN (SELECT key FROM nodes WHERE repo = ?) "
            "AND (json_extract(attrs, '$.symbol') IS NOT NULL OR json_extract(attrs, '$.attribute') IS NOT NULL)",
            (repo,),
        )
        for src, dst, path, line, raw in rows:
            attrs = json.loads(raw)
            name = attrs.get("symbol") or attrs.get("attribute")
            if not name:
                continue
            if attrs.get("symbol"):
                chains[(src, name)] = dst
            if attrs.get("call"):
                candidates.append((src, dst, attrs, path, line))
        for src, base, attrs, path, line in candidates:
            name = attrs.get("symbol") or attrs.get("attribute")
            module, hops, seen = base, 0, set()
            while (module, name) not in symbols and hops < 3:
                step = chains.get((module, name))
                if step is None or step in seen:
                    break
                seen.add(step)
                module, hops = step, hops + 1
            target = symbols.get((module, name))
            if target is None:
                continue
            confidence = round(0.95 - 0.05 * hops, 2)
            if confidence < 0.8:
                continue
            is_test = src in test_keys
            recipe = "TS-SYM-1" if is_test else ("PY-IMP-1" if attrs.get("symbol") else "PY-ATT-1")
            graph.upsert_edge(
                Edge(
                    src=src,
                    dst=target,
                    kind="tests" if is_test else "calls",
                    provenance="inferred",
                    confidence=confidence,
                    path=path,
                    line=line,
                    attrs={"recipe": recipe, "via": base, "name": name, "hops": hops},
                )
            )


def index_repository(
    graph: Graph, root: Path, *, now: str | None = None, force: bool = False, repo: str | None = None
) -> Summary:
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    # --repo lets two same-named checkouts keep distinct node keys.
    repo = unicodedata.normalize("NFC", repo) if repo else root.name
    summary = Summary(repo=repo)
    stamp = now_iso(now)
    context = Context(repo=repo, root=root)

    previous = graph.index_records(repo)
    seen: set[str] = set()

    # Pass 1: file list and module map, before any parsing.
    candidates: list[Path] = []
    for path in iter_files(root):
        if _secret_like(path):
            summary.skipped_secret += 1
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            summary.skipped_large += 1
            continue
        candidates.append(path)
        dotted = _dotted(path, root)
        if dotted:
            context.module_keys[dotted] = f"module:{repo}:{dotted}"

    summary.files = len(candidates)
    repo_node = Node(kind="repository", key=repo_key(repo), name=repo, repo=repo, attrs={"root": str(root)})
    graph.upsert_node(repo_node)

    # Pass 2: hash, skip unchanged, index changed.
    # Two distinct files can canonicalise onto one key: on POSIX a literal `a\b.py` sits next to
    # `a/b.py`, and a precomposed name sits next to its decomposed twin. The second is refused
    # with an error, never silently written over the first: a crafted repository must not be able
    # to hide a file from the graph.
    first_raw: dict[str, str] = {}
    for path in candidates:
        raw_relative = path.relative_to(root).as_posix()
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
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            summary.skipped_large += 1
            continue
        digest = sha256_file(path)
        record = previous.get(relative)
        # A file that failed to parse is retried on the next run, so its warning repeats.
        if record and record["sha256"] == digest and record["indexer"] != "failed" and not force:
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

    # Files that disappeared take their nodes with them.
    for relative in sorted(set(previous) - seen):
        graph.remove_file(repo, relative)

    # Import bindings resolve only once the whole symbol table is in, and orphan edges can
    # exist while files are indexed in order; both resolve once at the end.
    _resolve_import_bindings(graph, repo)
    graph.prune()
    return summary


def index_workspace(graph: Graph, root: Path, *, now: str | None = None, force: bool = False) -> list[dict]:
    """Index the root repository, when it is one, and every child git repository.

    Nested repositories are never folded into the parent: each keeps its own name and keys, so a
    query can tell which project an answer comes from.
    """
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    summaries: list[Summary] = []
    if (root / ".git").exists():
        summaries.append(index_repository(graph, root, now=now, force=force))
    for child in sorted(root.iterdir()):
        if child.is_dir() and (child / ".git").exists() and child.name not in SKIP_DIRS:
            summaries.append(index_repository(graph, child, now=now, force=force))
    return [summary.as_dict() for summary in summaries]


def summary_json(summaries: list[dict]) -> str:
    return json.dumps(summaries, indent=2, sort_keys=True)
