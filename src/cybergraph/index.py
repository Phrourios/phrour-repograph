"""Index a repository or a workspace into the graph.

One pass builds the file list and the module map; each file is then handled by one indexer.
Unchanged files are skipped by content hash. Files that look like secrets are never read.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .graph import Graph
from .indexers import docs, infra, python_indexer, rules
from .model import Edge, Node, repo_key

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
    ".cybergraph",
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
    nodes: int = 0
    edges: int = 0

    def as_dict(self) -> dict:
        return {
            "repo": self.repo,
            "files": self.files,
            "indexed": self.indexed,
            "unchanged": self.unchanged,
            "skipped_secret": self.skipped_secret,
            "skipped_large": self.skipped_large,
            "nodes": self.nodes,
            "edges": self.edges,
        }


def _secret_like(path: Path) -> bool:
    return path.name in SECRET_NAMES or path.suffix.lower() in SECRET_SUFFIXES


def _dotted(path: Path, root: Path) -> str | None:
    if path.suffix != ".py":
        return None
    relative = path.relative_to(root).with_suffix("")
    parts = list(relative.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else None


def iter_files(root: Path):
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        yield path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(256 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def now_iso(explicit: str | None = None) -> str:
    if explicit:
        parsed = datetime.fromisoformat(explicit.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return datetime.now(tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def index_repository(graph: Graph, root: Path, *, now: str | None = None, force: bool = False) -> Summary:
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    repo = root.name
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
    for path in candidates:
        relative = path.relative_to(root).as_posix()
        seen.add(relative)
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            summary.skipped_large += 1
            continue
        digest = sha256_file(path)
        record = previous.get(relative)
        if record and record["sha256"] == digest and not force:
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
                extra_nodes, extra_edges = module.index(path, context, relative)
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

    # Orphan edges can exist while files are indexed in order; resolve them once at the end.
    graph.prune()
    return summary


def index_workspace(graph: Graph, root: Path, *, now: str | None = None, force: bool = False) -> list[dict]:
    """Index every child directory that is a git repository, or the root if it is one."""
    root = root.resolve()
    summaries: list[Summary] = []
    if (root / ".git").exists():
        summaries.append(index_repository(graph, root, now=now, force=force))
    else:
        for child in sorted(root.iterdir()):
            if child.is_dir() and (child / ".git").exists() and child.name not in SKIP_DIRS:
                summaries.append(index_repository(graph, child, now=now, force=force))
    return [summary.as_dict() for summary in summaries]


def summary_json(summaries: list[dict]) -> str:
    return json.dumps(summaries, indent=2, sort_keys=True)
