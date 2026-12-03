"""Markdown indexer: one doc node per file, links to files that exist.

A doc documents a file when its text names a repo-relative path that exists on disk. A doc
references another doc when it carries a relative link to a `.md` file. Targets inside fenced
code blocks are ignored, so an example path is not a link.

Only paths that resolve inside the repository are followed. Absolute paths, URLs, anchors and
paths that climb out of the root are skipped.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path

from ..model import Edge, Node
from . import Context

NAME = "docs"

FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^#\s+(.+?)\s*$")
LINK_RE = re.compile(r"\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
PATH_RE = re.compile(r"(?<![\w./-])([\w-]+(?:/[\w.-]+)*\.[A-Za-z0-9]{1,12})(?![\w/.-])")


def matches(path: Path) -> bool:
    return path.suffix.lower() == ".md"


def index(path: Path, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    doc_key = f"doc:{context.repo}:{relative}"
    file_key = f"file:{context.repo}:{relative}"
    title, title_line = _title(text)
    nodes: dict[str, Node] = {
        doc_key: Node(
            kind="doc",
            key=doc_key,
            name=relative,
            repo=context.repo,
            path=relative,
            line=title_line,
            attrs={"title": title, "doc_format": "markdown"},
        )
    }
    edges: dict[tuple[str, str, str], Edge] = {
        (file_key, doc_key, "defines"): Edge(
            src=file_key, dst=doc_key, kind="defines", path=relative, line=title_line
        )
    }

    for lineno, line in _visible_lines(text):
        targets: list[tuple[str, bool]] = []
        for match in LINK_RE.finditer(line):
            targets.append((match.group(1), True))
        for match in PATH_RE.finditer(line):
            targets.append((match.group(1), False))
        for target, is_link in targets:
            resolved = _resolve(relative, target, is_link)
            if resolved is None or resolved == relative:
                continue
            if not (context.root / resolved).is_file():
                continue
            if resolved.lower().endswith(".md"):
                target_key = f"doc:{context.repo}:{resolved}"
                nodes[target_key] = Node(
                    kind="doc",
                    key=target_key,
                    name=resolved,
                    repo=context.repo,
                    attrs={"doc_format": "markdown"},
                )
                candidate = Edge(
                    src=doc_key,
                    dst=target_key,
                    kind="references",
                    path=relative,
                    line=lineno,
                    attrs={"link": target},
                )
            else:
                target_key = f"file:{context.repo}:{resolved}"
                candidate = Edge(
                    src=doc_key,
                    dst=target_key,
                    kind="documents",
                    provenance="observed" if is_link else "inferred",
                    confidence=1.0 if is_link else 0.5,
                    path=relative,
                    line=lineno,
                    attrs={
                        "source": "link" if is_link else "path",
                        **({} if is_link else {"heuristic": "bare-path-mention"}),
                    },
                )
            edge_key = (doc_key, target_key, candidate.kind)
            current = edges.get(edge_key)
            # A link outranks a bare mention of the same target, whatever line came first.
            if current is None or candidate.confidence > current.confidence:
                edges[edge_key] = candidate

    return [nodes[key] for key in sorted(nodes)], [edges[key] for key in sorted(edges)]


def _visible_lines(text: str):
    """Yield (lineno, line) outside fenced code blocks."""
    fence: str | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        match = FENCE_RE.match(raw)
        if match:
            marker = match.group(1)[0]
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            continue
        if fence is None:
            yield lineno, raw


def _title(text: str) -> tuple[str, int | None]:
    for lineno, line in _visible_lines(text):
        match = HEADING_RE.match(line)
        if match:
            return match.group(1).strip(), lineno
    return "", None


def _resolve(relative: str, target: str, is_link: bool) -> str | None:
    """Resolve a target and keep it inside the repo.

    A link is relative to the doc's folder, as Markdown defines it. A bare path in prose is
    relative to the repository root.
    """
    target = target.split("#", 1)[0].split("?", 1)[0].strip()
    if not target or "://" in target or target.startswith(("mailto:", "#")):
        return None
    candidate = target.lstrip("/") if target.startswith("/") else target
    if is_link and not target.startswith("/"):
        candidate = posixpath.join(posixpath.dirname(relative), candidate)
    resolved = posixpath.normpath(candidate)
    if resolved in {"", "."} or resolved.startswith("../") or resolved == "..":
        return None
    return resolved
