"""Indexer interface. Each indexer declares NAME, matches(path) and index(path, context, relative)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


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


class ParseError(Exception):
    """A file cannot be parsed with the documented subset.

    Indexers raise this instead of recursing forever, expanding aliases or guessing. The
    indexer loop collects it per file: one hostile file fails alone and the run continues.
    """
