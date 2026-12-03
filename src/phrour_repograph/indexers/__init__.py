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
