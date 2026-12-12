"""Graph entities and the fixed vocabularies.

The ontology is code, not configuration. A new node or edge kind is a schema change: bump
`ONTOLOGY_VERSION`, add it here, add a test, and say what reads it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

ONTOLOGY_VERSION = "0.3"

NODE_KINDS = {
    "repository",
    "file",
    "module",
    "class",
    "function",
    "test",
    "doc",
    "policy",
    "service",
    "container",
    "image",
    "host",
    "network",
    "port",
    "rule",
    "technique",
    "dependency",
    "vulnerability",
    "control",
    "identity",
    "device",
    "firmware",
    "endpoint",
    "middleware",
}

EDGE_KINDS = {
    "contains",
    "defines",
    "imports",
    "calls",
    "references",
    "tests",
    "exposes",
    "depends_on",
    "detects",
    "documents",
    "affects",
    "owns",
    "handles",
    "sits_before",
    "routes_to",
    "runs",
}

PROVENANCE = {"observed", "inferred"}

# Confidence tiers, documented in the README table.
# 1.0       observed: the relationship is written literally in a source file.
# 0.9 - 0.95  statically bound: the import binding is literal; only the cross-module link
#           is inferred (PY-IMP-1, PY-ATT-1, TS-SYM-1, WEB-SVC-1, WEB-RT-2, WEB-STD-1).
# 0.7 - 0.8  heuristic: a parser heuristic or naming convention inferred it ("a test file
#           imports a module, so it tests it" 0.8, unresolved imported-symbol call 0.8).
# 0.4 - 0.6 weak: a bare text mention or a guess-shaped link; review before trusting.
CONFIDENCE_OBSERVED = 1.0
CONFIDENCE_HEURISTIC = 0.7
CONFIDENCE_WEAK = 0.5


def printable(text: str) -> str:
    """Render text so it cannot forge terminal output.

    Names, paths and keys come from indexed files: a filename can carry `\x1b` or a
    newline, and every CLI line that prints such a value verbatim lets the file
    rewrite the analyst's own results. Backslash-escape every unsafe byte: the
    output stays ASCII-printable and the escaping is injective, so two different
    names never render the same. JSON emitters do not need this (the encoder
    escapes for them); every raw text line must pass through.
    """
    out = []
    for ch in text:
        code = ord(ch)
        if 0x20 <= code < 0x7F:
            out.append(ch)
        else:
            out.append(ch.encode("unicode_escape").decode("ascii"))
    return "".join(out)


SECURITY_KINDS = {"rule", "control", "vulnerability", "identity", "service", "technique", "endpoint"}


@dataclass(frozen=True)
class Node:
    """One entity. `key` is stable across runs and unique in the graph."""

    kind: str
    key: str
    name: str
    repo: str = ""
    path: str | None = None
    line: int | None = None
    attrs: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in NODE_KINDS:
            raise ValueError(f"unknown node kind: {self.kind}")
        if not self.key:
            raise ValueError("node key is empty")

    def as_row(self) -> dict:
        return {
            "key": self.key,
            "kind": self.kind,
            "name": self.name,
            "repo": self.repo,
            "path": self.path,
            "line": self.line,
            "attrs": dict(self.attrs),
        }


@dataclass(frozen=True)
class Edge:
    """A directed relationship. Inferred edges are always labelled as such."""

    src: str
    dst: str
    kind: str
    provenance: str = "observed"
    confidence: float = 1.0
    path: str | None = None
    line: int | None = None
    attrs: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in EDGE_KINDS:
            raise ValueError(f"unknown edge kind: {self.kind}")
        if self.provenance not in PROVENANCE:
            raise ValueError(f"unknown provenance: {self.provenance}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        if not self.src or not self.dst:
            raise ValueError("edge endpoints are empty")

    def as_row(self) -> dict:
        return {
            "src": self.src,
            "dst": self.dst,
            "kind": self.kind,
            "provenance": self.provenance,
            "confidence": self.confidence,
            "path": self.path,
            "line": self.line,
            "attrs": dict(self.attrs),
        }


def file_key(repo: str, path: str) -> str:
    return f"file:{repo}:{path}"


def symbol_key(repo: str, path: str, qualname: str) -> str:
    return f"symbol:{repo}:{path}#{qualname}"


def module_key(repo: str, dotted: str) -> str:
    return f"module:{repo}:{dotted}"


def repo_key(repo: str) -> str:
    return f"repo:{repo}"
