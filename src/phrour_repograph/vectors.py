"""Semantic side index: rank graph nodes for a free-text question.

This file never sits in the answer path. `impact`, `paths`, `select-tests` and `export` do not
read it. `search --semantic` uses it to suggest entry nodes; every result carries the label
`ranked` and a score, and the person picks which node to walk from.

Vectors live in their own SQLite file (`vectors.db` next to the graph by default). Two backends:

- `hash` (default, standard library): token and character-trigram feature hashing into a fixed
  number of signed dimensions, L2-normalised. Deterministic: the same graph gives the same
  vectors and the same ranking on every machine.
- `fastembed` (optional extra `[vectors]`): a small CPU embedding model. The model name and its
  dimension are stored in the file, and a query with another backend is refused.

Node text: kind, name, qualname, repo-relative path, document title, and for Python functions
and classes their docstring, read from the indexed working tree when it is present.
"""

from __future__ import annotations

import array
import ast
import hashlib
import math
import re
import sqlite3
from .private import private_store
from pathlib import Path

VECTORS_SCHEMA_VERSION = 1
HASH_DIM = 768
DEFAULT_FASTEMBED_MODEL = "BAAI/bge-small-en-v1.5"

_TOKEN_RE = re.compile(r"[A-Za-z][a-z]+|[A-Z]+(?![a-z])|\d+")
_STOP = {"the", "a", "an", "of", "to", "and", "or", "in", "is", "for", "on", "py", "def"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vectors (
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    text_sha TEXT NOT NULL,
    vec BLOB NOT NULL
);
"""


class VectorError(RuntimeError):
    """The side index cannot answer. The message names the next step."""


def tokens(text: str) -> list[str]:
    words = [word.lower() for word in _TOKEN_RE.findall(text or "")]
    return [word for word in words if word not in _STOP and len(word) > 1]


def _bucket(feature: str, dim: int) -> tuple[int, float]:
    digest = hashlib.blake2b(feature.encode(), digest_size=8).digest()
    value = int.from_bytes(digest, "little")
    return value % dim, (1.0 if (value >> 63) & 1 else -1.0)


def hash_embed(text: str, dim: int = HASH_DIM) -> list[float]:
    vec = [0.0] * dim
    words = tokens(text)
    features: list[tuple[str, float]] = [(f"w:{word}", 1.0) for word in words]
    features += [(f"b:{a}_{b}", 0.7) for a, b in zip(words, words[1:])]
    for word in set(words):
        padded = f"#{word}#"
        features += [(f"c:{padded[i:i + 3]}", 0.35) for i in range(len(padded) - 2)]
    for feature, weight in features:
        index, sign = _bucket(feature, dim)
        vec[index] += sign * weight
    norm = math.sqrt(sum(value * value for value in vec))
    return [value / norm for value in vec] if norm else vec


class _HashBackend:
    name = "hash"

    def __init__(self, dim: int = HASH_DIM):
        self.dim = dim
        self.model = f"hash-blake2b-{dim}"

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [hash_embed(text, self.dim) for text in texts]


class _FastEmbedBackend:
    name = "fastembed"

    def __init__(self, model: str = DEFAULT_FASTEMBED_MODEL):
        try:
            from fastembed import TextEmbedding  # type: ignore[import-not-found]
        except ImportError as exc:
            raise VectorError(
                "the fastembed backend needs the optional extra: pip install 'phrour-repograph[vectors]'"
            ) from exc
        self.model = model
        self._impl = TextEmbedding(model_name=model)
        self.dim = len(next(iter(self._impl.embed(["probe"]))))

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for vec in self._impl.embed(texts):
            values = [float(v) for v in vec]
            norm = math.sqrt(sum(v * v for v in values)) or 1.0
            out.append([v / norm for v in values])
        return out


def backend(name: str = "hash", model: str | None = None):
    if name == "hash":
        return _HashBackend()
    if name == "fastembed":
        return _FastEmbedBackend(model or DEFAULT_FASTEMBED_MODEL)
    raise VectorError(f"unknown vector backend: {name} (use hash or fastembed)")


def _pack(vec: list[float]) -> bytes:
    return array.array("f", vec).tobytes()


def _unpack(blob: bytes) -> array.array:
    out = array.array("f")
    out.frombytes(blob)
    return out


def _docstrings(root: Path, relative: str) -> dict[int, str]:
    """Docstrings by definition line for one Python file under `root`. Empty on any problem."""
    path = root / relative
    try:
        if path.stat().st_size > 1024 * 1024:
            return {}
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError, ValueError):
        return {}
    found: dict[int, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            doc = ast.get_docstring(node)
            if doc:
                found[node.lineno] = doc[:600]
        elif isinstance(node, ast.Module):
            doc = ast.get_docstring(node)
            if doc:
                found[0] = doc[:600]
    return found


EMBED_KINDS = {
    "module", "class", "function", "test", "doc", "service", "container", "image", "host",
    "endpoint", "middleware", "rule", "technique", "dependency", "vulnerability", "control",
    "identity", "policy",
}


def node_texts(graph) -> list[tuple[str, str, str]]:
    """(key, kind, text) for every embeddable node, sorted by key."""
    rows = graph.conn.execute("SELECT key, kind, name, repo, path, line, attrs FROM nodes ORDER BY key").fetchall()
    doc_cache: dict[tuple[str, str], dict[int, str]] = {}
    roots: dict[str, list[Path]] = {}
    out = []
    import json

    for row in rows:
        if row["kind"] not in EMBED_KINDS:
            continue
        try:
            attrs = json.loads(row["attrs"]) if row["attrs"] else {}
        except (json.JSONDecodeError, TypeError):
            attrs = {}
        parts = [row["kind"], row["name"] or "", str(attrs.get("qualname") or ""), row["path"] or ""]
        for field in ("title", "method", "route", "technique", "summary", "description"):
            if isinstance(attrs.get(field), str):
                parts.append(attrs[field])
        if row["path"] and row["path"].endswith(".py") and row["kind"] in {"module", "class", "function", "test"}:
            repo = row["repo"] or ""
            if repo not in roots:
                roots[repo] = [Path(item) for item in graph.repo_roots(repo)] if repo else []
            cache_key = (repo, row["path"])
            if cache_key not in doc_cache:
                doc_cache[cache_key] = {}
                for root in roots[repo]:
                    if (root / row["path"]).is_file():
                        doc_cache[cache_key] = _docstrings(root, row["path"])
                        break
            line = 0 if row["kind"] == "module" else (row["line"] or -1)
            doc = doc_cache[cache_key].get(line)
            if doc:
                parts.append(doc)
        out.append((row["key"], row["kind"], " ".join(part for part in parts if part)))
    return out


class VectorStore:
    def __init__(self, path: str | Path, readonly: bool = False):
        self.path = Path(path)
        if readonly:
            if not self.path.exists():
                raise VectorError(f"no vector index at {self.path}; run: phrour-repograph embed")
            private_store(self.path)
            self.conn = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
            self.conn.execute("PRAGMA query_only = ON")
        else:
            private_store(self.path)
            self.conn = sqlite3.connect(self.path)
            self.conn.executescript(SCHEMA)
            self.conn.execute("PRAGMA user_version = %d" % VECTORS_SCHEMA_VERSION)
        self.conn.row_factory = sqlite3.Row

    def close(self) -> None:
        self.conn.close()

    def meta(self) -> dict:
        return {row["key"]: row["value"] for row in self.conn.execute("SELECT key, value FROM meta")}

    def build(self, graph, impl) -> dict:
        """Embed every node whose text changed since the last build; drop vanished nodes."""
        meta = self.meta()
        if meta and (meta.get("backend") != impl.name or meta.get("model") != impl.model):
            self.conn.execute("DELETE FROM vectors")
        items = node_texts(graph)
        have = {row["key"]: row["text_sha"] for row in self.conn.execute("SELECT key, text_sha FROM vectors")}
        todo = []
        for key, kind, text in items:
            sha = hashlib.sha256(text.encode()).hexdigest()
            if have.get(key) != sha:
                todo.append((key, kind, text, sha))
        live = {key for key, _, _ in items}
        gone = sorted(set(have) - live)
        with self.conn:
            self.conn.executemany("DELETE FROM vectors WHERE key=?", [(key,) for key in gone])
            for start in range(0, len(todo), 256):
                batch = todo[start:start + 256]
                vecs = impl.embed([text for _, _, text, _ in batch])
                self.conn.executemany(
                    "INSERT OR REPLACE INTO vectors(key, kind, text_sha, vec) VALUES(?,?,?,?)",
                    [(key, kind, sha, _pack(vec)) for (key, kind, _, sha), vec in zip(batch, vecs)],
                )
            for key, value in (("backend", impl.name), ("model", impl.model), ("dim", str(impl.dim))):
                self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (key, value))
        return {"backend": impl.name, "model": impl.model, "nodes": len(items), "embedded": len(todo), "removed": len(gone)}

    def search(self, text: str, impl=None, limit: int = 20, kinds: list[str] | None = None) -> list[dict]:
        meta = self.meta()
        if not meta:
            raise VectorError("the vector index is empty; run: phrour-repograph embed")
        if impl is None:
            impl = backend(meta["backend"], meta.get("model"))
        if impl.name != meta["backend"] or impl.model != meta.get("model"):
            raise VectorError(
                f"index built with {meta['backend']}/{meta.get('model')}, query uses {impl.name}/{impl.model}"
            )
        query = array.array("f", impl.embed([text])[0])
        scored = []
        for row in self.conn.execute("SELECT key, kind, vec FROM vectors ORDER BY key"):
            if kinds and row["kind"] not in kinds:
                continue
            vec = _unpack(row["vec"])
            score = sum(a * b for a, b in zip(query, vec))
            scored.append((round(score, 6), row["key"], row["kind"]))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            {"key": key, "kind": kind, "score": score, "label": "ranked"}
            for score, key, kind in scored[:limit]
            if score > 0
        ]
