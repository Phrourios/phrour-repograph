"""Detection rule indexer for Sigma, YARA and Semgrep.

Sigma is read with a line scan over the documented subset: top-level `title`, `id`, `level`,
`status`, `logsource`, and a `tags` list. YARA is read with a regex over rule headers and a
`meta:` scan. Semgrep rule files (`rules:` lists) contribute one node per rule with `id`,
`severity` and tags. Neither rule body is evaluated; a rule is never compiled, matched or run.

A technique tag such as `attack.t1071.001` becomes a node keyed `technique:MITRE:T1071.001`
and one `detects` edge from the rule.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import Edge, Node
from . import Context

NAME = "rules"

YARA_SUFFIXES = {".yar", ".yara"}
YAML_SUFFIXES = {".yml", ".yaml"}
TITLE_RE = re.compile(r"(?m)^title:\s*\S")
LOGSOURCE_RE = re.compile(r"(?m)^logsource:\s*$")
TAG_RE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)
MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
YARA_RULE_RE = re.compile(
    r"^[ \t]*(?:private[ \t]+|global[ \t]+)*rule[ \t]+([A-Za-z_]\w*)"
    r"(?:[ \t]*:[ \t]*([\w.\- ,]+))?\s*\{",
    re.MULTILINE,
)
SEMGREP_HEAD_RE = re.compile(r"(?m)^rules:\s*$")
SEMGREP_ITEM_RE = re.compile(r"(?m)^\s*-\s+id:\s*\S")


def matches(path: Path) -> bool:
    """True for YARA files, Sigma YAML (`title:` + `logsource:`) and Semgrep rule YAML."""
    suffix = path.suffix.lower()
    if suffix in YARA_SUFFIXES:
        return True
    if suffix in YAML_SUFFIXES:
        head = _head(path)
        if SEMGREP_HEAD_RE.search(head) and SEMGREP_ITEM_RE.search(head):
            return True
        return bool(TITLE_RE.search(head) and LOGSOURCE_RE.search(head))
    return False


def index(path: Path, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in YARA_SUFFIXES:
        rules = _yara_rules(text, context, relative)
    elif SEMGREP_HEAD_RE.search(text) and SEMGREP_ITEM_RE.search(text):
        rules = _semgrep_rules(text, context, relative)
    else:
        rules = _sigma_rules(text, context, relative)
    return _finish(rules)


def _head(path: Path, limit: int = 64 * 1024) -> str:
    try:
        with path.open("rb") as handle:
            return handle.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return ""


class _Draft:
    """One parsed rule, before keys are assigned."""

    def __init__(self) -> None:
        self.name = ""
        self.line: int | None = None
        self.attrs: dict = {}
        self.logsource: dict = {}
        self.tags: list[str] = []


def _finish(drafts: list[_Draft]) -> tuple[list[Node], list[Edge]]:
    nodes: dict[str, Node] = {}
    edges: dict[tuple[str, str, str], Edge] = {}
    for draft in drafts:
        rule_path = draft.attrs.get("_path", "")
        repo = draft.attrs.pop("_repo", "")
        key = draft.attrs.pop("_key", "")
        draft.attrs.pop("_path", None)
        node = Node(
            kind="rule",
            key=key,
            name=draft.name or key,
            repo=repo,
            path=rule_path,
            line=draft.line,
            attrs={**draft.attrs, "logsource": draft.logsource, "tags": draft.tags},
        )
        nodes[key] = node
        file_key = f"file:{repo}:{rule_path}"
        edges[(file_key, key, "defines")] = Edge(
            src=file_key, dst=key, kind="defines", path=rule_path, line=draft.line
        )
        for technique in sorted(_techniques(draft.tags)):
            technique_key = f"technique:MITRE:{technique}"
            nodes[technique_key] = Node(
                kind="technique",
                key=technique_key,
                name=technique,
                repo=repo,
                attrs={"framework": "MITRE ATT&CK"},
            )
            edges[(key, technique_key, "detects")] = Edge(
                src=key,
                dst=technique_key,
                kind="detects",
                path=rule_path,
                line=draft.line,
                attrs={"technique": technique},
            )
    ordered_nodes = [nodes[k] for k in sorted(nodes)]
    ordered_edges = [edges[k] for k in sorted(edges)]
    return ordered_nodes, ordered_edges


def _techniques(tags: list[str]) -> set[str]:
    found: set[str] = set()
    for tag in tags:
        if MITRE_ID_RE.match(tag):
            found.add(tag.upper())
            continue
        for match in TAG_RE.finditer(tag):
            found.add(match.group(1).upper())
    return found


def _strip_comment(raw: str) -> str:
    quote: str | None = None
    for position, char in enumerate(raw):
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (position == 0 or raw[position - 1] in " \t"):
            return raw[:position].rstrip()
    return raw.rstrip()


def _scalar(text: str):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [_scalar(part) for part in inner.split(",")] if inner else []
    return text


def _sigma_rules(text: str, context: Context, relative: str) -> list[_Draft]:
    values: dict[str, object] = {}
    logsource: dict[str, str] = {}
    tags: list[str] = []
    section: str | None = None

    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        if indent == 0:
            section = None
            key, separator, rest = content.partition(":")
            if not separator:
                continue
            key = key.strip()
            if key == "tags":
                section = "tags"
                inline = _scalar(rest)
                if isinstance(inline, list):
                    tags.extend(str(item) for item in inline)
                elif isinstance(inline, str) and inline:
                    tags.append(inline)
            else:
                section = key
                values[key] = _scalar(rest)
            continue
        if section == "tags" and content.startswith("- "):
            tags.append(str(_scalar(content[2:])))
        elif section == "logsource":
            key, separator, rest = content.partition(":")
            if separator:
                logsource[key.strip()] = _scalar(rest)
    title = values.get("title")
    if not isinstance(title, str) or not title.strip():
        return []
    draft = _Draft()
    draft.name = title.strip()
    draft.line = _find_line(text, title.strip())
    draft.attrs = {
        "format": "sigma",
        "id": values.get("id"),
        "level": values.get("level"),
        "status": values.get("status"),
        "_path": relative,
        "_repo": context.repo,
        "_key": f"rule:{context.repo}:{relative}",
    }
    allowed = ("product", "service", "category", "definition")
    draft.logsource = {
        key: logsource[key] for key in allowed if isinstance(logsource.get(key), str) and logsource[key]
    }
    draft.tags = sorted(set(tag for tag in tags if tag))
    return [draft]


def _semgrep_rules(text: str, context: Context, relative: str) -> list[_Draft]:
    """Line scan of the `rules:` list: id, severity, languages and tags per rule."""
    drafts: list[_Draft] = []
    current: _Draft | None = None
    section: str | None = None
    in_rules = False

    def flush() -> None:
        if current is not None and current.attrs.get("_key"):
            drafts.append(current)

    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        if indent == 0:
            flush()
            current = None
            section = None
            in_rules = content == "rules:"
            continue
        if not in_rules:
            continue
        if section == "tags" and content.startswith("- "):
            current.tags.append(str(_scalar(content[2:])))
            continue
        if content.startswith("- "):
            flush()
            current = _Draft()
            current.attrs = {
                "format": "semgrep",
                "id": None,
                "level": None,
                "status": None,
                "_path": relative,
                "_repo": context.repo,
                "_key": "",
            }
            section = None
            content = content[2:].strip()
            if not content:
                continue
        if current is None:
            continue
        key, separator, rest = content.partition(":")
        if not separator:
            continue
        key = key.strip()
        rest = rest.strip()
        if indent >= 4 and key == "tags" and not rest:
            section = "tags"
            continue
        section = None
        if key == "id" and rest:
            rule_id = str(_scalar(rest))
            current.name = rule_id
            current.line = _find_line(text, f"id: {rule_id}") or _find_line(text, f"id: {rule_id} ")
            current.attrs["id"] = rule_id
            current.attrs["_key"] = f"rule:{context.repo}:{relative}#{rule_id}"
        elif key == "severity" and rest:
            current.attrs["level"] = str(_scalar(rest))
        elif key == "languages" and rest:
            value = _scalar(rest)
            current.attrs["languages"] = value if isinstance(value, list) else [str(value)]
        elif key == "message" and rest:
            current.attrs["message"] = str(rest)[:120]
    flush()
    return [draft for draft in drafts if draft.attrs.get("_key")]


def _yara_rules(text: str, context: Context, relative: str) -> list[_Draft]:
    drafts: list[_Draft] = []
    for match in YARA_RULE_RE.finditer(text):
        name = match.group(1)
        tag_text = match.group(2) or ""
        line = text[: match.start()].count("\n") + 1
        tags = [item for item in re.split(r"[\s,]+", tag_text.strip()) if item]
        meta = _yara_meta(text, match.end())
        draft = _Draft()
        draft.name = name
        draft.line = line
        draft.attrs = {
            "format": "yara",
            "id": meta.get("id"),
            "level": meta.get("level") or meta.get("severity"),
            "status": meta.get("status"),
            "author": meta.get("author"),
            "_path": relative,
            "_repo": context.repo,
            "_key": f"rule:{context.repo}:{relative}#{name}",
        }
        draft.tags = sorted(set(tags))
        drafts.append(draft)
    return drafts


def _yara_meta(text: str, start: int) -> dict[str, str]:
    """Read scalar keys from the first `meta:` block after a rule header."""
    body = text[start:]
    meta: dict[str, str] = {}
    position = body.find("meta:")
    if position < 0:
        return meta
    for raw in body[position + len("meta:"):].splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith("}"):
            break
        if stripped in {"strings:", "condition:"}:
            break
        key, separator, rest = stripped.partition("=")
        if not separator:
            continue
        key = key.strip()
        value = rest.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        meta[key] = value
    return meta


def _find_line(text: str, needle: str) -> int | None:
    for lineno, raw in enumerate(text.splitlines(), 1):
        if needle in raw:
            return lineno
    return None
