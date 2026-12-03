"""Build a SEF 1.0 record for one impact analysis.

The record is an envelope: the graph gives the evidence, the findings say what needs review, and
the limitations say what a static graph cannot see. The envelope is Security Evidence Format 1.0.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from pathlib import Path

from . import __version__
from .graph import Graph
from .impact import Impact
from .index import now_iso

ENGINE = "phrour-repograph-impact"
PROJECT = "phrour-repograph"

SEVERITY = {
    "vulnerability": "high",
    "rule": "medium",
    "control": "medium",
    "identity": "medium",
    "service": "low",
    "function": "low",
    "module": "low",
    "class": "low",
}

EVIDENCE_TYPE = {
    "function": "function",
    "class": "function",
    "module": "function",
    "service": "function",
    "rule": "config",
    "control": "config",
    "policy": "config",
    "identity": "event",
    "vulnerability": "event",
}

LIMITATIONS = [
    "The graph is static; no code was executed.",
    "Call resolution is partial; cross-module and dynamic dispatch may be missing.",
    "No runtime behavior was observed, so reachability is a review prompt, not a proof.",
]


def dataset_sha256(graph: Graph, repo: str) -> str:
    """Hash the indexed file set: sha256 over sorted `path:sha256` lines."""
    records = graph.index_records(repo)
    lines = sorted(f"{path}:{record['sha256']}" for path, record in records.items())
    payload = "\n".join(lines).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "-", text.lower()).strip("-")
    return slug or "repo"


def _record_id(repo: str, subject_hash: str) -> str:
    candidate = f"phrour-repograph-{_slug(repo)}-{subject_hash[:8]}"
    return candidate[:64] if len(candidate) >= 3 else f"phrour-repograph-{candidate}"


def _location(node: dict) -> str:
    path = node.get("path") or "<unknown path>"
    line = node.get("line")
    return f"{path}:{line}" if line else path


def _evidence_type(kind: str) -> str:
    return EVIDENCE_TYPE.get(kind, "function")


def build_record(
    graph: Graph,
    repo: str,
    impact: Impact,
    *,
    since: str | None = None,
    command: str | None = None,
    timestamp: str | None = None,
) -> dict:
    """Return one SEF 1.0 record for `impact`."""
    subject_hash = dataset_sha256(graph, repo)
    subject_name = f"{repo}@{since or 'working-tree'}"

    findings: list[dict] = []
    evidence: list[dict] = []
    for index, node in enumerate(impact.highlighted, start=1):
        ev_id = f"ev-{index:04d}"
        evidence.append(
            {
                "id": ev_id,
                "type": _evidence_type(node["kind"]),
                "location": _location(node),
                "description": (
                    f"{node['kind']} {node['name']} is reachable from a changed file "
                    f"at depth {node['depth']}."
                ),
            }
        )
        findings.append(
            {
                "rule_id": f"CG-IMPACT-{node['kind'].upper()}",
                "title": f"Changed code reaches {node['kind']} {node['name']}",
                "severity": SEVERITY.get(node["kind"], "low"),
                "confidence": 0.5,
                "status": "requires_review",
                "description": (
                    f"A change to {', '.join(impact.changed_files) or 'the working tree'} reaches "
                    f"{node['kind']} {node['name']} at {_location(node)} through "
                    f"{len(node.get('via', [])) - 1} graph edges. Review the change against this node."
                ),
                "evidence": [ev_id],
                "details": {
                    "key": node["key"],
                    "depth": node["depth"],
                    "via": node.get("via", []),
                },
            }
        )

    if not findings:
        findings.append(
            {
                "rule_id": "CG-IMPACT-000",
                "title": "No affected security node found",
                "severity": "info",
                "confidence": 0.5,
                "status": "no_finding",
                "description": (
                    f"The change touches {len(impact.changed_nodes)} indexed nodes and reaches "
                    "no highlighted security node within the requested depth."
                ),
                "details": {
                    "changed_files": list(impact.changed_files),
                    "affected": len(impact.affected),
                },
            }
        )

    limitations = list(LIMITATIONS)
    limitations.extend(impact.unknowns)
    limitations = [text[:500] for text in limitations[:64]]

    record = {
        "schema_version": "1.0",
        "record_id": _record_id(repo, subject_hash),
        "project": PROJECT,
        "analysis": {
            "engine": ENGINE,
            "engine_version": __version__,
            "timestamp": now_iso(timestamp),
            "config": {
                "repo": repo,
                "since": since,
                "depth": impact.depth,
                "changed_files": list(impact.changed_files),
            },
        },
        "subject": {
            "type": "dataset",
            "sha256": subject_hash,
            "name": subject_name,
            "format": "phrour-repograph-index",
            "size_bytes": len(graph.index_records(repo)),
        },
        "findings": findings,
        "evidence": evidence,
        "limitations": limitations,
        "reproduction": {
            "command": command
            or (
                f"phrour-repograph impact {shlex.quote(repo)} --since {shlex.quote(since or 'HEAD')} "
                "--json --record impact.sef.json"
            ),
            "inputs": list(impact.changed_files),
        },
        "details": {
            "changed_files": list(impact.changed_files),
            "changed_nodes": list(impact.changed_nodes),
            "affected": list(impact.affected),
            "tests": list(impact.tests),
            "unknowns": list(impact.unknowns),
        },
    }
    return record


def write_record(path: str | Path, record: dict) -> Path:
    """Write the record as deterministic JSON and return the path."""
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target
