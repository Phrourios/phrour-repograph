"""Review: what a change set does to the graph, written for a pull request.

`review BASE..HEAD` exports both commits with `git archive` (the work tree is never touched),
indexes each into a throwaway store under the same repository key, and diffs the two with the
code `record` uses. The answer is the same ranked events the Changes feed shows (new endpoints,
packages that moved closer to an endpoint, new security nodes), plus the blast radius of the
changed files and the tests that reach them.

Nothing here writes the operator's store. Output is Markdown for a PR comment or JSON.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .graph import Graph
from .history import SEVERITIES, SEVERITY_RANK, collect_facts, diff_facts, fact_row, rank_changes
from .impact import analyze, is_security_highlight
from .index import canonical_path, index_repository, repo_name
from .trust import TrustConfig

CACHE_KEEP = 8  # base stores kept per user; each holds one indexed commit
FIXED_TIME = "2000-01-01T00:00:00Z"  # both sides index at one time, so timestamps never differ
MAX_LIST = 25


class ReviewError(RuntimeError):
    pass


@dataclass
class Review:
    repo: str
    base: str
    head: str
    base_sha: str
    head_sha: str
    changed_files: list[str] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    affected: int = 0
    security: list[dict] = field(default_factory=list)
    tests: list[dict] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)
    blockers: list[dict] = field(default_factory=list)
    risk: dict = field(default_factory=dict)
    ms: int = 0
    cached: bool = False

    @property
    def worst(self) -> str | None:
        ranked = [e["severity"] for e in self.events if e["severity"] != "info"]
        return min(ranked, key=SEVERITY_RANK.__getitem__) if ranked else None

    def to_dict(self) -> dict:
        return {
            "repo": self.repo, "base": self.base, "head": self.head,
            "base_sha": self.base_sha, "head_sha": self.head_sha,
            "worst": self.worst, "changed_files": self.changed_files, "events": self.events,
            "counts": self.counts, "affected": self.affected, "security": self.security,
            "tests": self.tests, "unknowns": self.unknowns, "ms": self.ms, "cached": self.cached,
            "blockers": self.blockers, "risk": self.risk,
        }


def _git(root: Path, *args: str, binary: bool = False):
    try:
        result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)
    except FileNotFoundError as exc:  # pragma: no cover
        raise ReviewError("git is not installed or not on PATH") from exc
    if result.returncode != 0:
        message = result.stderr.decode(errors="replace").strip() or "git failed"
        raise ReviewError(f"git {' '.join(args)}: {message}")
    return result.stdout if binary else result.stdout.decode(errors="replace")


def parse_range(text: str) -> tuple[str, str]:
    """`BASE..HEAD`, `BASE...HEAD` (merge base of the two, as a PR shows it) or `BASE` (to HEAD)."""
    if "..." in text:
        base, head = text.split("...", 1)
        return f"{base or 'HEAD'}...", head or "HEAD"
    if ".." in text:
        base, head = text.split("..", 1)
        return base or "HEAD", head or "HEAD"
    return text, "HEAD"


def _resolve(root: Path, base: str, head: str) -> tuple[str, str]:
    head_sha = _git(root, "rev-parse", "--verify", f"{head}^{{commit}}").strip()
    if base.endswith("..."):
        base_sha = _git(root, "merge-base", base[:-3], head_sha).strip()
    else:
        base_sha = _git(root, "rev-parse", "--verify", f"{base}^{{commit}}").strip()
    return base_sha, head_sha


def _keep(member: tarfile.TarInfo, dest: str):
    """Regular files and directories only: `index` skips links, so a link never needs to exist,
    and an absolute or escaping link must not stop the review."""
    if not (member.isfile() or member.isdir()):
        return None
    if hasattr(tarfile, "data_filter"):
        try:
            return tarfile.data_filter(member, dest)
        except tarfile.FilterError:
            return None
    target = (Path(dest) / member.name).resolve()  # Python before 3.11.4
    return member if target.is_relative_to(Path(dest).resolve()) else None


def _export(root: Path, sha: str, into: Path) -> None:
    """Write the tree of `sha` into `into`: files and directories, never outside it."""
    data = _git(root, "archive", "--format=tar", sha, binary=True)
    into.mkdir(parents=True)
    dest = str(into.resolve())
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive.getmembers():
                kept = _keep(member, dest)
                if kept is not None:
                    archive.extract(kept, dest, set_attrs=False, **({"filter": "fully_trusted"}
                                    if hasattr(tarfile, "data_filter") else {}))
    except tarfile.TarError as exc:
        raise ReviewError(f"could not unpack {sha[:10]}: {exc}") from exc


def _index(tree: Path, db: Path, name: str, trust: TrustConfig | None) -> tuple[Graph, list]:
    graph = Graph(str(db))
    index_repository(graph, tree, now=FIXED_TIME, repo=name, trust_origin=False, trust=trust)
    return graph, collect_facts(graph)


def _index_on_top(base_db: Path, tree: Path, db: Path, name: str, trust: TrustConfig | None,
                  changed: list[str]) -> tuple[Graph, list]:
    """The head store as the base store plus a re-index of the changed files: the same path
    `watch` takes, which tests/test_watch.py holds equal to a full `index --force`."""
    from .watch import scan_tree

    # index_repository resolves the root; walk the same name, or a Windows 8.3 TEMP path
    # (RUNNER~1) leaves every walked file outside the resolved root (relative_to raises).
    tree = tree.resolve()
    shutil.copyfile(base_db, db)
    graph = Graph(str(db))
    files = [path for path, _ in scan_tree(tree, trust.ignore_set() if trust else None).values()]
    index_repository(graph, tree, now=FIXED_TIME, repo=name, trust_origin=False, trust=trust,
                     files=files, only={canonical_path(path) for path in changed})
    return graph, collect_facts(graph)


def default_cache() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "phrour-repograph" / "review"


def _cache_key(sha: str, name: str, trust: TrustConfig | None) -> str:
    from . import __version__

    rules = {"origins": sorted(trust.allowed_origins), "ignore": list(trust.ignore)} if trust else {}
    raw = json.dumps([sha, name, rules, __version__], sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _base_store(root: Path, sha: str, work: Path, name: str, trust: TrustConfig | None,
                cache: Path | None) -> tuple[Graph, list, bool]:
    """The indexed base commit, from the cache when it holds this exact commit and config."""
    target = work / "base.db"
    cached = cache / f"base-{_cache_key(sha, name, trust)}.db" if cache else None
    if cached is not None and cached.is_file():
        shutil.copyfile(cached, target)
        os.utime(cached)
        graph = Graph(str(target))
        return graph, collect_facts(graph), True
    _export(root, sha, work / "base")
    graph, facts = _index(work / "base", target, name, trust)
    graph.conn.commit()
    graph.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    if cached is not None:
        try:
            cache.mkdir(parents=True, exist_ok=True)
            # Two reviews of one commit must not write the same partial file.
            fd, name = tempfile.mkstemp(prefix="base-", suffix=".tmp", dir=cache)
            os.close(fd)
            partial = Path(name)
            try:
                shutil.copyfile(target, partial)
                partial.replace(cached)  # atomic: a reader never sees half a store
            finally:
                partial.unlink(missing_ok=True)
            for old in sorted(cache.glob("base-*.db"), key=lambda f: f.stat().st_mtime)[:-CACHE_KEEP]:
                old.unlink(missing_ok=True)
        except OSError:
            pass  # a cache that cannot be written only costs time
    return graph, facts, False


def run_review(root: str | Path, base: str, head: str = "HEAD", *, depth: int = 2,
               trust: TrustConfig | None = None, repo: str | None = None, full: bool = False,
               cache: Path | None = None) -> Review:
    """`full` indexes the head commit from scratch instead of on top of the base store.
    `cache` is a directory for indexed base commits (None: no cache)."""
    started = time.monotonic()
    root = Path(_git(Path(root), "rev-parse", "--show-toplevel").strip())
    base_sha, head_sha = _resolve(root, base, head)
    name = repo_name(root, repo=repo, trust=trust)
    review = Review(repo=name, base=base.rstrip("."), head=head, base_sha=base_sha, head_sha=head_sha)
    if base_sha == head_sha:
        review.ms = int((time.monotonic() - started) * 1000)
        return review
    review.changed_files = [
        line for line in _git(root, "diff", "--name-only", "--no-renames", base_sha, head_sha).splitlines() if line
    ]
    with tempfile.TemporaryDirectory(prefix="rg-review-") as tmp:
        work = Path(tmp)
        _export(root, head_sha, work / "head")
        base_graph, base_facts, review.cached = _base_store(root, base_sha, work, name, trust, cache)
        if full:
            head_graph, head_facts = _index(work / "head", work / "head.db", name, trust)
        else:
            head_graph, head_facts = _index_on_top(work / "base.db", work / "head", work / "head.db", name, trust,
                                                   review.changed_files)
        try:
            old = {(f.what, f.key): fact_row(f) for f in base_facts}
            new = {(f.what, f.key): f for f in head_facts}
            changes = diff_facts(old, new)
            review.events = rank_changes(changes, old, new)
            counts: dict[str, int] = {}
            for op, item in changes:
                what = item.what if hasattr(item, "what") else item["what"]
                counts[f"{what}{op}"] = counts.get(f"{what}{op}", 0) + 1
            review.counts = dict(sorted(counts.items()))
            _blast(review, head_graph, base_graph, depth)
        finally:
            base_graph.close()
            head_graph.close()
    review.ms = int((time.monotonic() - started) * 1000)
    return review


def _blast(review: Review, head_graph: Graph, base_graph: Graph, depth: int) -> None:
    """Blast radius on the head store; deleted files are measured on the base store."""
    head_paths = {row[0] for row in head_graph.conn.execute("SELECT path FROM files WHERE repo = ?", (review.repo,))}
    present = [p for p in review.changed_files if p in head_paths]
    gone = [p for p in review.changed_files if p not in head_paths]
    seen: dict[str, dict] = {}
    tests: dict[str, dict] = {}
    for graph, files in ((head_graph, present), (base_graph, gone)):
        if not files:
            continue
        impact = analyze(graph, review.repo, files, depth=depth)
        for node in impact.changed_nodes + impact.affected:
            seen.setdefault(node["key"], node)
        for test in impact.tests:
            tests.setdefault(test.get("key") or test.get("test", ""), test)
        review.unknowns.extend(u for u in impact.unknowns if "no indexed nodes" not in u)
        review.blockers.extend(b for b in impact.blockers if b not in review.blockers)
        if impact.risk:
            rank = {"high": 0, "medium": 1, "low": 2}
            if not review.risk or rank[impact.risk["level"]] < rank[review.risk["level"]]:
                review.risk = impact.risk
            else:
                review.risk = {**review.risk, "counts": {
                    **review.risk.get("counts", {}),
                    "blockers": review.risk.get("counts", {}).get("blockers", 0) + impact.risk["counts"]["blockers"],
                }}
    review.affected = len(seen)
    review.security = sorted(
        ({"key": n["key"], "kind": n.get("kind"), "name": n.get("name"), "path": n.get("path")}
         for n in seen.values() if is_security_highlight(n)),
        key=lambda n: (n["kind"] or "", n["name"] or ""),
    )
    review.tests = sorted(tests.values(), key=lambda t: (t.get("path") or "", t.get("name") or ""))


# ---------- output ----------

_BADGE = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def _md(text) -> str:
    """Neutralise Markdown and HTML in names that come from the reviewed code."""
    out = str(text if text is not None else "")
    for ch in "\\`*_[]<>|#!":
        out = out.replace(ch, "\\" + ch)
    return out.replace("\n", " ")


def _code(text) -> str:
    """A code span: backslash escapes do not work inside one, so backticks are dropped instead."""
    return "`" + str(text if text is not None else "").replace("`", "'").replace("\n", " ") + "`"


def _test_files(review: Review) -> list[tuple[str, int]]:
    files: dict[str, int] = {}
    for test in review.tests:
        path = test.get("path") or "?"
        files[path] = files.get(path, 0) + 1
    return sorted(files.items())


def to_markdown(review: Review) -> str:
    lines = [f"### PhrourRepograph review: {_md(review.repo)}", ""]
    span = f"`{review.base_sha[:10]}..{review.head_sha[:10]}`"
    if not review.changed_files:
        lines.append(f"No change between {span}.")
        return "\n".join(lines) + "\n"
    worst = review.worst
    verdict = f"**{_BADGE[worst]}**: needs a security look" if worst in ("critical", "high") else \
        (f"**{_BADGE[worst]}**" if worst else "**No security-relevant change**")
    lines.append(f"{verdict}. {len(review.changed_files)} file(s) changed, {review.affected} graph node(s) "
                 f"in the blast radius, {len(review.tests)} test(s) reach the change. {span}, {review.ms} ms"
                 f"{' (base from cache)' if review.cached else ''}.")
    lines.append("")
    level = (review.risk or {}).get("level")
    if review.blockers or level in ("high", "medium"):
        lines.append(f"**Before you merge** (risk: {_md(level or 'medium')}): "
                     f"{_md((review.risk or {}).get('reason') or '')}")
        lines.append("")
        for blocker in review.blockers[:8]:
            lines.append(f"- {_md(blocker['text'])}")
        if len(review.blockers) > 8:
            lines.append(f"- and {len(review.blockers) - 8} more")
        lines.append("")
    ranked = [e for e in review.events if e["severity"] != "info"]
    if ranked:
        lines += ["| Severity | What changed |", "|---|---|"]
        for event in ranked[:MAX_LIST]:
            lines.append(f"| {_BADGE[event['severity']]} | {_md(event['title'])} |")
        if len(ranked) > MAX_LIST:
            lines.append(f"| | and {len(ranked) - MAX_LIST} more |")
        lines.append("")
    summary = [e["title"] for e in review.events if e["severity"] == "info"]
    if summary:
        lines.append("Code: " + "; ".join(_md(s) for s in summary))
        lines.append("")
    if review.security:
        lines.append("<details><summary>Security nodes in the blast radius "
                     f"({len(review.security)})</summary>\n")
        for node in review.security[:MAX_LIST]:
            lines.append(f"- {_md(node['kind'])} {_code(node['name'])} in {_code(node['path'])}")
        lines.append("\n</details>\n")
    if review.tests:
        files = _test_files(review)
        lines.append(f"<details><summary>Tests to run: {len(review.tests)} in {len(files)} file(s)</summary>\n")
        python_files = [path for path, _ in files if path.endswith(".py")]
        if python_files:
            lines += ["```sh", "pytest " + " ".join(python_files[:40]), "```", ""]
        for path, count in files[:MAX_LIST]:
            names = [t.get("name") for t in review.tests if (t.get("path") or "?") == path]
            shown = ", ".join(_code(n) for n in names[:4]) + (f" and {count - 4} more" if count > 4 else "")
            lines.append(f"- {_code(path)} ({count}): {shown}")
        if len(files) > MAX_LIST:
            lines.append(f"- and {len(files) - MAX_LIST} more file(s)")
        lines.append("\n</details>\n")
    elif review.changed_files:
        lines.append("No test reaches the changed code.\n")
    if review.unknowns:
        lines.append("Not seen: " + "; ".join(_md(u) for u in review.unknowns[:5]))
    return "\n".join(lines).rstrip() + "\n"


def fails(review: Review, threshold: str | None) -> bool:
    if not threshold:
        return False
    if threshold not in SEVERITIES:
        raise ValueError(f"unknown severity {threshold!r}; use one of {', '.join(SEVERITIES)}")
    level = (review.risk or {}).get("level")
    if level in SEVERITY_RANK and SEVERITY_RANK[level] <= SEVERITY_RANK[threshold]:
        return True
    return any(SEVERITY_RANK[e["severity"]] <= SEVERITY_RANK[threshold] for e in review.events)
