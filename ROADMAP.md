# Roadmap: PhrourRepograph

Dates are targets, not promises. Every item names the check that proves it done.

## Now: 0.1.x shipped

Published 2026-12-03: `v0.1.0` on PyPI with PEP 740 attestations, then `v0.1.1` through
`v0.1.3` the same day: reviewer-driven fixes (`README` correctness, `impact --no-index`,
public-text cleanup, PyPI keywords and classifiers) and a `--version` fix so the reported
version can no longer drift from the release. 123 tests, CI on `ubuntu` and `windows` for
Python 3.11-3.14, bench and `zizmor` green, and the suite verified by hand on macOS
(Python 3.13, Intel): 120 passed, 3 skipped for documented platform reasons. Listed on the
official MCP Registry (`io.github.Phrourios/phrour-repograph`, published from CI over GitHub
OIDC on every release tag).

Everything below landed in 0.1.x:

- Python indexer: modules, classes, functions, tests, imports, local calls, inferred references.
- Infrastructure indexer: Dockerfile, compose, Kubernetes YAML, Terraform; containers, images,
  services, hosts, networks, ports and dependencies.
- Rule indexer: Sigma and YARA rules, with MITRE technique nodes and `detects` edges.
- Document indexer: Markdown documents and the files they describe.
- SQLite store with content-hash skipping and edge pruning.
- Change impact with depth, key path, `--no-index` mode and security highlight.
- Test selection with the justifying key chain.
- CLI with `--json` on every result command and stable exit codes.
- MCP stdio server with five read-only tools (dual-era `2025-11-25` and `2026-07-28`).
- SEF 1.0 record from `impact --record`.
- Docs: `README`, `VISION`, this roadmap, architecture, ontology, research question.

Check: `python3 -m pytest -q` passes offline (123 collected; 1 skips without the validator
environment variable).

## Merged, not yet released: 0.2.0

Everything below is on `main` (PRs #20 to #29, 2026-12-03 to 2026-12-05) and in `CHANGELOG.md`
under `[Unreleased]`. CI (`ubuntu`, `windows`) and scorecard are green on `main` at `2e9757c`.
The release waits on the version bump, the tag and the publish workflow.

- **Record hardening (M1).** The SEF 1.0 schema ships as vendored files and every
  `impact --record` output is validated offline in the suite.
- **Indexer test bar (M2).** Every indexer family pins its exact emissions, with negative cases.
- **Cross-module call resolution (M3, M3b).** Imported symbols resolve to symbol granularity,
  with scope-aware guards and module-level fallback.
- **Web lens (M4, ontology 0.2).** HTTP endpoints are first-class `endpoint` nodes.
- **Repository identity (M5, schema v2).** The key comes from the normalized origin slug, with a
  name plus path-hash fallback; `--repo` still overrides.
- **Read-only by default (M6).** `impact` and `select-tests` open the store read-only, report
  `stale_index`, and index only with `--refresh`.
- **Trust model (M4 trust).** Operator-side ignore rules and origin allowlist, never read from the
  indexed repository; `provenance KEY` explains why a node exists.

Check: `python3 -m pytest -q` passes offline, and CI is green on `main`.

## Next: 0.3.0 — snapshots, watch and the read-only UI

- **Graph snapshots and `compare`.** Record immutable snapshot metadata per index run and add a
  `compare` command naming added, removed and changed nodes and edges between two snapshots or
  databases. Deferred from 0.2.0 so diffs run against a settled ontology (operator review,
  2026-12-03).
  *Check:* `phrour-repograph compare snap_a.db snap_b.db --json` outputs byte-identical diffs
  across repeated runs.
- **Read-only UI (`serve-ui`).** A local, deterministic viewer over one database: blast-radius
  desk, lens matrix, path workbench. First via `serve-ui` on the Python standard library only
  (bound to `127.0.0.1`, read-only SQLite URI, zero runtime dependencies), later as a
  pure-browser viewer once the schema settles. Any standalone UI product name needs a dated
  trademark check before public use. Concept reviewed 2026-12-03; plan before code.
  *Check:* `serve-ui` binds only `127.0.0.1`, leaves the database mtime and hash unchanged
  across every endpoint, and renders identical node coordinates for identical query inputs.
- **More languages.** Start with one language chosen by real repository need. Core stays
  `dependencies = []`; introduce an optional `[treesitter]` extra when stdlib parsing cannot
  hold grammar accuracy without guesswork. The indexer contract does not change.
  *Check:* the core wheel installs with zero dependencies, and the optional language extra
  passes the same positive/negative indexer test bar.
- **Watch mode.** Re-index changed files on filesystem changes, reusing SHA-256 skipping. Strictly
  last: incremental re-index already runs in 0.28 s for 318 files, so daemon complexity must pay
  for itself. Ship only if idle and peak usage stay inside the cost budget in `VISION`.
  *Check:* a sustained watch benchmark stays inside the `VISION` RSS and latency budget over
  1,000 files.

## Open decisions

Decided in 0.2.0 (2026-12-03 to 2026-12-05): repository identity (origin slug plus fallback,
M5), the first-class `endpoint` node (M4), and read-only `impact` by default (M6).

1. **Measured WAL concurrency under simultaneous CLI writes and MCP reads.** Build a
   multi-process stress benchmark (one `index` loop plus eight parallel read callers, 10 s) and
   measure lock and timeout behaviour on Linux and Windows before claiming concurrent
   write+read safety. WAL needs a local filesystem (not NFS or SMB).
2. **Multi-repo edge ownership and pruning.** Intra-repo edges stay owned by their repository.
   Decide whether workspace linker edges live in a provenance-tagged pass
   (`resolved_by = 'workspace_linker'`) or a separate table recomputed after
   `index --workspace`.

## Not scheduled

- Execution, sandboxing or dynamic analysis. That is MalCap and the lab.
- LLM summarisation of results. If it ever exists, it reads the JSON and never sits in the path.
- A hosted service or a web UI. Tailnet-only pages only, if one is ever built.
- Exploitability scoring. ExploitGraph owns that.
- Binary or firmware parsing. PatchScope, FirmwareSentinel and MemoryScope own those.
- Windows or macOS specific indexers.
