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

## Next: 0.2.0 — ontology lock and verification bar

- **Record hardening.** Validate every `impact --record` output against the Security Evidence
  Format 1.0 schema inside the test suite, so a broken record fails CI and not a reader. The
  schema ships with the tests instead of living behind an environment variable.
  *Check:* `pytest tests/test_sef_schema.py` validates positive records and rejects malformed
  fixtures offline.
- **Indexer test bar.** Every indexer keeps a fixture test proving the exact nodes and edges it
  emits, including negative cases where non-matching or malformed syntax must emit zero false
  edges.
  *Check:* each indexer module has a paired positive/negative fixture suite passing in `pytest`.
- **Cross-module Python call resolution.** Resolve imported symbol aliases (`from pkg import fn`)
  across modules so `impact` and `select-tests` narrow below whole-module granularity where
  static imports allow, with confidence-gated edges and module-level fallback when an import is
  re-exported or ambiguous.
  *Check:* editing one unreferenced function in a multi-function module no longer selects tests
  that import only a sibling function, at `--min-confidence 0.9`.
- **Web lens.** Map HTTP routes, handlers and middleware (FastAPI, Flask, stdlib patterns) to
  `service` and `port` nodes, settling the `endpoint` node design in `ONTOLOGY_VERSION 0.2`.
  *Check:* a fixture repo links `port` -> `service` -> route/handler -> `function` in
  `lens --json`.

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

1. **Repository identity across checkouts and workspaces.** Today the repo key comes from the
   directory name, which collides when two checkouts share a folder name. Decide between an
   explicit `--repo` override, a normalized git remote origin slug
   (`github.com/org/repo`) with a directory-plus-root-hash fallback for remotes-free checkouts,
   or both.
2. **First-class `endpoint` node kind vs. `function` entrypoint attributes.** The Python indexer
   currently uses function attributes; HTTP routes, middleware and Kubernetes Ingress rules in
   the 0.2.0 web lens force the choice before `ONTOLOGY_VERSION 0.2` locks. A first-class
   `endpoint` would link `exposes` (service/port) to `handles` (handler function) and give
   ExploitGraph an exact network-entry anchor.
3. **Flipping `impact` from auto-index to read-only by default.** `v0.1.x` shipped `--no-index`
   with auto-index still the default. For 0.2.0, decide whether `impact` becomes strictly
   read-only by default — `--refresh` opts into indexing, and stale working-tree hashes print a
   stderr warning or a `stale_index: true` JSON field instead of silently mutating the database
   behind an open MCP server.
4. **Measured WAL concurrency under simultaneous CLI writes and MCP reads.** `open_readonly`
   already opens a `mode=ro` URI with `query_only` and `busy_timeout=5000`. Build a
   multi-process stress benchmark (one `index` loop plus eight parallel read callers, 10 s) and
   measure lock and timeout behaviour on Linux and Windows before claiming concurrent
   write+read safety, and record that WAL needs a local filesystem (not NFS or SMB).
5. **Multi-repo edge ownership and pruning.** The `dependency` kind exists while cross-repo
   resolution rules do not. Intra-repo edges stay owned by their repository so re-indexing repo
   A prunes only A's edges; decide whether workspace linker edges live in a provenance-tagged
   pass (`resolved_by = 'workspace_linker'`) or a separate table recomputed after
   `index --workspace`.

## Not scheduled

- Execution, sandboxing or dynamic analysis. That is MalCap and the lab.
- LLM summarisation of results. If it ever exists, it reads the JSON and never sits in the path.
- A hosted service or a web UI. Tailnet-only pages only, if one is ever built.
- Exploitability scoring. ExploitGraph owns that.
- Binary or firmware parsing. PatchScope, FirmwareSentinel and MemoryScope own those.
- Windows or macOS specific indexers.
