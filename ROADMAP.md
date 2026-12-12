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

## Release 0.2.0

Everything below is on `main` (PRs #20 to #29, 2026-12-03 to 2026-12-05) and in `CHANGELOG.md`
under `[0.2.0]`. The version bump landed on 2026-12-11; the `v0.2.0` tag starts the publish
workflow. (2026-12-11: heading changed from "Merged, not yet released".)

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

## Next: 0.3.0: the live security graph

Set by the operator on 2026-12-11. The users are SOC analysts, maintainers and security
reviewers. 0.3.0 turns the store into a live, local view: the code graph, the hosts and ports it
describes with their observed state, a semantic way in, and the advisories ExploitGraph links to
the code. The deterministic core does not change: `impact`, `paths`, `select-tests` and `export`
read the same graph with the same answers. Every live or ranked layer sits beside it, in its own
table or file, and says that it is live or ranked.

Order of work: M1 and M4 in parallel, then M2, M3, M5, M6.

- **M1. Read-only UI (`serve-ui`).** Pulled forward from the old 0.3.0 plan. Standard library
  HTTP server, bound to `127.0.0.1` only, SQLite opened read-only. Views: graph explorer (search,
  neighbours, paths), blast-radius desk (`impact` for a file set), lens matrix, network map
  (hosts, services, ports, with M2 state) and advisory overlay (M4). Published on the tailnet with
  `tailscale serve`, never on a LAN address. No product name before a dated trademark check.
  *Check:* the server refuses a non-loopback bind, the database hash and mtime do not change
  across every endpoint, and the same query returns byte-identical JSON twice.
- **M1b. Visual graph (added 2026-12-12, operator: "the edges, and everything into a visual
  node graph eventually, live").** One canvas engine (`ui/graph.js`, no dependency, CSP-clean)
  draws every view. The atlas (`/api/atlas`) folds the store into repositories, modules and the
  security kinds, with one weighted edge per kind between two folded nodes; double-click expands
  a node into its real neighbours. Attack paths draws the M4 reach chains in lanes, impact draws
  hop rings, the network view draws the M2 runs with latency history. The page polls
  `/api/pulse` (stat-only tokens) every 5 s and merges changes into the drawn graph.
  *Check:* no folded kind (function, class, test, file, doc) reaches the atlas; every atlas edge
  ends on atlas nodes; atlas JSON is byte-identical twice; the store hash and mtime do not change
  across the new endpoints. Status: in review on `feat/ui-graph`.
  *Next:* the atlas redraws on a 5-minute index timer until M5 lands; then the pulse follows
  file saves. Folded edges are counts, so a weight of 1 and a weight of 2,000 differ only in
  stroke width; a per-edge drill-down list is the next step.
- **M2. Observed state (`observe`).** Opt-in liveness checks: TCP connect to the hosts and ports
  already in the graph, plus an operator allowlist of CIDRs in the operator config (never read
  from an indexed repository). A built-in deny list (cloud metadata, multicast, reserved) and the
  operator deny list win over the allowlist; the omarchy deployment denies the lab Kali VM. No
  payloads, no banner grabs, no port sweeps: a probe opens and closes one connection. Results go
  to their own file, `observations.db`, never into `graph.db`, so `export` stays byte-stable.
  (2026-12-11: "separate table" became "separate file"; the Kali entry moved to the operator
  config because a shipped product must not carry one lab's address.)
  *Check:* a test proves a denied address is never connected to, even when allowlisted; a run
  against a local listener records `open`, a closed port records `closed`, and `export` output
  is unchanged before and after `observe`.
- **M3. Semantic side index (`[vectors]` extra).** `embed` writes `.phrour-repograph/vectors.db`
  from node names, paths, docstrings and doc text. `search --semantic` returns entry nodes with a
  score and the label `ranked`. The deterministic commands never read this file. The core wheel
  keeps `dependencies = []`; a stdlib hashing backend works without the extra, and a model
  backend loads only with it. (VISION amended 2026-12-11.)
  *Check:* the core wheel installs with zero dependencies; `impact` output is byte-identical with
  and without `vectors.db`; the hashing backend returns the same ranking twice.
- **M4. ExploitGraph bridge.** The Python indexer records third-party imports as `dependency`
  nodes. `reach --json` writes a hashed reach document: for each package, the importing modules
  and the shortest chain from an endpoint or entry point. ExploitGraph reads it as an optional
  input and reports "imported by code reachable from endpoint X" or "installed, not imported".
  `import-findings` brings ExploitGraph results back as `vulnerability` nodes with `affects`
  edges. Contract: `docs/exploitgraph-bridge.md` in both repositories.
  *Check:* one end-to-end fixture (a small web app that imports a package with an advisory) runs
  index, reach, assess and import-findings, and the record names the reach document hash.
- **M5. Watch mode.** Needed for a live view. Re-index changed files on filesystem events,
  reusing SHA-256 skipping. Ship only inside the `VISION` cost budget.
  *Check:* a sustained watch benchmark stays inside the `VISION` RSS and latency budget over
  1,000 files.
- **M6. Graph snapshots and `compare`.** Unchanged from the earlier plan: immutable snapshot
  metadata per index run and a `compare` command for added, removed and changed nodes and edges.
  *Check:* `phrour-repograph compare snap_a.db snap_b.db --json` outputs byte-identical diffs
  across repeated runs.
- **Later: more languages.** One language chosen by real repository need, behind an optional
  `[treesitter]` extra, with the same indexer test bar.

Deployment target for testing: omarchy, `serve-ui` as a user service on loopback, published with
`tailscale serve` (operator decision, 2026-12-11).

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
- A hosted service. The 0.3.0 `serve-ui` is local and tailnet-only (2026-12-11).
- Exploitability scoring. ExploitGraph owns that.
- Binary or firmware parsing. PatchScope, FirmwareSentinel and MemoryScope own those.
- Windows or macOS specific indexers.
