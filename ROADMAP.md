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

Dated note 2026-12-14: 0.3.0 shipped on 2026-12-12, and 0.3.1 through 0.3.3 followed the same
day; 0.4.0 followed on 2026-12-14 (`CHANGELOG.md`). This section keeps the plan as set on
2026-12-11; the dated status lines inside record what landed. The `declared` command and the `up`
write of `declared-inventory.json` shipped in 0.4.0 (2026-12-14).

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
  operator deny list wins over the allowlist; the test deployment denies one operator-listed lab address. No
  payloads, no banner grabs, no port sweeps: a probe opens and closes one connection. Results go
  to their own file, `observations.db`, never into `graph.db`, so `export` stays byte-stable.
  (2026-12-11: "separate table" became "separate file"; a lab address moved to the operator
  config because a shipped product must not carry one lab's address.)
  *Check:* a test proves a denied address is never connected to, even when allowlisted; a run
  against a local listener records `open`, a closed port records `closed`, and `export` output
  is unchanged before and after `observe`.
  (2026-12-12, three truths plan: `observe` is frozen as a standalone convenience. Photophore
  owns live probing, scope files and deny lists. When Photophore's observed inventory is
  present, the network view reads it through `import-observed` and says which source it used.
  *Built 2026-12-13:* the Phase 0 item below.)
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
- **M6. Graph snapshots and `compare`.** (2026-12-12: replaced by the 0.4.0 history layer below.
  `history diff FROM TO` gives the net node, edge and reach change between two recorded
  snapshots, from a change log instead of whole database copies.)
  *Check:* `history diff` returns no change for a node added and removed inside the range, and
  byte-identical JSON on repeated runs.
- **Later: more languages.** One language chosen by real repository need, behind an optional
  `[treesitter]` extra, with the same indexer test bar.

Deployment target for testing: a Linux workstation, `serve-ui` as a user service on loopback, published with
`tailscale serve` (operator decision, 2026-12-11).

## Road to 1.0: a graph people come back to

Set by the operator on 2026-12-12: "The problem with repographs is people end up using them 1
time and never coming back. Ours needs to have a reason to keep using it." A code graph that
only answers "what is" is a poster: one look, then it goes stale in a tab. 1.0 is the release
where the graph answers "what moved, does it matter to me, and what do I do", every day, for
the three users in VISION: the SOC analyst, the maintainer and the security reviewer.

Each release below adds one loop that brings a person back. A loop has a trigger (something
changes), a place to look (a view or a message), and an action (a path, a test list, a ticket).

### 0.4.0: Changes (the daily loop)

- **History layer.** `record` diffs the store against the last recorded state after every index
  and writes a change log to `history.db` (a sibling file; the deterministic commands never read
  it). The first run is a baseline. 13,144 nodes, 27,175 edges and 59 reach verdicts record in
  0.7 s on the test store.
- **Ranked events.** Raw changes become events with a severity: a new endpoint (high), a package
  that moved closer to an endpoint (`imported` to `endpoint-call`, high), a new advisory on a
  reachable package (critical), a host that stopped answering (high), a port that opened (high),
  and one info summary per repository. Observe runs feed the same timeline.
- **Changes view.** The landing page when something is new: "N new since your last visit",
  severity tiles, a 7-day timeline, a watchlist (star any node, package, host or repository),
  per-snapshot details, and a Markdown digest for a hand-off or a stand-up. The atlas rings what
  changed in the last 24 hours.
- **Push.** `changes --unseen NAME --mark` gives each reader (a phone, a chat bot, a ticket
  hook) only what it has not seen. The test deployment sends high and critical events to the
  operator's phone.
- *Check:* tests prove the baseline is quiet, a repeat record writes nothing, an added and
  removed node nets to no change, observe transitions become `host.down` and `host.up`, cursors
  give each reader only new events, and no UI endpoint changes `history.db`.

### 0.5.0: Review desk and one-command start (the maintainer loop)

Status 2026-12-12: `review` done (docs/review.md), watch mode done (PR #7), `up` on `feat/up`.
The Actions step is documented, not yet run in a live pipeline.

Status 2026-12-14: `review`, `watch` and `up` shipped in release 0.3.0 on 2026-12-12
(`CHANGELOG.md`). `up` now also writes `declared-inventory.json` beside the store; that part shipped in 0.4.0
(2026-12-14).


- **`review`.** For a branch against its base: changed files, blast radius, new or removed
  endpoints, reach changes, security nodes touched, and the tests to run, as Markdown for a pull
  request comment and as JSON. A Forgejo and GitHub Actions step posts it on every pull request,
  so the graph comes to the reviewer instead of the reviewer coming to the graph.
- **Watch mode (M5).** File saves update the graph within seconds; the Changes view and atlas
  follow live.
- **`up`.** One command that indexes, records, observes on a schedule and serves the UI, with no
  systemd or cron knowledge needed. Most people try a tool once because the second run takes
  setup; `up` removes that step.
- *Check:* `review` on a fixture branch lists the new endpoint and the exact test set that
  `select-tests` gives; `up` from an empty folder reaches a served UI with a baseline in under
  60 s for 1,000 files.

### 0.6.0: Fresh advisories (the SOC loop)

- ExploitGraph runs on a schedule against OSV; `import-findings` and `record` turn a new
  advisory on a package an endpoint reaches into a critical event with its call path.
  (2026-12-12, three truths plan: dropped from this repository. ExploitGraph owns advisory
  refresh and its data packs, so there is one source of advisory truth and one snapshot hash per
  record. PhrourRepograph keeps `import-findings` and `record`; the schedule runs in Photophore
  or ExploitGraph.)
- The host view joins code to the network: open port to service to image to repository to
  endpoint, so "port 8080 opened on ct105" links to the code that listens there.
- *Check:* a fixture advisory published after the baseline produces exactly one critical event
  that names the endpoint chain.

### 0.7.0: Cases (the investigation loop)

- A case pins nodes, hosts and events with notes, keeps them across sessions and exports a
  report (Markdown and JSON with store and history hashes). Cases live in their own file.
- *Check:* an exported case re-opens to the same nodes and states on another machine with the
  same store.

### 1.0.0: Stable

- Frozen ontology, store, history and observations schemas, with tested migrations: no silent
  loss of history on upgrade.
- Documented HTTP API (the UI uses nothing undocumented); MCP tools for `changes` and `review`.
- Install: `pipx install phrour-repograph` then `phrour-repograph up`; Linux, macOS, Windows.
- UI: Chromium, Firefox and Safari checked; keyboard and screen-reader pass; 100,000-node store
  inside the VISION budget.
- Security review of `serve-ui` and `observe` by someone who did not write them.
- *Check:* a clean machine follows the README from install to a first Changes event with no
  other help.

## Three truths plan (added 2026-12-12)

An internal review of ExploitGraph, PhrourRepograph and Photophore (2026-12-12) gives each product
one truth. PhrourRepograph owns what is declared: code and infrastructure as written, and what a
change touches. Photophore owns what is observed (the live network, hosts and decoys).
ExploitGraph owns what is assessed (which advisories matter here and what to do first). The
review text is internal; this section records what it adds. The plan above is kept as written.

**PhrourRepograph's question:** what does this code and infrastructure actually do, and what does
a change touch?

- Owns: the code and IaC graph, function-level reach per language, an SBOM generated from source
  with occurrence and call-path evidence, declared infrastructure (ports, services, images from
  Compose, Kubernetes, Terraform), detection and control coverage (Sigma and YARA to ATT&CK,
  controls to D3FEND), change impact, test selection, `review`, and SARIF output.
- Never: fetches advisories, probes a network beyond the frozen `observe`, executes analysed
  code, or puts a model in the answer path.

### Overlaps removed

| Overlap | Decision |
|---|---|
| Live probing (`observe` and the Photophore scanner) | `observe` frozen for standalone use. `import-observed` (contract 1.0, shipped 2026-12-12) is the network source in the stack; the network view labels its source |
| Advisory fetching (0.6.0 scheduled OSV) | Dropped here; ExploitGraph owns refresh and data packs; `import-findings` stays |
| "Attack paths" here and "Paths" in ExploitGraph | This view becomes "Code paths" (endpoint to function to dependency). ExploitGraph draws "Exposure paths" (zone to host to package to advisory) and embeds the code path as evidence |
| Three `history.db` schemas | One `phrourios.change-event` envelope in the shared contracts repository; each product keeps its own file |
| Three consoles | `serve-ui` stays complete for standalone use; in hub mode Photophore links or embeds views under one design system |

### Phase 0: now to 2027-01-05

- Freeze `observe`; network view reads Photophore's inventory when present and names its
  source. *Check:* with an inventory file present the network view opens no socket (test with a
  socket guard). *Done 2026-12-13:* `_plan_observe` asks `has_observed_inventory` before it reads
  the config and prints `observe off: Photophore inventory present`; `/api/map` answers `source`
  (`photophore`, `observe`, `none`) and the Network header names it. `tests/test_live.py` gives an
  `up` with `[observe]` targets an imported inventory, swaps `socket.socket` for a class that
  raises, and runs the planning and the map call with no socket opened.
- Declared inventory export, so Photophore stops reading `graph.db` directly: `declared --json`
  writes `phrour-repograph.declared-inventory` 1.0 with services, ports, images and Compose host
  bindings, each with file, line, provenance and confidence, plus the store counts the hub shows and
  a coverage block naming the IaC formats read and not read. *Check:* deterministic bytes on an infra
  fixture, and every port names a file and a line.
  *Done 2026-12-13:* `declared.py` and the `declared` command, contract section in
  `docs/photophore-bridge.md`, seven cases in `tests/test_declared.py`. Ansible and Proxmox are
  named in `coverage.iac_not_read`: no indexer reads them, so no address from those files can appear.
  The same section must land in Photophore's copy of the bridge doc, which is a byte pair.
  *Hub switched 2026-12-14:* `up` writes `declared-inventory.json` beside `graph.db` when its bytes
  change; Photophore reads it, stops opening `graph.db`, and reports port drift. The bridge doc is
  a byte pair again.
- Accept observed-inventory 1.x, read `exposure`, and refuse a quiet site change. *Check:* a 1.1
  fixture with `exposure` imports and keeps it; a site change is refused.
  *Done 2026-12-13:* `_read` takes any major `1` as text and refuses the rest, `_exposure` maps the
  three words onto host and port attrs (a port overrides its host, an unknown word is dropped), and
  `stored_observed_site` plus `--replace-site` guard the site. Site-qualified keys stay with the
  `phr:` work, so a store holds one site until then.
- Drop scheduled OSV from 0.6.0 (done above). *Check:* this edit.
- Licence for bundling: PhrourRepograph is proprietary while Photophore and ExploitGraph are
  Apache-2.0. Decided 2026-12-12 (operator): PhrourRepograph stays proprietary, and a written
  grant lets Photophore bundle it in the appliance and the Proxmox helper. *Check:* the grant
  text is in `LICENSE` or `TRADEMARK.md` and names Photophore and the unmodified-redistribution
  terms.

### Phase 1: standard outputs (2027-01 to 2027-03)

- **SARIF 2.1.0** for `review` and `impact`. *Check:* uploads to GitHub and Forgejo code scanning
  on a fixture repository.
- **CycloneDX 1.6 SBOM from source** with occurrence evidence. *Check:* ExploitGraph assesses it
  with no other SBOM.
- **Reach document 1.x** adds `language` and `function` fields; contract change in both
  repositories, as `docs/exploitgraph-bridge.md` requires.
- **Shared contracts.** Vendor a pinned copy of `phrourios-contracts` (keys, change-event,
  data-pack manifest, the public SEF schema) and validate outputs against it in CI, as the SEF
  1.0 schema is vendored today.

### Phase 2: depth (2027-04 to 2027-06)

- **Go function-level reach**, behind an optional extra. This is the "Later: more languages"
  item; Go is the language of the packages Photophore matches (Ollama, Grafana, Prometheus,
  llama-swap). Go is the second language (operator decision, 2026-12-12). Step one reads
  `govulncheck` call analysis as hashed evidence; an own Go call graph follows only if that
  evidence is too coarse. *Check:* a Go fixture with a known call path changes the code-evidence level.
- **Detection and control coverage.** Rule to ATT&CK technique (exists), control to D3FEND
  technique, and coverage gaps per endpoint. *Check:* a path whose technique has no rule is
  listed as a gap.
- **Signed evidence.** DSSE envelopes with hybrid Ed25519 + ML-DSA signatures behind an optional
  `[sign]` extra; the core wheel keeps `dependencies = []`. *Check:* a tampered record fails
  verification.

### Phase 3: the triple (2027-07 to 2027-12)

- The code half of the exposure-to-function path: Photophore exposure, ExploitGraph advisory
  path and this graph's code path in one view, with detection coverage on the same host.
- Reachability benchmark with ExploitGraph: false reachable and missed reachable, published.
- Control evidence tags (NIST SP 800-53 RA-5, SI-2, CM-8, SR-3, SR-4, CA-7 and SSDF tasks).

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
3. **Licence for bundling (added 2026-12-12).** Decided 2026-12-12 (operator): a written grant to
   Photophore only; the core stays proprietary. Options considered: keep proprietary and ship as a separate optional
   download beside the Photophore appliance, open the core and keep a commercial tier, or give a
   written bundling grant to Photophore only. The shared contracts repository is Apache-2.0
   under every option.
4. **Second language for function-level reach (added 2026-12-12).** Decided 2026-12-12
   (operator): Go, starting from `govulncheck` call analysis as hashed evidence. JavaScript and
   TypeScript come after.

Also decided 2026-12-12 (operator): code evidence from this graph may downgrade an ExploitGraph
finding to `installed-not-reached` only when the reach document reports the ecosystem as fully
indexed and the call graph as complete for that package; it never upgrades one. So the reach
document's `coverage` block must state both facts per ecosystem. Signing sits behind an optional
`[sign]` extra; the core wheel keeps `dependencies = []`.

## Not scheduled

- Execution, sandboxing or dynamic analysis. That is MalCap and the lab.
- LLM summarisation of results. If it ever exists, it reads the JSON and never sits in the path.
- A hosted service. The 0.3.0 `serve-ui` is local and tailnet-only (2026-12-11).
- Exploitability scoring. ExploitGraph owns that.
- Binary or firmware parsing. PatchScope, FirmwareSentinel and MemoryScope own those.
- Windows or macOS specific indexers.
