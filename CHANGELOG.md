# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- `release.yml` calls `publish-mcp` as a reusable workflow after the PyPI publish job, so the MCP
  Registry entry never races the upload. zizmor and actionlint pass.

### Documentation
- README quick start: how to get `pipx` on Debian, Ubuntu, Fedora and Rocky Linux (EPEL), found on
  clean VMs on 2026-12-14.

### Fixed
- Windows: a store on a local disk now uses WAL. The network-drive test compared `GetDriveTypeW`
  with 3, which is `DRIVE_FIXED`, so every local disk counted as a network share (journal mode
  `DELETE`) and a real mapped drive (`DRIVE_REMOTE`, 4) got WAL. The unit test fed the same wrong
  value; it now uses the `winbase.h` values. Found by the Windows CI legs, which failed
  `test_observed_applies_a_pending_wal` since 2026-12-13.
- `publish-mcp` runs after `release` succeeds and waits until PyPI serves the version, instead of
  racing the PyPI upload on the tag push (it failed on v0.4.0).

## [0.4.0] - 2026-12-14

### Added
- `up` writes `declared-inventory.json` beside `graph.db` after the baseline and after every record
  loop, atomically and only when the bytes change, so Photophore finds the declared inventory with
  no extra step. A failed write prints a warning and `up` goes on. Three cases in
  `tests/test_up.py`. The bridge doc (byte pair with Photophore) names the file location and the
  port drift rules the hub applies.
- `import-observed` reads any observed inventory whose major `schema_version` is `1` as text
  (`"1.0"`, `"1.1"`) and ignores fields it does not know, so Photophore can add a field without a
  Repograph release. A host or port may carry `exposure` (`internet`, `internal`, `unknown`): it
  lands on the node attrs, a port may override its host, and a value outside those three words is
  dropped. An inventory from a different `site` than the stored observed hosts is refused with both
  names, and `--replace-site` accepts it, because the import deletes those hosts and their drift
  history. Twelve cases in `tests/test_photophore_bridge.py`.
- `declared`: writes `phrour-repograph.declared-inventory` 1.0, the file Photophore reads instead of
  opening `graph.db`. Per repository it lists the services, ports, images and Compose host bindings
  the infrastructure files declare, each with the file, line, provenance and confidence the graph
  holds, and it carries the store fingerprint, the store-wide counts the hub shows, a coverage block
  naming which IaC formats were read and which were not, and the limits a consumer must respect.
  `--json` prints it, `--out FILE` writes it, and the bytes are deterministic. Seven cases in
  `tests/test_declared.py`. A Compose mapping now also keeps the host address and host port it
  publishes on (`127.0.0.1:8080:8080`), which the indexers dropped before.

### Changed
- The network answer now has one owner. While the store holds hosts that `import-observed` wrote,
  `up` does not schedule `observe` and prints `observe off: Photophore inventory present`, because
  probing hosts the hub already reports adds load and a weaker second answer. `/api/map` gained
  `source` (`photophore`, `observe` or `none`) and the Network view header names it, so a probe map
  left from before the freeze cannot read as a current one. `has_observed_inventory` is the single
  test both callers use. Four cases in `tests/test_live.py` and
  `tests/test_photophore_bridge.py`, one of them with `socket.socket` replaced by a class that
  raises.

## [0.3.3] - 2026-12-12

### Added
- Attack paths advisory facts: `/api/advisories` keeps `affects` and adds `facts` per affected
  dependency (classification, code evidence level, installed version, services, source file,
  engine version and record id). The advisory box shows the ExploitGraph answer as badges and
  names the source. Tests: `tests/test_ui_hub.py`.

### Fixed
- Every command now defaults to the per-user store. Only `up` resolved it before, so plain
  `doctor` looked in `.phrour-repograph/graph.db` under the current folder and missed the store
  the UI served.

## [0.3.2] - 2026-12-12

### Fixed
- The PyPI README carries `mcp-name: io.github.Phrourios/phrour-repograph`, so the MCP
  Registry can verify package ownership. 0.3.1 failed that check with HTTP 400.
## [0.3.1] - 2026-12-12

An independent review of 0.3.0 found six defects; each fix has a test.

### Fixed
- `observed` always opened the store `immutable=1`, so a pending `-wal` was ignored and the
  report could show stale rows or fail. The open now refuses `immutable` when a sidecar holds
  data, and `observed` applies the WAL instead.
- `import-observed` crashed with a traceback on a `history.db` from another schema. It now
  prints one line and exits 2.
- `observed` counted ports and services that its rows could not show. Counts and rows now come
  from the same data.
- A gone host with unreadable attrs was reported by a stale name, not its address.
- The Windows case-insensitive path fallback lowercased graph keys. It keeps the original case.
- `doctor` and `open_readonly` each had their own sidecar check; both use one helper now.

### Changed
- The README is 87 lines: one hero image, the four answers, quick start, both bridges, the
  local promise. The Impact and Network images moved to `docs/ui.md`.

## [0.3.0] - 2026-12-12
This release includes the 0.2.0 milestone (2026-12-11), which was tagged internally but never
published, so PyPI moves from 0.1.3 to 0.3.0. Added since 0.2.0: the live security graph UI
(Brief, Atlas, Impact, Review, PWA), `watch`, `up`, `review`, and the Photophore bridge with drift.

### Added (release day, 2026-12-12)
- `doctor`: eight read-only checks (Python, store and schema, sidecars, writer lock, disk,
  observe config, port, optional extras), one line each, exit 0 / 1 (warnings) / 2 (failure).
- Photophore drift: an import writes `observed.host` (info when a host appeared, low when it
  left) and `observed.service` (medium when an AI service appeared, low when it went away)
  events to the Changes feed only when something changed. The read-only `observed` command
  shows the inventory and the drift the next import would write.
- The UI shows the Photophore inventory: a Network panel labelled "observed via Photophore"
  next to the ping map, and a Brief card with counts and freshness.
- A pull-request workflow runs `review --fail-on high` and uploads the JSON; install-prompt
  screenshots in the manifest; the README gains a live banner and Brief, Impact and Network
  showcase images.
- Accessibility: contrast and keyboard fixes; axe-core serious impacts went from 70 to 0 across
  48 runs, with a skip link, focus restore and `aria-pressed` state.

### Fixed (release day, 2026-12-12)
- Windows: repository-relative paths handle 8.3 short names (`paths.relative_path`), fixing
  review, ignore rules and the Python indexer. The loopback classifier documents Windows'
  `filtered` answer for a refused connect.
- Safety review: six findings, including a read-only store with an uncheckpointed WAL or journal
  now refused instead of read stale, a 32 MiB cap and writer lock on `import-findings`, a 400 for
  too many query fields, fetch-metadata checks for git routes, and unique review cache temp files.
- The release build installs the `[dev]` extra, so the SEF validator test can run.

- UI in Safari: `-webkit-backdrop-filter` on every blurred surface, the Attack paths repository
  picker no longer zooms on iOS, and the Help and Menu sheets scroll inside the screen on
  landscape phones.
- `observe` keeps the newest 200 runs in `observations.db` and prunes the rest with their rows
  (`--keep-runs N`, 0 keeps all). 37 targets every 5 minutes had grown the file without bound.
- A store on a read-only folder opens immutable in `Graph.open_readonly`, so exports and
  `serve-ui` work there instead of failing on SQLite's WAL sidecar.
- `serve-ui` no longer writes a log line per `/api/pulse` poll; errors are still logged.
- `impact` and `changed --files` accept an absolute path inside the repository, and Windows paths
  with backslashes; both are made repo-relative like a node key.
### Added (Photophore bridge, 2026-12-12)
- `import-observed FILE` reads Photophore's `observed-inventory.json` (schema
  `photophore.observed-inventory`, version 1.0; anything else is refused) into
  `host:observed:<address>`, `port:observed:<address>:<port>/tcp` and
  `service:observed:<address>:<port>` nodes with `host --exposes--> port` (1.0) and
  `port --runs--> service` (0.8, banners can lie). Provenance is `observed`.
- A re-import replaces every observed node and its edges, so a host that left the network
  leaves the graph. Product, version, vendor and other remote text are capped at 120
  characters and stored as data. No network access.
- Contract: `docs/photophore-bridge.md`, a byte copy of Photophore's
  `docs/integrations/repograph.md`.

### Fixed (Photophore bridge)
- `import-observed` holds the store's writer lock, like `index` and `--refresh`,
  so a `watch` batch cannot interleave with an import. A second import of the
  same file changes no node count and adds no history event (tested).

### Changed (ontology 0.3)
- New edge kind `runs`; `ONTOLOGY_VERSION` is 0.3. The store schema stays 3, so existing
  stores open without a rebuild. `export` and the reach document now report ontology 0.3.
### Added (0.5.0, `up`: one command from install to a live UI)
- `up PATH [PATH...]` picks a store (`--db`, else the per-user data dir: XDG on Linux,
  Application Support on macOS, LOCALAPPDATA on Windows), indexes each path (a folder with
  child git repositories is indexed as a workspace), records a history baseline, then runs a
  watcher, a record loop (`--record-every`, default 60 s), observe on its own schedule (`--observe-every`, default 300 s, at least 30 s) and the UI in one process. The UI
  binds 127.0.0.1 on port 8765 or the next free port; a non-loopback `--host` prints a
  warning. Embed runs only with the `vectors` extra; observe runs only with `[observe]`
  targets. Ctrl-C or SIGTERM exits 0 with the writer lock free.
- `up --once` stops after the baseline (CI). `up --print-service` prints a systemd user unit
  and installs nothing.
- Measured on omarchy, 2026-12-12: a copy of the CyberGraph repository (120 files, 1,109
  nodes) goes from an empty store to a served first page in 0.67 to 0.73 s (4 runs).
### Added (UI hub, 2026-12-12)
- Brief, the new home view: a verdict sentence, an exposure radar (each package by its distance to
  an entry point, a sector per repository, advisories ringed, new events ripple), cards, next
  steps and repositories ranked by exposure. New API `/api/posture`, cached per repository.
- Review view: run `review` from the page with branch pickers, "As a PR" or "Direct", copy the
  PR comment or the `pytest` command. New APIs `/api/refs` and `/api/review` (background job,
  one at a time, plain refs only).
- Command palette (`Ctrl+K`): views, actions, scope and graph nodes.
- Guided and Expert modes, chosen on the first visit; Guided adds a closable hint to each view.
- Menu sheet: scope (the only scope control on a phone), mode, palette, install.
- Installable app: manifest, icons, a network-first service worker; offline, the page shows the
  last saved answers and says so.

### Fixed (UI hub)
- Severity tiles in Changes were `div`s without keyboard support, and they counted only the
  filtered list (pick "High" and the others fell to 0). They are buttons and count the range.
- On a phone the toast covered the primary button for 6 s; it now sits under the top bar and a
  tap closes it. The phone layout was 19 px wider than the screen (the search input's default
  width). All eight views now fit the phone rail.
- Dates older than two days read in days, not hours.

### Fixed (UI audit, 2026-12-12)
- Evidence badges flew out of place in Attack paths (over the filter chips, the title and the
  canvas corner). Cause: the 0.4 rail counter reused the class `.badge` with `position: absolute`.
  It is now `.rail-badge`. The package list wrapper reused the Changes card class `.ev`; it is now
  `.pkg-ev`.
- Impact opened with an empty repository box when the scope was "All repositories"; it now picks
  the largest repository, and the empty repository key no longer appears in the list.
- Changes said "Nothing new since your last visit" above a list of events on a first visit. A
  first visit now reads "Recent changes" and says that new events count from this visit.
- The atlas fitted nodes under its toolbar and legend; `fit` now uses their real heights.
- Overview: 8 tiles in a 7-column grid left one tile alone on a second row; now 4 by 2.
- `/api/impact` refused a long file list (the 2,000-character parameter limit); `files` now takes
  up to 30,000 characters and at most 200 paths.

### Added (UI)
- Impact: "Files from the last change" fills in the files of the newest recorded edit to the
  repository and walks the graph. New API `/api/lastchange?repo=`; deleted files are left out,
  since they have no blast radius.
- Keyboard: `?` (or the top bar button) lists the shortcuts; `j`/`k` move through Changes,
  `Enter` opens the selected event, `s` watches it.
- Deep links: `#view/<node key>` opens that node; the address bar follows the inspector.

### Changed (UI)
- Section labels are sentence case without wide tracking; the primary button has no gradient or
  glow.

### Added (0.5.0, `review`: the graph comes to the reviewer)
- `review [BASE..HEAD | BASE...HEAD | BASE]`: exports both commits with `git archive`, indexes
  them into throwaway stores under one repository key, and ranks the difference with the
  `record` rules (new endpoint, reach new or escalated, new package, security nodes). Adds the
  blast radius of the changed files and the tests that reach them, grouped by file with a
  `pytest` command. Markdown (`--output`) or `--json`; `--fail-on SEVERITY` exits 3 for CI.
- The head store is the base store plus a re-index of the changed files (the `watch` path);
  `--full` indexes from scratch and gives the same result (tested). Indexed base commits are
  cached in `$XDG_CACHE_HOME/phrour-repograph/review`, 8 at most, keyed by commit, repository
  key, trust rules and version. Homelab, 5 commits: 52 s full, 25 s cold, 2 s cached.
- Names from the reviewed code are escaped or set in code spans in the Markdown, so a crafted
  route or function name cannot inject links or HTML into a PR comment (tested).
- `history.diff_facts`, `fact_row` and `rank_changes`: the diff and ranking `record` uses, now
  shared with `review`.
- The export skips symbolic links, as `index` does, so an absolute link cannot stop a review.
- docs/review.md: what it reports, how it works, GitHub and Forgejo Actions setup.
### Added (0.4.0, Changes: the reason to come back)
- `record`: diffs the store against the last recorded state and writes a change log and ranked
  events to `history.db`, a sibling file the deterministic commands never read. Opens
  `graph.db` and `observations.db` read-only. First run is a baseline.
- `changes`: the ranked feed (`--since`, `--min-severity`, `--repo`, `--json`, `--markdown`),
  with named cursors (`--unseen NAME --mark`) so each notifier sees each event once.
- `history snapshots` and `history diff FROM TO` (net change between two snapshots; replaces
  the M6 `compare` plan).
- UI: a Changes view (landing page when something is new, severity tiles, 7-day timeline,
  watchlist, snapshot details, Markdown digest), a "Changed 24 h" ring overlay on the atlas,
  stars for watched nodes, a rail badge and tab title count, and live toasts for new events.
- API: `/api/changes`, `/api/snapshot`, `/api/recent`; `/api/pulse` carries the newest event id.
- `build_reach(store_sha256=...)` lets a caller hash the store once for many repositories
  (history records 19 repositories in 0.7 s instead of 5.8 s).

### Added (0.3.0 M5, watch mode)
- `watch PATH [PATH...] [--workspace] [--interval S] [--debounce S] [--once]` keeps `graph.db`
  current. Standard-library stat polling (`os.scandir`, one `lstat` per file), no inotify and
  no new dependency. Each tick applies the same walk rules as `index`: skip dirs, nested
  repositories, symlinks, secret names, and the operator ignore rules and trust config. Only
  files whose stat changed reach `index_repository`, which keeps the SHA-256 skip, the per-file
  replace and the repository-wide passes. A batch whose file set changes also re-indexes the
  files that name an added or removed path, module or name part, so a batch leaves `export`
  byte-identical to a fresh `index --force` (tests/test_watch.py).
- A burst of changes waits until the tree is quiet for `--debounce` (default 0.3 s, at most
  10 s) and lands as one batch. stdout gets one JSON line per batch: time, repo, files added,
  changed and removed, nodes and edges added and removed, milliseconds.
- One writer per store: `index` and every `watch` batch hold an advisory lock,
  `graph.db.lock`. A second writer waits and retries. SIGINT and SIGTERM end `watch` with exit
  0 after the running batch commits.
- `scripts/bench_watch.py`. Measured on omarchy (12 cores) on 2026-12-12 over the 1,000-file
  `bench_1k.py` tree at the default 2 s interval: idle CPU 5.7 ms per poll, 0.28% of one core;
  RSS 39 MB; save-to-graph latency 1.9 s median and 2.3 s max over 10 edits; batch 93 ms median
  for one edited file. A 1 s interval measured 5.0 ms per poll, 0.50% of one core, and 1.2 s
  median latency. Adding or deleting one module took about 115 ms.

### Added (0.3.0 M1b, the visual graph)
- `serve-ui` redesign. A canvas graph engine (`ui/graph.js`, Barnes-Hut layout, pan, zoom,
  pinch, drag to pin, focus, flowing highlight, spawn and fade on live change) draws five views:
  Atlas, Overview, Attack paths, Impact and Network. Desktop gets a side rail and an inspector
  panel; a phone gets a bottom bar and a bottom sheet.
- `/api/atlas`: the whole store folded to repositories, modules and security kinds, one
  weighted edge per kind; cached by the store's stat token. 12,926 nodes fold to 568 in 0.08 s
  on the omarchy test store.
- `/api/pulse`: stat-only change tokens for `graph.db` and `vectors.db`, and the last observe
  run. The page polls it every 5 s and redraws only what changed.
- `/api/reach`: the bridge reach document for one repository, drawn as endpoint-to-package
  chains in the Attack paths view, with imported advisories marked on their package.
- `/api/map` returns per-port latency history (`history`, default 24 runs, 0 to 200).

### Fixed
- `/api/map` checked `history` only when `observations.db` existed.

### Added (0.3.0 M1-M3, the live layers)
- `serve-ui`: a standard-library web view over one store. Binds loopback only and refuses any
  other address, checks the Host header (`--allow-host` for the `tailscale serve` name), answers
  GET and HEAD only, opens every store read-only, and sends a strict CSP. Views: overview and
  security lens, graph explorer with a deterministic layout, blast-radius desk, network map,
  advisories.
- `observe`: opt-in TCP reachability of the targets in the operator config `[observe]`. One
  connect per port, nothing sent. A built-in deny list and the operator deny list win over the
  allow list; no allow list means no probes. Results go to `observations.db`.
- `embed` and `search --semantic`: a ranked side index in `vectors.db`. The `hash` backend is
  stdlib and deterministic; `fastembed` comes with the optional `[vectors]` extra. No
  deterministic command reads the index.
- The trust config accepts an `[observe]` section.

### Added (ExploitGraph bridge, 2026-12-11)
- The Python indexer emits `dependency:pypi:<name>` nodes for third-party top-level imports,
  with a `module --imports--> dependency` edge and a function-level `references` edge for each
  use. The import-name to distribution mapping is `observed` only when a manifest in the
  repository declares the distribution (`pyproject.toml`, `requirements*.txt`, `poetry.lock`,
  `uv.lock`, `pdm.lock`, `Pipfile.lock`); otherwise it is `inferred` at 0.9, 0.7 or 0.6.
- `[project.scripts]` targets get `attrs.entrypoint`. A manifest change re-indexes the
  repository's Python files.
- `reach --json` writes the reach document (contract 1.0, `docs/exploitgraph-bridge.md`): per
  package the importers, the uses, and the shortest chains from an endpoint or entrypoint,
  with provenance and confidence per edge, plus the store and file-set hashes.
- `import-findings FILE` reads ExploitGraph output into `vulnerability` nodes and `affects`
  edges; every node and edge names the source file and its sha256.
- Same-module `calls` edges record `attrs.caller`, the enclosing function.

### Changed
- `test_python_attribute_through_unknown_alias_emits_nothing`: a use through a third-party
  alias now lands on the dependency node (inferred, 0.6), still never on a guessed module.

## [0.2.0] - 2026-12-11
### Fixed (Strix review of PR #29, round 1)
- `provenance` prints every store-derived value through `printable()`: a crafted exported
  database can no longer put escape or carriage-return bytes into the `file:` or `run:` lines
  an analyst is reading. The attrs reader now accepts control bytes inside JSON strings
  (`strict=False`) and turns unparseable attrs into a visible `attrs_invalid` marker instead
  of crashing the read.
- `_stale_paths` looks up records by the NFC-canonical key, the form indexing writes:
  a file whose on-disk name is not NFC is now content-verified, so a modified tree cannot
  keep reporting `stale_index: false`.
- The MCP server builds the same trust config as the CLI and threads its origin allowlist
  into `analyze_change` and `select_tests`: an origin outside the allowlist now resolves the
  same key the CLI indexed, so the server answers for the repository instead of returning a
  successful, empty result for a checkout whose identity fell back to name+hash.
- Windows CI: the terminal-forging test that created a file named with ESC skips on Windows,
  which forbids such names; the crafted-store test covers the same promise on all platforms.

### Added (M4 trust model)
- `phrour_repograph.trust`: operator-side trust configuration - an origin allowlist and
  ordered ignore rules - read from `$PHROUR_REPOGRAPH_CONFIG`, `$XDG_CONFIG_HOME/phrour-repograph/config.toml`
  or `~/.config/phrour-repograph/config.toml`, optionally layered with `--trust-file` and
  repeated `--ignore PATTERN` flags. Nothing in an indexed repository configures the indexer:
  a committed `repograph.toml` or ignore file is never read, so a project cannot hide its own
  manifests from the graph. A bad file or pattern is a hard error naming the file, never a
  silently dropped rule.
- Ignore rules (`vendor/`, `*.min.js`, `/docs/`, `gen/**`, `**/snapshots`, `!re-include`):
  matching files are never read or hashed, matching directories are pruned from the walk, and
  patterns match both the raw and NFC-normalised path so Unicode normalisation cannot smuggle
  a file past a rule. Re-indexing under a new rule removes what it now ignores. `index`,
  `impact` and `select-tests` all obey the same rules; summaries report `skipped_ignore` and
  `skipped_ignore_dirs`.
- `[trust] allowed_origins`: an origin slug outside the allowlist no longer yields repository
  identity; the checkout falls back to the name+path-hash form. A mirror, fork farm or hostile
  submodule URL cannot merge a foreign tree into a project's key space.
- `provenance KEY`: one command answers why the store believes a node exists - the file record
  (sha256, indexer, `indexed_at`), every justifying edge with provenance, confidence, recipe
  and source line, and the run context (tool version, ontology, recorded working trees).
  Read-only via the schema allowlist; all output printable-escaped.
- `docs/trust-model.md`: the boundaries, the pattern language, and what each control costs
  an attacker.


### Fixed (Strix review of PR #28, round 7)
- A demoted survivor (path-less service kept alive by another file's edge) now
  takes `attrs.source = "referenced"` - the shape a fresh index gives a
  referenced service - and the single-service census only counts services a
  manifest still declares, so no phantom can pull every endpoint onto itself.

### Fixed (Strix review of PR #28, round 6)
- Repo-wide inference edges (created with an empty path) no longer count as
  another file's evidence in node cleanup: a removed or renamed manifest's
  service really goes away instead of lingering as a phantom that makes the
  endpoint linker refuse the exposure.
- Compose service line lookup scans the file once (`_first_lines`), not once per
  service: a manifest with thousands of services indexes in linear time, and
  quoted keys (`"db":`) now find their line.

### Fixed (Strix review of PR #28, round 5)
- Node cleanup keeps a node while any other file's edge still targets it (not
  just `defines`), so removing the manifest that defines a service no longer
  strands the untouched file's `routes_to` or `depends_on` edge at the next
  prune; survivors re-point to a declaring file that still exists, or become
  the path-less stub a fresh index would build.

### Fixed (Strix review of PR #28, round 4)
- The SEF record's `reproduction.command` is shell-quoted (`shlex.quote`) around
  the repository root, every changed file name and the `--since` value: a
  committed file named `x$(id).py` can no longer turn the documented
  reproduction step into a command that runs when a reviewer replays it.

### Fixed (Strix review of PR #28, round 3)
- Every remaining raw print site passes `printable()`: trace/paths echoes,
  node-key errors, `select-tests` names, chains and trails. No CLI line can be
  forged by a crafted name any more.
- `lens` shares its `--limit` between kinds round-robin, so a repo with many
  endpoints still shows its rules and services; the text output reports what
  is held back with per-kind counts.
- Repository identity trusts an origin URL only where a human named the tree:
  `index PATH` and `--repo`, never workspace-discovered children. A child
  repository (submodule) can no longer claim another project's key by shipping
  a remote URL that points at it; workspace children get name+hash identity.
- Edges are keyed by their creating file: `PRIMARY KEY (src, dst, kind, path)`,
  `path NOT NULL DEFAULT ''` (schema version 3). Two manifests declaring one
  edge keep two rows, and replacing or removing either file leaves the other's
  row standing. Stores from schema 2 are refused with the rebuild hint.

### Fixed (Strix review of PR #28, round 2)
- One escape boundary for printed text: `model.printable()` backslash-escapes
  control bytes and non-ASCII, and every raw CLI line (node listings, test
  names and paths, parse errors, key echoes) passes through it. A crafted file
  name like `evil\x1b[31mX.py` can no longer forge or rewrite tool output;
  JSON emitters are already escaped by the encoder.
- Replacing or removing one manifest no longer deletes another manifest's
  edges that share a node: cleanup deletes edges created by the file being
  replaced and keeps nodes any other file still declares. A compose base and
  its override may both declare one service; each file's `exposes` ports now
  survive the other's reindex.

### Fixed (Strix review of PRs #24 and #25)
- A referenced-service stub can no longer overwrite the real `service` node built
  from a manifest: `upsert_node` refuses updates whose attrs come from a path-less
  stub when the stored node has a file. Compose `depends_on` stubs are covered too.
- The Kubernetes ingress backend fold groups services by name in one pass, so a
  manifest with many backends no longer costs one scan per backend.
- Repository identity: origin URLs are parsed the way Git parses them - query
  strings and fragments dropped, userinfo is everything before the last `@`
  before the first path segment, `host:port` handled - and host and path pass
  strict allowlists, so `?private_token=` values, `@`-bearing passwords and
  control sequences never reach node keys, CLI output or SEF records. Fallback
  names are printable ASCII plus the path hash.
- Indexing a second working tree of one origin no longer deletes the first
  tree's files, nodes and edges. Pruning runs only while one tree owns the repo
  key; otherwise `index` says so on stderr, sets `warning` in the summary, and
  keeps every row. `index --repo NAME` keeps trees apart on purpose.
- YAML items written as `- key:` (common Kubernetes Ingress style) keep their
  nested block; `http.paths` under such an item is parsed, not dropped.
- `endpoint` joined `HIGHLIGHT_KINDS`: `lens` lists routes and impact highlights
  changes that reach a network entry point, matching the docs shipped with #24.

### Added

- Cross-module call resolution, scope-aware. Named imports (`from m import fn` + `fn(x)`,
  `import m` + `m.fn(x)` with a unique definition) and package re-export chains up to five
  hops produce symbol-level `calls`, `references` and `tests` edges: 0.95 for a statically
  bound use, 0.90 for a hopped or import-only one, recipes `PY-IMP-1`, `PY-ATT-1`, `PY-REF-1`,
  `TS-SYM-1` and `TS-IMP-1`. Uses covered: calls, decorators, `match` class patterns,
  f-string interiors and first-class references; a test that binds a symbol is pinned to it
  even when the call sits in a fixture. Guards from the adversarial review (2026-12-03):
  parameters and local assignments shadow outer bindings at the use site; function-local
  imports bind only inside their function; `if TYPE_CHECKING:` blocks bind nothing; an alias
  bound twice (try/except fallback) resolves through neither; PEP 695 type-alias bodies bind
  nothing; a dotted module name claimed by two files resolves nothing. Star imports,
  `getattr` and unresolvable names keep the old module-granularity edges. The extra analysis
  measures +10% indexing overhead on the 1000-file bench, at budget.
- `select-tests --min-confidence`: at 0.9 selection follows only statically-bound edges, so a
  changed unreferenced function no longer drags in tests that import a sibling symbol.
- Repository identity: the default repo key is the normalized `remote.origin.url`
  (`github.com/org/repo`; ssh, https and scp forms agree, credentials never reach a key). A
  git checkout without a usable remote gets directory name plus a short path hash; plain
  directories keep the bare name; `--repo` still overrides. `impact`, `select-tests` and the
  MCP `analyze_change` resolve the same identity, so CLI and MCP answers agree. `stats
  --json` gains `repos`: every repository in the database with its node and file counts.
- `impact` and `select-tests` are read-only by default: they open the database read-only
  and write nothing, so two runs leave the file byte-identical. A changed file makes them
  warn on stderr and answer `"stale_index": true` in `--json`. `--refresh` opts back into
  indexing first. `--no-index` is a deprecated no-op (kept one minor, `DeprecationWarning`).
  A missing database exits 4 naming the `index` command; the MCP server reads the store the
  same way and no longer touches it. `select-tests --json` now answers
  `{"tests": [...], "stale_index": bool}` instead of a bare array.
- Store schema v2 (`PRAGMA user_version`, mapped to the ontology): stores written by 0.1.x
  are refused by name with the rebuild hint instead of loading half-understood. One bump
  covers the ontology 0.2 kinds and the identity change.
- Web entry points as first-class nodes (ontology 0.2). FastAPI, Flask and stdlib
  `http.server` routes become `endpoint` nodes that `handles` the handler function; FastAPI
  and Flask middleware become `middleware` nodes; Kubernetes Ingress rules become `ANY` path
  endpoints that `routes_to` the backend Service, folded onto the manifest Service node when
  exactly one matches. A repository with one compose or Kubernetes service exposes its
  endpoints at 0.9 (`WEB-SVC-1`) and puts middleware `sits_before` it (`WEB-MW-1`); two or
  more services refuse the link. `endpoint` joins the security kinds, so `lens` lists every
  route a change reaches. New kinds `endpoint`, `middleware`; new edges `handles`,
  `sits_before`, `routes_to`; `ONTOLOGY_VERSION` 0.2, so stores written by 0.1.x are refused
  with the rebuild hint.

### Changed

- `graph.walk` reports the highest-confidence edge per reached node instead of the
  first-encountered one, so provenance shown for an impact path is the strongest link.

### Fixed

- Two distinct files that canonicalise to one key (a POSIX `a\\b.py` name next to `a/b.py`, or a
  precomposed filename next to its decomposed twin) no longer overwrite each other silently. The
  first file keeps the key; the second is refused with a `collision` error naming both paths, and
  the refusal repeats on every run (`index --verbose` shows it). Found by the Strix review,
  2026-12-03.

## [0.1.3] - 2026-12-03

### Fixed

- `--version` reported `0.1.0` in the 0.1.1 and 0.1.2 wheels: the version string was hardcoded
  in `src/phrour_repograph/__init__.py` and was not bumped with the releases. It now reads the
  installed distribution metadata (stdlib `importlib.metadata`), falling back to
  `pyproject.toml` in a source checkout, so it cannot drift again. A test asserts
  `__version__`, the CLI output and `pyproject.toml` agree.

## [0.1.2] - 2026-12-03

### Fixed

- Tests: the shipped sdist carried two more internal references (a decision ID in
  `tests/test_mcp.py`, a workspace sibling path in `tests/test_impact.py`). The SEF validator
  is now found through the `SEF_VALIDATOR` environment variable and the test skips when unset,
  so published artifacts hold no workspace-specific paths.

## [0.1.1] - 2026-12-03

### Fixed

- README: `python3 -m phrour_repograph.mcp` (the hyphenated module name was not importable);
  banner image as an absolute URL so it renders on the PyPI project page; the "What works" MCP
  bullet now names the protocols the server actually speaks (`2026-07-28`, `2025-11-25`);
  `search` listed with the other graph queries; duplicate `mcp-name` registry comment removed.
- Public text: internal workspace paths (`../security-evidence-schema`, `../docs/boundaries.md`,
  `../AGENTS.md`) and decision-log IDs removed from README, ROADMAP, CHANGELOG, CONTRIBUTING,
  TRADEMARK, DEPRECATION, `docs/ontology.md` and the shipped package docstrings.
- Standards list: MITRE ATT&CK replaces a tree-sitter reference the project does not use.

### Added

- `impact --no-index`: analyse the database exactly as it is, writing nothing; warns on stderr
  when the repository is absent so an empty answer is never mistaken for a clean one.
- Concurrency test: a re-indexing writer and a reader on the same WAL database with no lock
  errors (`busy_timeout` 5000 ms proven under load).
- `pyproject.toml`: keywords, PyPI classifiers, and a `dev` extra (`pytest`) so
  `pip install -e ".[dev]"` works.

## [0.1.0] - 2026-12-03

First release. Started 2026-11-29 as an internal scaffold named CyberGraph; renamed before
any public release (`docs/NAME-CHECK.md`). Index databases written under the old default path
are not migrated: run `phrour-repograph index .` again.

### Added

- Licence: all rights reserved, Soteria Solutions LLC (2026-12-03);
  see `LICENSE` and `CONTRIBUTING.md`.
- A persistent cybersecurity graph of code and infrastructure in one SQLite file, with
  deterministic queries: `init`, `index` (with `--workspace`, `--repo`, `--force`,
  `SOURCE_DATE_EPOCH` for reproducible exports), `search` (FTS5), `query`, `trace`, `paths`,
  `impact` (SEF 1.0 records via `--record`), `select-tests`, `detections`, `uncovered`,
  `tests-for`, `lens`, `stats`, `export`, `mcp`.
- Indexers: Python (ast), Dockerfile/Compose/Kubernetes/Terraform/CloudFormation, Docker
  Compose secrets as `secret_ref`, Sigma/YARA/Semgrep rules with MITRE ATT&CK technique links,
  Markdown documents.
- Store hardening: `STRICT` tables, `PRAGMA user_version` refusing newer stores, allowlist
  validation that rejects foreign databases (`UntrustedDatabaseError`) before any query runs,
  read-only URI + `query_only` for opening foreign files, WAL only on local filesystems.
- Every edge carries `provenance` (`observed` or `inferred`) and a confidence tier; `--min-confidence`
  filters walk and impact queries (README table, `docs/ontology.md`).
- Parser hardening: per-file failure isolation with retries and `index --verbose` reporting;
  Terraform scanner honours comments, strings and heredocs; anchors/aliases and 64+ nesting
  are refused with a clear error; variable defaults are recorded as present, never copied.
- MCP server speaking protocol `2026-07-28` (stateless per-request `_meta`,
  `server/discover`, `resultType`, `ttlMs`/`cacheScope`, `-32022` version negotiation) with a
  `2025-11-25` legacy path; all five tools annotated read-only.
- Benchmarks with CI gates (`scripts/bench_1k.py`, `docs/BENCH.md`), determinism tests, OS x
  Python test matrix, zizmor-audited workflows, OpenSSF Scorecard, SECURITY scope additions,
  `DEPRECATION.md`, `TRADEMARK.md`, `docs/ONTOLOGY_ORIGIN.md`, `server.json` for the MCP
  registry.
