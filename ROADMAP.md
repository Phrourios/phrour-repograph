# Roadmap: PhrourRepograph

Dates are targets, not promises. Every item names the check that proves it done.

## Now: 0.1.x shipped

Published 2026-12-03: `v0.1.0` on PyPI with PEP 740 attestations, then `v0.1.1` through
`v0.1.3` the same day: reviewer-driven fixes (`README` correctness, `impact --no-index`,
public-text cleanup, PyPI keywords and classifiers) and a `--version` fix so the reported
version can no longer drift from the release. 121 tests, CI on ubuntu and windows for Python 3.11-3.14, bench and
zizmor green. Listed on the official MCP Registry
(`io.github.Phrourios/phrour-repograph`, published from CI over GitHub OIDC on every
release tag).

Everything below landed in 0.1.0:

- Python indexer: modules, classes, functions, tests, imports, local calls, inferred references.
- Infrastructure indexer: Dockerfile, compose, Kubernetes YAML, Terraform; containers, images,
  services, hosts, networks, ports and dependencies.
- Rule indexer: Sigma and YARA rules, with MITRE technique nodes and `detects` edges.
- Document indexer: Markdown documents and the files they describe.
- SQLite store with content-hash skipping and edge pruning.
- Change impact with depth, key path and security highlight.
- Test selection with the justifying key chain.
- CLI with `--json` on every result command and stable exit codes.
- MCP stdio server with five read-only tools.
- SEF 1.0 record from `impact --record`.
- Docs: README, VISION, this roadmap, architecture, ontology, research question.

Check: `python3 -m pytest -q` passes offline.

## Next

1. **More languages.** Start with one, chosen by the first real need. A tree-sitter grammar is
   optional; a stdlib-only parser is preferred while it holds. The indexer contract does not
   change.
2. **Web lens.** Map HTTP routes, handlers and middleware to `service` and `port` nodes, and
   mark entrypoint functions. Needs the infra indexer first.
3. **Graph snapshots.** Record one snapshot per index run and a `compare` command that names
   added, removed and changed nodes and edges between two snapshots.
4. **Watch mode.** Re-index changed files on a filesystem event, reusing the hash skip. Ship it
   only if it stays under the cost budget in VISION.
5. **Indexer test bar.** Every indexer keeps a fixture test that proves the nodes and edges it
   emits, including the negative case where `matches` must return false.
6. **Record hardening.** A validator run against the Security Evidence Format 1.0 schema in the
   test suite, so a broken record fails CI and not a reader.
7. **Read-only UI.** A local, deterministic viewer over one database: blast-radius desk, lens
   matrix, path workbench. First as `serve-ui` on the Python standard library only (bind
   `127.0.0.1`, no new runtime dependency), later as a pure-browser viewer once the schema
   settles. The product name needs a trademark check before any public use. Concept reviewed
   2026-12-03; planned for 0.3.0, plan first.

## Open decisions

- One database per repository, or one per workspace? Today the repo name comes from the
  directory name, which collides when two checkouts share a name. A `--repo` override is the
  likely fix.
- Does the ontology grow `endpoint` as a node kind, or is a `function` with `entrypoint` attrs
  enough? The Python indexer uses the attr. The infra and web lenses will force the answer.
- Should `impact` index by default? Today it does, which makes it slow but correct. A `--no-index`
  flag and a clear error may be better.
- How does MCP handle a database written by another process while WAL is open? Today it relies on
  SQLite locking. Measure it before claiming concurrent safety.
- Where do multi-repo edges live when two repos depend on each other? The `dependency` kind
  exists; the resolution rule does not.

## Not scheduled

- Execution, sandboxing or dynamic analysis. That is MalCap and the lab.
- LLM summarisation of results. If it ever exists, it reads the JSON and never sits in the path.
- A hosted service or a web UI. Tailnet-only pages only, if one is ever built.
- Exploitability scoring. ExploitGraph owns that.
- Binary or firmware parsing. PatchScope, FirmwareSentinel and MemoryScope own those.
- Windows or macOS specific indexers.
