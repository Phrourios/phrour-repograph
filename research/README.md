# Research: a persistent security graph for change impact

## Question

Given a code or infrastructure change in a repository, can a static, persistent graph answer
three things with one deterministic query path: which nodes depend on the change, which tests
cover it, and which security-relevant node (rule, control, identity, vulnerability, service)
sits in the path? PhrourRepograph tests this without executing code and without a language model.

## Related work

- **Sourcegraph** indexes code for search and cross-repository navigation. It answers "where",
  not "what depends on this change and which test covers it".
- **LSIF and SCIP** are code intelligence indexes for editor features: definitions, references,
  hover. They are per-language and per-symbol, and they do not model security entities.
- **Code property graphs** merge AST, control flow and program dependence into one graph. That is
  the closest model for a single language, and it goes deeper than PhrourRepograph intends to at v0.1.
- **Joern** builds code property graphs and queries them with a DSL. It is strong on data flow
  and weak on infrastructure and on a portable, agent-facing transport.
- **CodeQL** compiles a database of a codebase and runs queries over it. It is the mature
  reference for query-driven code analysis; it needs a build step for compiled languages and a
  large toolchain.
- **Cartography** loads cloud and infrastructure assets into a graph. It answers infra questions
  and does not see source syntax.
- **BloodHound** models identities and their reachable privileges in a directory. Its lesson is
  the `identity` and `owns` part of an ontology, not the code part.
- **Neo4j** is the common store for these graphs. PhrourRepograph picks SQLite instead: one file, no
  server, transactional, easy to ship next to the repository.

The gap: none of these puts a code graph, an infrastructure graph, a test map and a security
ontology behind one stable store with a CLI and an MCP face, using only the standard library.

## Method

1. Index a repository into SQLite once. Build the module map before parsing so imports resolve
   inside the run. Skip unchanged files by SHA-256.
2. Model Python with `ast`: modules, classes, functions, tests, imports, local calls. Mark an
   attribute access through an import as an inferred `references` edge at confidence 0.6.
3. Link each test to the modules it imports with a `tests` edge.
4. Answer impact by a bounded walk outward from the changed nodes, ignoring incoming definition
   edges so the walk does not return to the file that contains the node.
5. Answer test selection by a bounded forward walk from each test node to a changed key.
6. Emit a SEF 1.0 record so the answer carries the indexed file set hash, its evidence and its
   limitations.

Everything is measured on the repositories in the research workspace and on synthetic fixtures in
`tests/`.

## Results so far

Status: prototype, 2026-11-28. No published study yet. These are the measured facts.

- The research workspace indexes in 0.28 s: 12 repositories, 318 files, 1,384 nodes,
  2,602 edges, 690 `tests` edges.
- `select-tests` on a real change (`src/patchscope/diff.py`) selects 8 tests, each with the key
  chain test -> module.
- `impact --since HEAD~1` on the PhrourRepograph repository writes a SEF record the schema validator
  accepts, with changed files, affected nodes and three limitations.

Two defects this run found and fixed, both caught by running on real repositories:

- Module keys came from paths, so `import pkg.mod` never matched a `src/pkg/mod.py` file and no
  test edge was created. Canonical names now strip `src/` and `lib/`.
- Replacing one file deleted edges by relative path, which wiped the edges of every repository
  that used the same path (`tests/test_cli.py` exists in four). Edges are now deleted by source
  key, and a regression test covers it.

## What would falsify it

- An impacted node that no reviewer agrees depends on the change, on a hand-labelled set. That
  is a precision failure, and each case becomes a fixture.
- A changed module with an importing test that `select-tests` misses. That is a recall failure.
- A reached node whose `via` chain does not replay from a changed key. That breaks explainability.
- Two runs of the same tree that produce different `export` bytes. That breaks determinism.
- A security node that the ontology cannot express, forcing a new kind for a case the existing
  kinds should cover. That is an ontology failure.
- A cost run over 60 seconds or 200 MB RSS for 1000 Python files.
