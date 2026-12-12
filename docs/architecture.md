# Architecture

PhrourRepograph is four parts: a file walk, a set of indexers, a SQLite store, and two front ends (CLI
and MCP). Nothing executes the code it reads.

## Pipeline

```
root directory
    |
    v
iter_files: skip VCS/build dirs, secret-like names, files over 1 MiB
    |
    v
pass 1: module map (dotted module -> module key) before any parse
    |
    v
pass 2: sha256 -> compare with the files table -> skip unchanged
    |
    v
first matching indexer: (path, context, relative) -> nodes, edges
    |
    v
replace_file: one transaction deletes the file's nodes and edges, inserts the new set
    |
    v
prune: drop edges whose endpoints disappeared
    |
    v
SQLite: meta, nodes, edges, files
    |
    +--> CLI  (init, index, stats, query, trace, paths, impact, select-tests, detections,
               tests-for, uncovered, lens, export, mcp; plus up, watch, serve-ui, observe,
               embed, record, changes, review, reach and import-findings)
    +--> MCP  (stdio JSON-RPC, five read-only tools)
    +--> SEF  (impact --record writes one evidence record)
    +--> bridge (reach --json for ExploitGraph, import-findings back; docs/exploitgraph-bridge.md)
    +--> import-observed (Photophore observed inventory in; docs/photophore-bridge.md)
```

2026-12-12: `import-observed` (`photophore_bridge.py`) replaces every `host:observed:*`,
`port:observed:*` and `service:observed:*` node and their edges in one transaction. It touches
no indexed file node, so `index` and `prune` leave it alone.

2026-12-11: pass 1 also reads the Python manifests (`pydeps.scan_manifests`). Their digest is
kept in `meta` as `pydeps:<repo>`; when it changes, every Python file of the repository
re-indexes so no `imports` edge keeps a stale mapping tier. After `prune`, shared
`dependency:pypi:*` nodes with no incoming edge are dropped.

### Why the module map comes first

An import resolves only when the target module is already in the graph as a key. Pass 1 walks the
tree and fills `Context.module_keys` before pass 2 parses anything, so `from a import b` inside
`src/a.py` finds `module:<repo>:a` even if `a.py` is indexed later in the same run.

### Why one transaction per file

`Graph.replace_file` deletes everything the file contributed and inserts the new set inside one
`with self.conn` block. A crash leaves the file unchanged, never half-indexed. Edges that point
at a node from a file indexed later survive until the final `prune`, which drops only edges with
a missing endpoint.

### Why SQLite

- One file. It travels with the repository, `.phrour-repograph/graph.db` by default.
- No server and no daemon, so a harness can open it, query it and close it.
- Transactions and WAL give a reader a consistent view while a writer indexes.
- Indexes on `kind`, `(repo, path)`, `src` and `dst` make the walks cheap at repository scale.
- Ordered SQL plus sorted Python output makes `export` byte-stable for the same tree.
- The standard library ships it. No runtime dependency.

The cost: a graph query is SQL, not a graph query language. Traversals live in Python
(`Graph.walk`, `Graph.paths`, `impact._walk_both`, `select_tests.select`) and stay bounded by a
depth.

## Change impact

`impact.analyze(graph, repo, files, depth)`:

1. For each changed path, collect every node in that file (file, module, symbols).
2. Walk both directions from each changed node, bounded by `depth` (default 2). Outgoing edges
   always count. Incoming edges count except `defines` and `contains`, because they only lead
   back to the file that already holds the node.
3. Record each reached node with depth, the full key path and the edge that reached it.
4. Flag security kinds (`rule`, `control`, `vulnerability`, `identity`, `service`) and functions
   with `attrs.entrypoint`.
5. If any path used an inferred edge, add an unknown that says so.

The CLI returns exit code 1 when a security node is highlighted. That is a finding, not an error.

## Test selection

A test node reaches its modules through `tests` edges. `select_tests.select` walks forward from
every test up to `max_depth` (default 3) and keeps the tests that reach a changed key, with the
key chain that justifies each pick. The chain is the evidence.

## MCP

`mcp.serve` opens the same database and reads newline-delimited JSON-RPC 2.0 from stdin. Replies
go to stdout, one JSON object per line. Diagnostics go to stderr. `tools/call` delegates to
`impact.analyze`, `select_tests.select` and `Graph` reads. The server never indexes, writes or
executes; that keeps a model-driven caller from changing the store.

Protocol versions are `2026-07-28` (stateless) and `2025-11-25` (legacy); `2024-11-05`,
`2025-03-26` and `2025-06-18` are refused. Unknown methods return `-32601`. A notification
(no `id`) gets no reply.

## Determinism

- No wall clock inside a query. `index_repository` takes `--now`; the default is read once at the
  entry point and stored, not compared.
- Every list that leaves the store is sorted by a stable key.
- `export` emits nodes ordered by key and edges ordered by `(src, dst, kind)`.
- An inferred edge is never upgraded to observed without re-parsing the file that proves it.

## Failure modes

- A syntax error yields no nodes for that file, not a crash. `ast.parse` is guarded.
- An unknown node key in `trace` or `paths` is a usage error (exit 2).
- A file that changed but was not indexed appears in `unknowns`, not in `affected`.
- A missing git binary is an error with a message, never a silent empty diff.
