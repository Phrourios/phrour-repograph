# Ontology origin

`ONTOLOGY_VERSION` 0.1. Written for this project by Phrourios Security, first commit 2026-11-29.

The node kinds (`repository`, `file`, `module`, `function`, `class`, `test`, `doc`, `service`,
`container`, `image`, `host`, `network`, `port`, `device`, `firmware`, `identity`, `policy`,
`control`, `dependency`, `rule`, `technique`, `endpoint`) and edge kinds (`contains`, `defines`,
`imports`, `calls`, `references`, `documents`, `tests`, `depends_on`, `uses`, `exposes`, `owns`,
`targets`, `detects`, `generates`, `affects`) are the specification in `docs/ontology.md`; that
file carries the definitions and the confidence tiers. The indexers currently populate a subset.
No ontology definition was copied from another project's schema.

Borrowed ideas, credited as ideas only:

- Treating detection rules as first-class nodes that `detects` techniques follows how Sigma and
  YARA publish metadata; the tag format `attack.t1059` is the MITRE ATT&CK technique id as it
  appears in public Sigma rules.
- Treating infrastructure as graph nodes follows common IaC dependency-graph tooling.
- Separating `observed` (the relation is written in the file) from `inferred` (a resolver or
  heuristic decided it) and attaching a confidence number exists in dependency-graph research
  generally; the three tiers and their thresholds here are ours.

No third-party source code, schema file or data set is included or translated. The runtime
dependencies list is empty; only the Python standard library and the system SQLite are used.
If a future release embeds anything else, this file names it with its licence.
