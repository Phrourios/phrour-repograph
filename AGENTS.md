# AGENTS.md: PhrourRepograph

This file covers this repository (`PhrourRepograph/`) only. Where it is silent, follow the
general agent rules of the development workspace.

## Before you change code

1. Run `python3 -m pytest -q` first and know the baseline. Report the real output, including red
   tests, and do not describe an unrun check as passing.
2. Read `src/phrour-repograph/model.py` before touching any kind. The ontology is code.
3. Read `docs/architecture.md` before changing the pipeline or the store.

## Rules for this project

- Standard library only. No runtime dependency without a written reason.
- One indexer per source family. Implement `NAME`, `matches(path)`, `index(path, context, relative)`.
  `matches` may read at most 64 KiB to sniff content. Never parse a whole tree in `matches`.
- A new node or edge kind bumps `ONTOLOGY_VERSION`, adds a test, and updates `docs/ontology.md`.
  Never reuse a kind for a second meaning.
- Never guess an edge. Use `provenance="inferred"` with confidence below 1.0, or drop it.
- Keep queries deterministic: sorted output, no wall clock inside a query, no network.
- MCP: stdout carries JSON-RPC only. Diagnostics go to stderr. Tools stay read-only.
- Tests are offline and use `tmp_path`. No sample malware, no secrets, no fixture downloads.
- Docs are append-only where they record history. Correct a wrong fact in place and add a dated
  line that says what changed.
- Commits: imperative subject under 72 characters, body says why. No AI attribution.
- Harmless by default: describe behavior, ship no exploit or payload.
