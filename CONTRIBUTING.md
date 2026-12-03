# Contributing to PhrourRepograph

PhrourRepograph is a Python 3.11 project with a `src/` layout and no runtime dependencies.

## Local setup

```bash
git clone <this repo>
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e . pytest jsonschema
python3 -m pytest -q
```

`vendor/sef` holds a copy of the Security Evidence Format 1.0 schema and validator, pinned to a
commit and licensed Apache-2.0 (see `vendor/sef/PROVENANCE.md`). It is vendored as plain files
because the schema repo is private and hosted CI runners cannot clone private siblings; a broken
copy fails `tests/test_sef_schema.py` with a pointer to `PROVENANCE.md`. Resyncing after a schema
change is documented there.

The suite is offline. Tests that need a repository use `tmp_path` and build it there. Tests
that need git skip when `git` is not on `PATH`.

## Evidence rule

A result without evidence, limitations and a reproduction command is not a result. An impact
answer names the changed files, the graph keys that depend on them, the key path that reached
each one, and what the graph could not see. `impact --record FILE` writes that as a SEF 1.0
record; use it when a result leaves the project.

## Scope

Before you add a capability, check the project boundary. PhrourRepograph owns the code and
infrastructure graph, change impact and test selection. ExploitGraph owns reachability and
exploitability. If a feature could sit in both, settle which project owns it first, with a date.

## Code rules

- Standard library only. Adding a runtime dependency needs a written reason in the pull request.
- One indexer per source family, behind the contract in `src/phrour-repograph/indexers/__init__.py`:
  `NAME`, `matches(path)`, `index(path, context, relative)`.
- An ontology change is a schema change. Bump `ONTOLOGY_VERSION` in `model.py`, add the kind,
  add the test that proves a reader uses it, and update `docs/ontology.md` in the same change.
- Every command that prints a result supports `--json`. Exit codes stay `0` success, `1` finding
  or requested failure, `2` usage error.
- Never guess an edge. Mark it `inferred` with a confidence below 1.0 or leave it out.
- No wall clock in the analysis path. Timestamps are passed in, not read inside a query.

## Tests

- `python3 -m pytest -q` at the repository root.
- Network access is banned. Fixtures are synthetic and harmless.
- A change without a test that proves it is not finished.

## Commits and proposals

Imperative subject under 72 characters; the body explains why. No `Co-Authored-By`, no
"Generated with", no tool attribution anywhere. Open an issue with the question and the check
you will add.

## Licence and contributions

This project is proprietary: all rights reserved, Soteria Solutions LLC (see `LICENSE`).
Contributions are welcome by pull request, but the repository is not under an inbound-equals-
outbound licence: contributing does not grant the public any rights to your code, and merged
contributions are redistributed under the project licence only. Before your first merged
contribution, sign the contributor licence agreement - ask for it at contact@phrourios.com.
