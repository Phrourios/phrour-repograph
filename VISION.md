# Vision: PhrourRepograph

## The gap

Security review starts from a change and needs to know what it touches. Source search answers
"where is this string". A call graph answers "who calls this function". Neither answers "which
test exercises this, which rule protects that service, and which identity reaches this endpoint"
from one place, with the same answer every time.

Agent tools have the same problem from the other side. Each tool sees a slice, and the model in
the middle rebuilds the picture from memory. The picture changes between runs.

## The question

Can one persistent, deterministic graph of code and infrastructure carry the change impact, the
tests, the controls and the identities, so that a person and an agent read the same answer from
the same file?

## Three horizons

**Horizon 1, the code and infrastructure graph (now).** Index Python repositories, Dockerfiles,
compose files, Kubernetes manifests, Terraform, Sigma and YARA rules and Markdown into SQLite.
Answer queries, walks and change impact. Produce SEF records. Expose the same answers over CLI and
MCP. Prove it on this workspace and on the lab repositories in the research workspace.

**Horizon 2, the deeper infrastructure graph.** Move the YAML and Terraform readers from a line
parser to a real grammar, add cloud inventory and identity sources, and link rules to the services
they protect. Keep the ontology stable while the sources grow.

**Horizon 3, the joined graph.** One graph per workspace that holds code and infrastructure
together, so a change to a module reaches the service that exposes it, the rule that watches it
and the identity that calls it. Still SQLite, still no execution, still no model.

## What it will never do

- Execute the code it analyses.
- Run a model, an embedding or a ranker inside the answer path. (2026-12-11: an optional
  semantic side index may rank entry nodes for a person to pick; its output is labelled ranked
  and no deterministic command reads it. See ROADMAP 0.3.0 M3.)
- Ship an exploit, a payload or a live sample.
- Replace a vulnerability scanner or a reachability engine. It gives them a graph.
- Publish anything off the tailnet, or expose an MCP server beyond loopback stdio.

## Principles

- Persistent: one file survives the process and the harness.
- Incremental: a file is reindexed only when its hash changes.
- Cyber ontology: nodes and edges name security things, not only syntax.
- Deterministic: sorted output, no wall clock in the analysis path.
- Explainable: every reached node carries depth, edge and key path.
- Agent-agnostic: CLI and MCP read the same store.
- Secrets respected: secret-like files are skipped by name before any read.

## Falsifiable measures

- Determinism: two index runs of the same tree produce byte-identical `export` output, because
  `export` carries nodes and edges only.
- Impact precision: on a hand-labelled change set in this workspace, every node PhrourRepograph marks
  as affected is one a reviewer agrees depends on the change. Any false affected node is a
  defect with a fixture.
- Test selection recall: for each changed module with a test that imports it, `select-tests`
  names that test. A miss on the fixture suite fails the build.
- Explainability: every impacted node is reachable by replaying its `via` chain from a changed
  key. A chain that does not replay fails a test.
- Cost: indexing 1000 Python files finishes in under 60 seconds on the development workstation and under 200 MB RSS.
  A run over that budget is a regression.
- Stability: an ontology change bumps `ONTOLOGY_VERSION` and adds a test. A kind used without a
  bump fails the build.

## Amendments

- 2026-12-11 (operator): 0.3.0 adds two layers beside the deterministic graph. `observe` records
  live TCP reachability of hosts and ports already in the graph, opt-in and allowlisted, in its
  own table. The semantic side index ranks entry nodes. Neither feeds `impact`, `paths`,
  `select-tests` or `export`. Execution of analysed code stays out of scope.
