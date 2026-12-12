# BlastRadius and our Impact view: what to pull

Review of `github.com/T-Crypt/BlastRadius` (local clone: `~/projects/BlastRadius`,
branch `improve-base-project`, 2,028 lines of Python) against the Impact view and
`review` in this repository. Date: 2026-12-12.

## What BlastRadius is

An infrastructure blast-radius engine. It builds a graph of live estate (hosts, VMs, bridges,
DNS, mounts, services, certificates) and answers "what breaks if this changes":

- Edges read "A depends on B"; the walk goes backwards from the target, and gives each
  dependent a distance: 1 is direct, more is potential.
- Every edge carries provenance, a confidence (`high`, `medium`, `low`, `unknown`) and an
  age. Weak evidence is never silent: it becomes a caveat.
- The result has three parts beside the affected list: **blockers** (things that must be
  proven before the change), **unknowns** (relationships that need discovery), and a **risk
  level** that states its reason.
- Around that core sit change **contracts** (intent, predicted impact, preconditions,
  recovery, accepted risks), **preflight** checks, and **verification**: predicted impact
  against the observed state after the change.

## What already matches

| BlastRadius | Here | State |
|---|---|---|
| Dependency graph with provenance and confidence | `graph.db` nodes and edges, ontology 0.2 | Present |
| Backward walk from a target with distance | `impact.analyze` walks both directions, tags `depth`, `via`, `edge`, direction | Present |
| Weak evidence named | "N inferred edges appear in the impact paths" | Partial: one sentence, no per-item caveat |
| Tests that reach the change | `select-tests`, and `review` lists them with a pytest command | Present, ahead |
| Historical snapshots | `history.db`, snapshot diffs, ranked events | Present |
| Live state from probes | `observe`, host status, ping map | Present |

## Where we are weak, and the piece to pull

Ranked by value per unit of work. Each is a slice of BlastRadius code we can port almost as
is, because our edges already carry the same fields.

1. **Blockers, unknowns and a risk level with a reason.**
   BlastRadius turns weak evidence into named blockers and keeps undated
   information as an unknown. Our Impact returns the reach and one sentence of doubt.
   Port `_unknowns`, `_blockers` and the risk block from `blastradius/impact.py`: unverified
   or inferred edges inside the radius, nodes indexed long ago, hosts last seen hours ago.
   The UI shows them above the affected list, and `review` prints them as "before you merge".
   Effort: small. This is the biggest gain: it changes the answer from a list to a judgement.

2. **Freshness on the edges we walk.**
   Every BlastRadius edge records when it was last verified. We store `indexed_at` per file
   and observation runs per host, but Impact does not look at either. Add a stale mark
   (default 30 days, as in BlastRadius) to the Impact result and to each blocker.

3. **Single points of failure.**
   BlastRadius flags shared infrastructure (`host`, `bridge`, `dns`, `mount`) that everything
   depends on. Our equivalent: a module, package or schema that several entry points reach.
   Compute it from the graph and surface it in Overview and Impact ("this package is the
   only path for 4 endpoints").

4. **The change contract, as review output.**
   `review` already computes the predicted impact of a branch. Emit it as a JSON object in
   BlastRadius's contract shape (targets, predicted impact, preconditions from blockers,
   accepted risks) so a change carries its own evidence into the PR and into records.

5. **Verification: predicted against observed.**
   After the merge, the next `record` sees what actually entered the graph. Compare it with
   the review's prediction and report missed and unexpected change. `history.db` and
   `verification.py` give both halves; the work is the join. This is what closes the loop,
   and it is the piece that makes a prediction worth trusting.

6. **Intent: "what breaks if I change this".**
   One box that maps a phrase to a file, module or node and fills Impact. `intent.py` is
   small and deliberately conservative: it reports unresolved terms instead of guessing.
   Our search index can resolve the target; the palette can host the box.

## What does not transfer

- The discovery adapters (`discover/linux_host.py`): live infrastructure probing belongs to
  `observe` and the Network view, not to a code graph.
- Execution and approval gates: we index code and publish reports; nothing here mutates a
  system, and that should stay true.
- The infrastructure node kinds (bridge, mount, DNS): our equivalents are host, service,
  port, container. Do not widen the ontology to fit; map instead.

## Vocabulary to share

Both tools should use one set of words, because a reader may see both outputs:

- Confidence on an edge: `high`, `medium`, `low`, `unknown`.
- Risk level: `high`, `medium`, `low`, always with one sentence of reason.
- Blocker: a fact that must be proven before the change.
- Unknown: a relationship the graph cannot see yet.

## Suggested order

1. Blockers, unknowns and risk in `impact.py`, the Impact view and `review` (slices 1 and 2).
2. Single points of failure (slice 3), because it reuses the same walk.
3. Contract output and verification (slices 4 and 5), once the prediction has a reason.
4. Intent box (slice 6) last; it is convenience over a good answer.
