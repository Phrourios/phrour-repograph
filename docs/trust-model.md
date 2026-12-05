# Trust model

Who and what PhrourRepograph trusts, and what each control costs an attacker. The
code lives in `src/phrour_repograph/trust.py`; every rule here is pinned by
`tests/test_trust.py`.

## The one sentence

The repository being indexed is untrusted input. It is data, never configuration:
nothing inside a tree you index can change how the indexer behaves.

## Boundaries

| Actor | Trusted? | What it controls | Defense |
| --- | --- | --- | --- |
| The operator | yes | the CLI, the operator config, `--trust-file`, `--ignore` | everything else defends the operator from everything else |
| The indexed tree | no | file names, file contents, `.git/config`, submodule URLs | path canonicalisation, printable escaping, origin validation, secret and size gates, ignore rules from the operator only |
| Another store file | no | nothing, until read | `Graph.open_readonly`: read-only URI, `query_only`, `sqlite_master` allowlist; triggers, views and unknown tables refuse the open |
| The network | not used | nothing | indexing, querying and MCP are local; no outbound calls exist in the package |

A committed `repograph.toml` or `.repographignore` is deliberately **not** read. If
it were, a project could hide its own manifests from the graph - delete the evidence
a security reader paid for - while every normal use of the tool looked untouched.
Rules that can only *add* evidence may come from the tree later; rules that remove
it cannot.

## The operator config

Discovery, first hit only: `$PHROUR_REPOGRAPH_CONFIG`, else
`$XDG_CONFIG_HOME/phrour-repograph/config.toml`, else
`~/.config/phrour-repograph/config.toml`. One file passed with `--trust-file` is
layered on top, and repeated `--ignore PATTERN` flags are layered last. Order is
priority: the last matching ignore rule decides.

```toml
[trust]
allowed_origins = ["github.com/Phrourios/*", "gitlab.example.com/team/app"]

[ignore]
paths = ["tests/fixtures/**", "third_party/", "*.min.js", "!tests/fixtures/real.yaml"]
```

A file that does not parse, a section that does not exist, a bad pattern: the
command refuses with the reason and does nothing. A silently dropped rule is a rule
the operator believes is on.

## Ignore rules

Matching runs against repo-relative POSIX paths. The full pattern language:

| Pattern | Means |
| --- | --- |
| `*.min.js` | a name rule: any single path segment may match; a matched directory takes its subtree |
| `vendor/` | any directory named `vendor`, at any depth, and everything under it |
| `/docs/` | only the root-level `docs` directory and everything under it |
| `a/b.yaml` | an exact path: any pattern containing `/` is anchored at the repository root |
| `gen/**` | everything under `gen` |
| `**/snapshots` | a `snapshots` file or directory at any depth |
| `!rule` | re-include; the last matching rule decides |

Semantics that are load-bearing:

- **Never read.** An ignored file is not hashed and not opened. A pruned directory
  is not walked at all, so its contents are counted as `skipped_ignore_dirs`, never
  as an invented file count.
- **Both normalisation forms.** Patterns are matched against the raw walked path and
  its NFC form, so `café/` (composed) also prunes `café/` (decomposed). Unicode
  games change the name, not the rule.
- **Re-indexing obeys the current rules.** A file newly ignored has its nodes and
  edges removed by the next index run; a rule later lifted brings them back. The
  store always reflects the rules it was last written under, and the summary says
  what was skipped.
- **Negation disables pruning.** With any `!` rule present the walk descends into
  matched directories and decides file by file. Slower, and correct.
- **Impact and select-tests obey them too.** `--refresh` indexes under the same
  config, and the staleness check ignores exactly what indexing ignores.

What ignore rules cannot do: they act at index time only. A store built without a
rule still holds that evidence until the next index run of that repository rewrites
its rows, and a rule never reaches into other repositories in the same store. They
are operator policy, not sandboxing.

## The origin allowlist

Repository identity normally comes from `remote.origin.url` (see the schema note on
store v2). An allowlist gates that: when `[trust] allowed_origins` is non-empty, an
origin slug outside it never yields an identity, and the checkout falls back to the
`name+path-hash` form used for remote-less checkouts.

```
allowed_origins = ["github.com/Phrourios/*"]
git@github.com:Phrourios/api.git  ->  github.com/Phrourios/api
https://gitlab.com/other/api.git  ->  api-1a2b3c4d      (name + path hash)
```

Entries are a bare host, an exact `host/org/repo` slug, or a slug ending in `/*`.
A trailing `/*` means "any repository on that path prefix", nothing wilder.

Why it matters: two checkouts that share an origin share a key space, and that is
the whole point of identity-based merging. The allowlist is the operator saying
which origins are real, so a mirror, a fork farm, or a submodule `url` line cannot
merge a foreign tree into a project's graph. Workspace children and submodules
already ignore their origin entirely (`trust_origin=False`); the allowlist governs
the trees you named by hand.

## Provenance

`phrour-repograph provenance <key>` answers "why is this in the graph" from the
store alone: the node, the file record behind it (sha256, size, indexer,
`indexed_at`), every edge that justifies it with its `provenance`, confidence,
recipe and source line, and the run context (tool version, ontology version,
recorded working trees). It opens the store read-only through the same allowlist as
any exported database. Keys, paths and attributes pass through `printable()`, so an
adversarial file name cannot forge terminal output.

What is trusted, per edge: `observed` at 1.0 means the relationship is written
literally in a source file; `inferred` edges carry a recipe id (`WEB-SVC-1`,
`PY-IMP-1`, ...) so a reader can retrace exactly which rule added them and drop
them with `--min-confidence` or a recipe filter.

## Threat notes

- **Config-file trust.** The operator config and `--trust-file` are as trusted as
  the shell that invokes the tool. Keep them out of world-writable places; the tool
  validates syntax, not authorship.
- **Pattern DoS.** Patterns are compiled to bounded regexes at load time; the
  wildcards are `*`, `?`, `**` per segment. A pathological pattern can be slow the
  same way a bad grep can; nothing re-enters the walk to amplify it.
- **Denial by ignore.** An operator rule can remove real services from a review
  view. That is the documented cost of the feature; the summary line always reports
  the skipped counts so a review never silently narrows.
- **Terminal forging.** Everything that prints from the store or a path passes
  `printable()`; JSON emitters escape. A file named `x\x1b[31m.py` renders as
  `x\x1b[31m.py` and nothing rewrites the analyst's terminal.
