# `review`: what a pull request does to the graph

`phrour-repograph review` answers the question a reviewer has before reading the diff: does
this change open anything? It indexes the base commit and the head commit of a change set and
reports the difference as ranked events, with the same rules the Changes feed uses.

```sh
phrour-repograph review                      # origin/HEAD...HEAD, as the PR page shows it
phrour-repograph review main...feature       # from the merge base of main and feature
phrour-repograph review v0.4.0..HEAD         # between two exact commits
phrour-repograph review --json               # for tools
phrour-repograph review --fail-on high       # exit 3 when a high or critical event is found
```

## What it reports

| Severity | Event |
|---|---|
| critical | an advisory on a package that an endpoint reaches |
| high | a new endpoint; a package that becomes reachable from an endpoint; a package that moves closer to one (for example `imported` to `endpoint-call`) |
| medium | a new third-party package; a new rule, control, identity or service node; a removed endpoint |
| low | a dropped package; a removed security node |
| info | one line per repository: modules, functions, classes, tests and files added, removed or changed |

Below the table: the security nodes inside the blast radius of the changed files (depth 2 by
default, `--depth`), and the tests that reach the change, grouped by file, with a `pytest`
command for the Python ones.

## How it works

1. `git archive` exports both commits into a temporary folder. The work tree, the index and
   the current branch are never touched. Links are skipped, as `index` skips them.
2. The base commit is indexed into a throwaway store. The head store is the base store plus a
   re-index of the changed files only: the path `watch` takes, which the watch tests hold equal
   to a full index. `--full` indexes the head from scratch; the result is the same.
3. The facts of both stores are diffed and ranked by the code `record` uses.
4. Names that come from the reviewed code are escaped, or set in code spans, so a crafted
   function or route name cannot inject links or HTML into the comment.

The indexed base commit is cached in `$XDG_CACHE_HOME/phrour-repograph/review` (8 stores at
most; `--cache DIR`, `--no-cache`). The cache key holds the commit, the repository key, the
trust rules and the tool version.

Measured on a 12-core workstation on 2026-12-12, a test workspace (5,900 files), a 5-commit range: 52 s with `--full`,
25 s cold, 2 s with the base from the cache. All three gave the same events, blast radius and
tests. The PhrourRepograph repository itself (120 files) takes about 3 s cold.

Nothing here writes the operator's store.

## Run it in CI

The job needs the full history of both commits (`fetch-depth: 0`) and Python 3.11 or newer.
The commands below use the flags that exist: the range is a positional `BASE...HEAD`, `--path`
names the checkout, `--fail-on` sets the exit threshold, `--json` writes to stdout (redirect it
to a file), and `--output FILE` writes the Markdown. There is no `--out`, `--base` or `--head`.
Cache the review folder between runs to get the 2 s path.

### GitHub Actions

Save this as `.github/workflows/review.yml`. It needs no secrets. The review step exits 3 when
a high or critical event is found, and the upload runs anyway so the JSON is always available.

```yaml
name: repograph-review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4   # pin to a commit SHA in your own workflow
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5   # pin to a commit SHA in your own workflow
        with:
          python-version: "3.13"
      - run: pip install -e .
      - run: |
          phrour-repograph --db "${RUNNER_TEMP}/graph.db" review \
            "origin/${GITHUB_BASE_REF}...${GITHUB_SHA}" \
            --path . --fail-on high --json > "${RUNNER_TEMP}/review.json"
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: repograph-review
          path: ${{ runner.temp }}/review.json
```

To also comment on the pull request, add `--output review.md` to the review command and post the
Markdown with `gh pr comment` and `GH_TOKEN: ${{ github.token }}`.

### Forgejo Actions

Forgejo reads workflow files from `.forgejo/workflows/`, not `.github/workflows/`. The steps are
the same as the GitHub job above, with two local differences: the runner labels are local to your
instance, so replace `runs-on: ubuntu-latest` with the label your runner advertises, and
`github.*` values become `gitea.*` (for example `${{ gitea.base_ref }}` and
`${{ gitea.sha }}`). No workflow file ships here, because the runner labels are unknown.

To post the Markdown as a comment, send `review.md` to
`POST /api/v1/repos/{owner}/{repo}/issues/{number}/comments` with a token that may write issues.
`--fail-on` decides whether the check fails; leave it out to only report.

Before a push, locally:

```sh
phrour-repograph review origin/main...HEAD
```

## Limits

- Code facts come from Python only. `index` also reads Markdown, Terraform, YAML and JSON
  infrastructure files and YARA and YAML detection rules. A change in any other language counts
  in the changed files, with no graph facts and no blast radius.
- Reach comes from static links. Code that loads modules by name at run time is not seen,
  and the comment says how many inferred links the blast radius used.
- Submodules and Git LFS objects are not exported.
