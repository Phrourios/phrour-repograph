# Name check

Registry and collision probes for the 2026-12-02 rename decision (deep-research DR-015,
decision D-061). A 404 here means the name was free on that date on that registry. A free
registry name is not a trademark clearance.

## Why this project does not use `cybergraph`

- PyPI `cybergraph` 0.1.0: taken, owner `khan-ARK` (Azizur Rahman), the AQ-Labs project.
- GitHub `AQ-Labs/cybergraph`: active, MIT, 26 stars, pushed 2026-10-28, same niche
  ("Cybersecurity knowledge graph for code review with evidence-backed answers").
- `CyberGraph` is contested: Mimecast trademark claims (their product renamed to Bannering
  in late 2026), Cybergraph LLC (New Jersey), and four or more GitHub projects. That part
  comes from the DR-015 report; we did not re-verify the claims themselves.

## Chosen name for the public v0.1

`phrour-repograph`: a neutral, descriptive package. Package, CLI and repository share it;
the Python module is `phrour_repograph`. The eventual brand name (candidate `ScutumGraph`)
awaits USPTO Class 9 + 42 counsel clearance; when it lands, the change is one migration
commit.

## Probe results, 2026-12-02

HTTP status per registry. `gh-repos` is the GitHub repository search hit count for the name.

| Name | PyPI | npm | crates.io | GitHub (user) | gh-repos |
|---|---|---|---|---|---|
| `phrour-repograph` | 404 | 404 | 404 | 404 | 0 |
| `repograph` | 200 | 200 | 200 | 200 | 126 (occupied, out) |
| `repograph-py` | 404 | 404 | 404 | 404 | 0 |
| `scutumgraph` | 404 | 404 | 404 | 404 | 0 |
| `stelagraph` | 404 | 404 | 404 | 404 | 0 |
| `hoplongraph` | 404 | 404 | 404 | 404 | 0 |
| `phrourgraph` | 404 | 404 | 404 | 404 | 0 |
| `epistemegraph` | 404 | 404 | 404 | 404 | 0 repos, but the GitHub repo name `EpistemeGraph` is taken (`Virtuoso-8051/EpistemeGraph`, 2026-10-09), so it is disqualified |

Notes:

- crates.io answers 403 to a curl request without a `User-Agent` header; probes below send one.
- `GitHub (user)` checks the name as an account: an occupied account makes the matching
  `github.com/<name>` URL impossible.

Reproduce with:

```bash
for s in phrour-repograph scutumgraph stelagraph hoplongraph; do
  printf "%s pypi:%s npm:%s crates:%s gh-user:%s\n" "$s" \
    "$(curl -s -o /dev/null -w '%{http_code}' "https://pypi.org/pypi/$s/json")" \
    "$(curl -s -o /dev/null -w '%{http_code}' "https://registry.npmjs.org/$s")" \
    "$(curl -s -A namecheck/1.0 -o /dev/null -w '%{http_code}' "https://crates.io/api/v1/crates/$s")" \
    "$(curl -s -o /dev/null -w '%{http_code}' "https://api.github.com/users/$s")"
done
```

Re-run this probe at release time and before any brand commitment.
