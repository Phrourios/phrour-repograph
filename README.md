<!-- phrourios:header:start -->
<p align="center"><img src="https://raw.githubusercontent.com/Phrourios/phrour-repograph/main/assets/banner.svg" alt="PhrourRepograph: a live code graph for security work. Part of the Photophore ecosystem, safe local operations." width="100%"></p>

<p align="center">
  <a href="https://pypi.org/project/phrour-repograph/"><img alt="Status: 0.3.0" src="https://img.shields.io/badge/status-0.3.0-4FD6CF"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB">
  <img alt="Telemetry: none" src="https://img.shields.io/badge/telemetry-none-4FD6CF">
  <img alt="License: Proprietary" src="https://img.shields.io/badge/license-Proprietary-6F7C80">
</p>
<!-- phrourios:header:end -->

# PhrourRepograph

A live code graph for security work. Index a repository into one SQLite file, then ask what a
change reaches, which tests cover it, and which security-relevant node sits on the path. Every
answer is a SQL query or a graph walk, so it is the same for every reader and every run.

<p align="center"><img src="https://raw.githubusercontent.com/Phrourios/phrour-repograph/main/assets/screenshots/brief.png" alt="The Brief: an exposure radar of packages, a verdict, next steps and repositories ranked by exposure." width="100%"></p>

<p align="center"><em>The Brief: the verdict first, then an exposure radar. Each package is a dot, closer to the centre when it is closer to an entry point. Each repository owns a sector; a new event makes it ripple.</em></p>

## What it answers

- **What can this change break?** Impact walks out from the changed files with depth and the key
  path behind every reached node, and states a risk with its reason: inferred edges on the path,
  a security node reached only through inference, or files older than 30 days become blockers.
- **Which tests must run?** `select-tests` follows `tests` edges and call paths to the smallest
  set, with the reason for each pick.
- **Which security node is in the path?** Rules, endpoints, vulnerabilities, services and controls
  are first-class nodes, not text hits.
- **What changed since I last looked?** `record` stores a baseline; Changes shows the events,
  their severity and the files behind them.

<p align="center"><img src="https://raw.githubusercontent.com/Phrourios/phrour-repograph/main/assets/screenshots/impact.png" alt="Impact for one changed file: risk medium with its reason, 661 affected nodes, 247 tests to run." width="100%"></p>

<p align="center"><img src="https://raw.githubusercontent.com/Phrourios/phrour-repograph/main/assets/screenshots/network.png" alt="Network: the probe ping map above, and the Photophore observed inventory below with one host, its ports and AI services." width="100%"></p>

<p align="center"><em>Network: our own probes, and Photophore's observed inventory, clearly separate.</em></p>

## Quick start

```bash
pipx install phrour-repograph
phrour-repograph up ~/code/my-repo      # or a folder that holds several repositories
```

`up` indexes the path, records a history baseline, then serves the UI at
`http://127.0.0.1:8765/`; file saves update the graph while it runs. `up --once` does one pass and
exits, for CI. The store lives under `$XDG_DATA_HOME/phrour-repograph` (`~/Library/Application
Support` on macOS, `%LOCALAPPDATA%` on Windows); `--db PATH` picks another file. Requires Python
3.11 or newer; there are no runtime dependencies.

## The UI is the hub

One page serves every view: Brief, Changes, Atlas, Attack paths, Review, Impact, Network and
Overview. Run a pull-request review from the page, copy the PR comment or the
`pytest` command, search with `Ctrl+K`, and switch between Guided and Expert modes. Network shows our probe
map and Photophore's observed inventory side by side. It installs
as an app (PWA) and keeps the last good answers offline. The server reads the store read-only and
binds loopback only; publish it with `tailscale serve`. Details: [`docs/ui.md`](docs/ui.md).

## Integrations

- **ExploitGraph** owns vulnerability reachability. `reach --json` hands it the third-party
  imports and the chains to them; `import-findings` reads its findings back as
  `vulnerability --affects--> dependency`. Contract:
  [`docs/exploitgraph-bridge.md`](docs/exploitgraph-bridge.md).
- **Photophore**, safe local operations, writes its observed inventory on each sync;
  `import-observed` reads it as `host --exposes--> port --runs--> service`. A re-import replaces
  the old one, so a host that left the network leaves the graph. Contract:
  [`docs/photophore-bridge.md`](docs/photophore-bridge.md).

## Local by design

No telemetry, no licence call, no update check, and no third-party asset in the page. The one
outbound connection is the operator's `observe` probe list, and it is opt-in twice. Every egress
path, its trigger and its off switch: [`docs/operations-promise.md`](docs/operations-promise.md).

## Docs

| Page | What it covers |
| --- | --- |
| [`docs/architecture.md`](docs/architecture.md) | How the project is built and where its boundaries are. |
| [`docs/ontology.md`](docs/ontology.md) | Every node and edge type, and the confidence tiers. |
| [`docs/trust-model.md`](docs/trust-model.md) | Ignore rules, the origin allowlist, provenance. |
| [`docs/review.md`](docs/review.md) | `review` for a pull request, and the CI setup. |
| [`docs/ui.md`](docs/ui.md) | Every view, the palettes, install, offline, phone layout. |
| [`docs/platforms.md`](docs/platforms.md) | Windows and macOS: store paths and what differs. |
| [`docs/doctor.md`](docs/doctor.md) | `doctor`: 8 read-only checks for a store or UI that does not work. |
| [`docs/index.md`](docs/index.md) | The full list, including the bridges and the operations promise. |

## Status and limits

0.3.0. A clean impact result is not proof of safety: the graph is static and
partial, files it cannot index never appear in an answer, and depth bounds the walk. The full
list is in [`docs/index.md`](docs/index.md).

<!-- phrourios:footer:start -->
## Part of Phrourios Security

Phrourios Security builds security operations you can prove. This project is part of the
[Phrourios portfolio](https://github.com/Phrourios). Every result carries evidence, limits and a reproduction command.
<!-- phrourios:footer:end -->

## License

All rights reserved, Soteria Solutions LLC. See [`LICENSE`](LICENSE). Install, run and unmodified
package redistribution for installation are allowed; anything else needs written permission.

Security issues: see [`SECURITY.md`](SECURITY.md), or email
[security@phrourios.com](mailto:security@phrourios.com). Do not open a public issue.
