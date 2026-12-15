<!-- phrourios:header:start -->
<p align="center"><img src="https://raw.githubusercontent.com/Phrourios/phrour-repograph/main/assets/banner.svg" alt="PhrourRepograph: a live code graph for security work. Part of the Photophore ecosystem, safe local operations." width="100%"></p>

<p align="center">
  <a href="https://pypi.org/project/phrour-repograph/"><img alt="Status: 0.4.0" src="https://img.shields.io/badge/status-0.4.0-4FD6CF"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB">
  <img alt="Telemetry: none" src="https://img.shields.io/badge/telemetry-none-4FD6CF">
  <img alt="License: Proprietary" src="https://img.shields.io/badge/license-Proprietary-6F7C80">
</p>
<!-- phrourios:header:end -->

# PhrourRepograph

<!-- mcp-name: io.github.Phrourios/phrour-repograph -->

A live code graph for security work. Index a repository into one SQLite file, then ask what a
change can break, which tests cover it, and which security node sits on the path. Answers come
from SQL and graph walks, so each run returns the same result.

<p align="center"><img src="https://raw.githubusercontent.com/Phrourios/phrour-repograph/main/assets/screenshots/brief.png" alt="The Brief: a verdict, an exposure radar of packages, next steps and repositories ranked by exposure." width="100%"></p>

<p align="center"><em>The Brief: the verdict, an exposure radar, and next steps.</em></p>

## What it answers

- **What can this change break?** Every reached node comes with its depth and the path that reached
  it, plus a risk and its reason: inferred edges, files older than 30 days, security nodes reached
  only through inference.
- **Which tests must run?** `select-tests` walks `tests` edges and call paths to the smallest set,
  and gives the reason for each pick.
- **Which security node is in the path?** Rules, endpoints, vulnerabilities and services are nodes,
  so the path is inspectable.
- **What changed since last look?** `record` stores a baseline; Changes lists events, severity and
  the files behind them.

## Quick start

Install `pipx` first if you do not have it (checked 2026-12-14 on clean Debian 12 and 13,
Ubuntu 24.04, Fedora 45 and Rocky Linux 10 images; none ship it):

```bash
sudo apt install pipx                    # Debian, Ubuntu
sudo dnf install pipx                    # Fedora
sudo dnf install epel-release && sudo dnf install pipx   # Rocky Linux, RHEL: pipx is in EPEL
pipx ensurepath                          # then open a new shell
```

```bash
pipx install phrour-repograph
phrour-repograph up ~/code/my-repo
```

`up` indexes the path, records a baseline, then serves the UI at `http://127.0.0.1:8765/`. Saves
update the graph while it runs; `up --once` runs one pass for CI. Python 3.11 or newer, no runtime
dependencies. The store lives under `$XDG_DATA_HOME/phrour-repograph` (`~/Library/Application
Support` on macOS, `%LOCALAPPDATA%` on Windows); `--db PATH` picks another file.

## The UI

Eight views: Brief, Changes, Atlas, Attack paths, Review, Impact, Network, Overview. Run a pull
request review from the page and copy the PR comment or the `pytest` command, search with `Ctrl+K`,
switch between Guided and Expert modes, and install it as an app. Network shows our probe map and
Photophore's observed inventory side by side, and names which of the two answers. Details:
[`docs/ui.md`](docs/ui.md).

## Integrations

- **Photophore.** `import-observed` reads its inventory. A host or AI service that appears or
  leaves becomes an event in Changes. While its inventory is in the store, `up` keeps `observe` off:
  the hub owns the network answer, and the Network view says which source answers. Going the other
  way, `declared --json` writes what the infrastructure files declare (services, ports, images, host
  bindings, each with file and line), so the hub can compare declared with observed without opening
  the store.
  [`docs/photophore-bridge.md`](docs/photophore-bridge.md)
- **ExploitGraph.** `reach --json` hands it the chains to third-party code; `import-findings`
  reads its findings back. [`docs/exploitgraph-bridge.md`](docs/exploitgraph-bridge.md)

Local by design: no telemetry, no update check, and the only outbound connections are the opt-in
`observe` list and the optional `embed` model download. [`docs/operations-promise.md`](docs/operations-promise.md)

## Docs

[Architecture](docs/architecture.md) / [ontology](docs/ontology.md) /
[trust model](docs/trust-model.md) / [review](docs/review.md) / [doctor](docs/doctor.md) /
[Windows and macOS](docs/platforms.md) / [all docs](docs/index.md)

## Status

0.4.0 (2026-12-14). The suite collects 442 tests (2026-12-14). A clean impact result means the graph saw no path. The graph is static and partial: files it
cannot index never appear, and depth bounds the walk. 0.4.0 adds the `declared` command and the `up`
write of `declared-inventory.json`, the files a Photophore code node pushes; see `CHANGELOG.md`.

<!-- phrourios:footer:start -->
## Part of Phrourios Security

Phrourios Security builds security operations you can prove. This project is part of the
[Phrourios portfolio](https://github.com/Phrourios). Every result carries evidence, limits and a reproduction command.
<!-- phrourios:footer:end -->

## License

All rights reserved, Soteria Solutions LLC. See [`LICENSE`](LICENSE). Evaluation, internal
non-commercial use and unmodified package redistribution for installation are allowed.
Photophore distributions published by Soteria Solutions LLC may bundle unmodified packages under
the grant in `LICENSE`, and a bundled copy may run commercially as part of Photophore. Anything else needs written permission. Names: [`TRADEMARK.md`](TRADEMARK.md).

Security issues: see [`SECURITY.md`](SECURITY.md), or email
[security@phrourios.com](mailto:security@phrourios.com). Do not open a public issue.
