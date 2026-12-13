# The web UI: `serve-ui`

`phrour-repograph serve-ui` (or `up`) serves one page on loopback. It reads the stores and never
writes them. Publish it to other devices with `tailscale serve`, not by binding another address.

## Showcase

![Impact for one changed file](../assets/screenshots/impact.png)

*Impact: one changed file, 661 affected nodes, 247 tests to run, and a medium risk with its reason
(495 inferred edges on the path, one blocker).*

![Network: the probe ping map and the Photophore inventory](../assets/screenshots/network.png)

*Network: our probe ping map, and below it the Photophore observed inventory with its host, ports
and AI services, kept separate on purpose.*

## Two ways to use it

The first visit asks how you want to work. Change it later in the menu (the dots at the top
right) or with `Ctrl+K`.

- **Guided** opens on the Brief. Each view starts with one sentence that says what it answers
  (close it once and it stays closed). Graph controls that need graph knowledge (edge kinds,
  inferred edges, freezing the layout, semantic search) are hidden.
- **Expert** opens on Changes when something is new, otherwise on the Atlas. Every control is
  on, the repository list on the Brief shows every repository, and the keyboard does everything.

## Views

| Key | View | Answers |
|---|---|---|
| 1 | Brief | How exposed am I, and what do I do first? |
| 2 | Changes | What moved since I last looked? |
| 3 | Atlas | What is in the store, and how is it connected? |
| 4 | Review | What does this branch open before I merge it? |
| 5 | Attack paths | How does input from an entry point reach this package? |
| 6 | Impact | What does a change to these files reach, and which tests run? |
| 7 | Network | Which hosts and ports answer right now? |
| 8 | Overview | How big is the graph, and what is in it? |

### Brief

- **Verdict:** one sentence, coloured by the worst fact. In order: a package with a known
  advisory that an entry point reaches, then high or critical changes in the last 24 hours, then
  packages called from an entry point.
- **Exposure radar:** every third-party package in every repository is a dot.
  - The centre is the entry points: web handlers and console scripts.
  - Rings, from the inside out: called from an entry point; referenced or imported by one;
    imported elsewhere; tests only; declared but not imported.
  - Each repository has a sector, and a red ring marks a known advisory.
  - Select a dot to open its call chains in Attack paths. When a new event arrives, its
    repository's sector ripples.
  - The sweep stops when the system asks for reduced motion.
- **Cards and next steps:** each card and step has a button that opens the view to act in.
- **Repositories by exposure:** the radar as a list, for a keyboard or a screen reader.
  Pointing at a row lights its sector.

The Brief reads `/api/posture`. It folds each repository's reach and caches the result on that
repository's newest `indexed_at`, so a saved file recomputes only its own repository. The server
starts the first fold when it starts (about 9 s for 33 repositories and 13,000 nodes).

### Attack paths

The package list ranks by advisories, evidence and chains. Selecting a package draws one lane
per chain from an endpoint or entrypoint to the dependency, with zoom, pan and fit.

The advisory box under the stage comes from `/api/advisories`. For each affected dependency it
shows the ExploitGraph answer: `reachable`, `installed` or `unknown`, the code evidence level
(`called-from-endpoint` and so on), the installed version, and the source file and record id when
`import-findings` wrote the finding. A package with no imported finding shows no facts, not a
guess.

### Review

Pick a repository and two branches, then run. "As a PR" compares the head with the merge base, as
a pull request does; "Direct" compares the two commits. The server runs the same code as the
`review` command, in a background job. It indexes both commits in a temporary folder, and it caches
the base store under `~/.cache/phrour-repograph/review`. It does not touch the work tree, the
checked-out branch, or the graph. The result has a verdict, counts, events, security nodes in
reach, changed files and tests. It also has two copy buttons: the PR comment (Markdown) and the
`pytest` command.

Limits: one review indexes at a time (others wait), the server keeps the last 12 jobs, and a ref
must be a plain branch, tag or commit name (no leading `-`, no `..`).

### Network: observed imports, drift and history

`import-observed` replaces every `*:observed:*` node with Photophore's inventory. Before it
writes, it compares the incoming inventory with the nodes it will replace, and it records the
real changes in `history.db`. These are the same `events` rows that `record` fills, so the
Changes view shows them:

| Change | Type | Severity |
|---|---|---|
| A host appeared | `observed.host` | info |
| A host left | `observed.host` | low |
| An AI service appeared | `observed.service` | medium |
| An AI service went away | `observed.service` | low |

The title and the subject are one line each. An address or a port is data in the event detail,
never markup. A title carries only the address or the `address:port` label. An identical import
writes no event.

`phrour-repograph --db DB observed [--file INVENTORY] [--json]` prints what the store knows from
these imports, read-only: the host, port, service and AI service counts, the oldest and newest
`observed_at`, and one row per host with its ports, service names and AI ports. With `--file` it
also validates that inventory and shows the drift that the next import would record, without
writing. It exits 2 on an unreadable file or graph. It reads the main database file only, so a
WAL that a crashed writer left is not applied; `doctor` reports such a sidecar. The contract with
Photophore stays in `docs/photophore-bridge.md`, a byte copy of Photophore's file, and this
section does not change it.

The page reads the same summary from `GET /api/observed`, which is read-only and answers with zero
hosts when nothing is imported. The Network view shows it in a separate "Photophore inventory"
panel under the ping map's host list, labelled "observed via Photophore": one row per host with
its ports, service names and AI ports, plus the newest `observed_at`. A row opens the
`host:observed:<address>` node in the inspector. The empty state names the
`phrour-repograph import-observed FILE` command. The Brief carries a compact "Observed network"
card with the host, service and AI counts and the same timestamp; its Go button opens Network.

`GET /api/map` also answers `source`: `photophore`, `observe` or `none`, and the ping map header
names who answers. While an imported inventory is in the store, `up` keeps `observe` off
(`docs/photophore-bridge.md`), so the probe map then holds the last run from before that freeze and
the header says so instead of looking current.

## Command palette

`Ctrl+K` (or the lines button at the top) lists every view, the common actions (review, copy the
digest, mark changes seen, last change blast radius, switch mode, install), every repository
scope, and, after two letters, matching nodes from the graph.

## Install as an app

The page is a progressive web app. In Chromium, Edge or Android Chrome, use "Install app" in the
menu (it appears when the browser allows installation) or the browser menu. On iOS Safari, use
Share, then Add to Home Screen. Installation needs `https` (as `tailscale serve` gives) or
`localhost`. The manifest lists two install screenshots, a wide Brief and a narrow phone view,
served from `/screenshots/`.

The service worker (`/sw.js`) is network first:

- The page and these API answers are saved after each good response: `stats`, `atlas`, `changes`,
  `posture`, `map`, `lens`, `repos`, `recent`, `advisories`, `reach`.
- When the server cannot be reached, the saved copy is shown with the toast "Offline: showing the
  last saved copy", and the live indicator reads "offline".
- `pulse`, `review`, `refs`, `impact`, `search`, `node` and `neighborhood` are never saved, so a
  live answer is never mistaken for an old one.
- Saved answers are a cache of security data at rest in the browser profile. A shared machine
  should clear it: browser settings, site data. The server itself keeps no client state.
- A 500 from a broken deployment is shown as an error; only 502, 503 and 504 fall back to the
  saved copy, because those mean the server is unreachable.

## On a phone

The bottom rail is fixed to the screen edge (`position: fixed; inset: auto 0 0 0`) and its
height includes `env(safe-area-inset-bottom)`, so its colour runs to the rounded edge and the
labels stay above the home indicator. The page height is `100dvh` (the full screen, not the
layout viewport that stops above the indicator), and the root background is the app's ground
colour, so no strip can show the browser's default. Content is padded under the rail. The same
layout applies to landscape phones (a short viewport), with the left and right insets.

## Keyboard

`/` search, `Ctrl+K` palette, `1` to `8` views, `j`/`k`/`Enter`/`s` in Changes, `f` fit, `+`/`-`
zoom, `Space` freeze the atlas, `Esc` close, `?` the full list.
