# Photophore and PhrourRepograph bridge

Status: contract 1.0, added 2026-12-12. The same file is in both repositories
(`photophore/docs/integrations/repograph.md` and
`phrour-repograph/docs/photophore-bridge.md`). Change it in both in one pair
of commits, or not at all.

Photophore is the hub. Repograph plugs in as an integration. The two meet only
in files: Photophore never imports Repograph code, and Repograph never imports
Photophore code.

## Direction 1: Repograph to Photophore (read only)

The Photophore integration `app/integrations/repograph.py` opens Repograph's
store read only (`sqlite3` URI `mode=ro`):

- `graph.db`: node counts by kind, edge count, and `vulnerability` nodes (key
  and name).
- `observations.db`: the newest `runs` row and its `observations`. A target is
  up when any port is `open` or `closed`.

From these it raises hub events under the keyless sensor `integ-repograph`:

| Kind | Severity | When |
|---|---|---|
| `asset.down` | low | A ping-map target stopped answering since the last sync |
| `asset.down` | info | It answers again |
| `asset.unlisted` | low | The Photophore scanner found a host the ping map does not list |
| `vuln.match` | medium | A new `vulnerability` node appeared in the graph |

Added 2026-12-13: the declared inventory below carries these facts with a file and a line for each,
and is the way to read them in the appliance (ROADMAP.md, Phase 0). These two opens stay for the
standalone install until the hub switches.

Added 2026-12-14: the hub switched. When the store folder holds `declared-inventory.json`, the
integration reads that file and never opens `graph.db`; `graph.db` stays the fallback for a store
without the file. `observations.db` (the frozen ping map) is still read when present. With the
declared file, the integration raises no `vuln.match` from the graph: ExploitGraph owns advisories,
and the hub reads them from the ExploitGraph integration.

## Direction 2: Photophore to Repograph (the observed inventory)

Each sync writes `observed-inventory.json` (default
`data/integrations/observed-inventory.json` in the Photophore data folder).
The output is deterministic: sorted, no wall clock, and the same hub state
gives the same bytes.

```json
{
  "schema": "photophore.observed-inventory",
  "schema_version": "1.0",
  "generator": {"name": "photophore", "version": "0.3.0"},
  "site": "home",
  "observed_at": "2026-12-12T16:32:59Z",
  "provenance": "observed",
  "hosts": [
    {
      "address": "192.168.1.20",
      "mac": "bc:24:11:00:00:01",
      "vendor": "Proxmox Server Solutions GmbH",
      "ports": [
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
         "version": "9.6p1", "ai_service": false},
        {"port": 9090, "protocol": "tcp", "service": "http", "product": "llama-swap",
         "version": "v257", "ai_service": true}
      ]
    }
  ]
}
```

Field rules:

- `observed_at`: the time of the scanner's latest discovery run, ISO 8601
  UTC, or null when no scan has run.
- `address`: IPv4 text. `mac` and `vendor` can be empty strings.
- `product` and `version` come from nmap banners or from Photophore's AI
  service checks. They are remote text: a reader must treat them as data,
  never as markup, paths or commands, and cap them before display (Photophore
  caps each at 120 characters).
- `ai_service` is true when a Photophore AI check identified the service; then
  `product` is the check name (`llama-swap`, `ollama`, `open-webui`, `vllm`,
  `lm-studio`, `llama.cpp-server`, `comfyui`, `openai-compatible`).
- `exposure` (added 2026-12-13, optional on a host or a port): `internet`,
  `internal` or `unknown`. It says which network the answer came from, which
  changes what an open port means. Repograph copies it onto the host and port
  node attrs, lets a port override its host, and drops a value outside those
  three words.

Versioning and the site (added 2026-12-13):

- Repograph reads any `schema_version` whose major part is `1` as text (`"1.0"`,
  `"1.1"`), ignores fields it does not know, and refuses another major with a
  message that names the version it was given. A `schema_version` that is not
  text is refused rather than guessed at.
- One inventory means one site. When the store already holds observed hosts and
  the incoming file names a different `site`, `import-observed` refuses and
  prints both sites, because the import deletes the stored hosts and their
  drift history. `--replace-site` accepts the change. Keys that hold the site
  come with the `phr:` work, so until then a store holds one site.

Repograph import (`phrour-repograph --db DB import-observed FILE`) maps it to
the graph:

| Inventory | Node key | Kind | Notes |
|---|---|---|---|
| host | `host:observed:<address>` | `host` | attrs: mac, vendor, observed_at |
| port | `port:observed:<address>:<port>/tcp` | `port` | edge `host --exposes--> port` |
| AI service or named product | `service:observed:<address>:<port>` | `service` | edge `port --runs--> service`; attrs product, version, ai_service |

Every edge from an import has `provenance = "observed"` and confidence 1.0
for host and port, 0.8 for service (banners can lie). A re-import replaces
all `*:observed:*` nodes and their edges, so a host that left the network
leaves the graph. An import never opens a network connection.

## Direction 1b: Repograph to Photophore, the declared inventory (added 2026-12-13)

`phrour-repograph --db STORE declared --json` writes `phrour-repograph.declared-inventory` 1.0 to
stdout, or to `--out FILE`. Photophore can compute declared-versus-observed drift from this one
file, with no `graph.db` handle. Dated note 2026-12-14: the `declared` command is on
PhrourRepograph `main` and unreleased; PyPI 0.3.3 does not have it. Until the file exists the hub
keeps the `graph.db` fallback. See PhrourRepograph's `CHANGELOG.md`.

| Field | Content |
|---|---|
| `schema`, `schema_version`, `generator` | `phrour-repograph.declared-inventory`, `1.0`, the engine version and the ontology version |
| `store.content_sha256` | the store fingerprint, with `method` naming how it is computed, so the hub can tell a refresh from a change |
| `coverage.iac_read`, `coverage.iac_not_read` | which infrastructure formats were read (Dockerfile, Compose, Kubernetes, Terraform, CloudFormation) and which were not (Ansible, Proxmox or QEMU, systemd, firewall or router config). A declared address from an unread format cannot appear in the file |
| `counts` | the store-wide counts the hub shows: `repositories`, `files`, `nodes`, `edges`, `dependencies`, `endpoints`, `advisories`, `hosts`, `services`, and the declared `declared_ports`, `declared_images`, `declared_bindings` |
| `repos[]` | one entry per repository, with `services`, `ports`, `images`, `bindings` and `hosts` |
| `limits` | what a consumer must not read into the file |

Every entry names the file and the line that declares it and carries the graph's `provenance` and
`confidence`. A port entry is `{"number", "protocol", "declared_by", "declared_kind", "source",
"provenance", "confidence"}`; a binding adds `address`, `host_port`, `container_port` and the
service it belongs to. The line points at the block that holds the declaration, which is where the
indexer records it (the Compose service key, not the port list a few lines below). A Compose
mapping that names no host port is a port and not a binding, because the runtime picks that port.
Keys that contain `:observed:` are Photophore's own answers, so no declared list holds one; the
`counts` block covers the whole store, those nodes included, and `limits` says so.

Drift, from this file alone: a scanner host or open port with no matching `ports` or `bindings`
entry is `asset.unlisted`, and a declared binding the scanner never saw is the reverse case. The
bytes are deterministic (sorted keys, sorted lists, no wall clock), so a hash of the file is a valid
change signal.

Where the file is (added 2026-12-14): `phrour-repograph up` writes `declared-inventory.json` beside
`graph.db` after the baseline and after every record loop, atomically, and only when the bytes
change. Without `up`, run `phrour-repograph --db STORE declared --out STORE_DIR/declared-inventory.json`.
Photophore looks for it in `PHOTOPHORE_REPOGRAPH_STORE_DIR`.

How Photophore computes port drift (added 2026-12-14):

| Rule | Detail |
|---|---|
| Match | An observed open TCP port matches a binding when `host_port` equals the port and the binding `address` is the host's address or a wildcard (`0.0.0.0`, `::`, empty) |
| Undeclared | An observed open port with no match raises `asset.unlisted` (low), target `ADDRESS:PORT`, data `source: declared`, once per port until it closes |
| Not seen | A binding no observed host matches is listed in the sync summary and the `asset_drift` MCP tool; it raises no event |
| Loopback | A binding on `127.0.0.0/8` or `::1` matches only that observed address and is never listed as not seen: a network scan cannot see it |
| Off | With no host bindings in the file, port drift is off and the summary says so, rather than calling every port undeclared |
| Refused | A file over 16 MiB, not JSON, another `schema`, or a `schema_version` whose major part is not `1` is refused with the reason, and the hub falls back to `graph.db` |

A Compose binding does not say which machine runs it, so a wildcard binding covers that port on
every scanned host. Ports declared only as container ports (Kubernetes, Dockerfile `EXPOSE`) are
not host bindings and do not count as declared for drift.

## Live verification (2026-12-12)

Both directions were exercised with the real Photophore code, not fixtures:

- Photophore 0.1.0 (Python 3.14.8 venv) ran its own ingest and hub on loopback, and its real
  scanner over `127.0.0.1/32` with `privileged = false`, pointed at the six smoke AI servers on
  high ports (`extra_ports`). nmap 7.992.
- Discovery found 56 ports on one host; the AI checks identified 6 of 6 services; 19 signed
  events were accepted by the ingest app.
- `integrations.repograph.sync` wrote `observed-inventory.json` (schema 1.0, `observed_at` set):
  1 host, 7 ports (the six fake AI services plus sshd on 22).
- `import-observed` into a copy of the live store: 1 host, 7 ports, 7 services, 14 edges,
  nothing skipped. A second import gave the same counts (idempotent), and
  `query --kind host` returns `host:observed:127.0.0.1` with `observed_at`.
- Egress: `strace -f -e trace=connect` around the Photophore sync and around `import-observed`
  showed zero AF_INET connects on both sides.

Not covered: a sensor on another host (the HMAC push ran over loopback), MAC and vendor fields
(loopback has none), a service-version banner, and Windows or macOS.

## What the bridge does not do

It does not probe anything, run code, or test a vulnerability. Repograph's own
`observe` stays its own TCP probe of the operator's named targets; the
observed inventory adds what the Photophore scanner found beyond that list.

The network answer has one owner. While the store holds hosts from an imported inventory, `up`
does not schedule `observe` and prints `observe off: Photophore inventory present`, because probes
of hosts the hub already reports add load and a weaker second answer. Import an inventory with an
empty `hosts` list and `observe` returns to its own schedule; `has_observed_inventory` in
`photophore_bridge.py` is the single test both `up` and the map view use, and the Network view
header names the source: `photophore`, `observe` or `none`.
