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

## Direction 2: Photophore to Repograph (the observed inventory)

Each sync writes `observed-inventory.json` (default
`data/integrations/observed-inventory.json` in the Photophore data folder).
The output is deterministic: sorted, no wall clock, and the same hub state
gives the same bytes.

```json
{
  "schema": "photophore.observed-inventory",
  "schema_version": "1.0",
  "generator": {"name": "photophore", "version": "0.2.0"},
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
