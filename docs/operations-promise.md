# Operations promise

PhrourRepograph is local software. It indexes and serves on the machine that runs it. It sends
nothing to Phrourios and has no telemetry: no usage counters, no crash reports, no update check,
no licence call, no analytics. The UI loads no third-party asset; its Content-Security-Policy
allows only `'self'` and the files come from inside the package.

This page lists every way bytes can leave the machine, what triggers each one, and how to turn it
off. `tests/test_operations_promise.py` enforces the list: it fails when a module grows an
outbound network import or a URL with a host, unless that file is named below.

## Egress

| What | Trigger | What leaves | Turn it off |
| --- | --- | --- | --- |
| `observe` TCP probe | `[observe]` targets in the operator config, run by `up` every `--observe-every` seconds (default 300) or by `phrour-repograph observe` | one TCP connect attempt per target port; no bytes are sent after the connect and no banner is read; DNS resolution if the target is a name, not an IP | remove `[observe]` from the config, or run `up` with no targets. `up` then prints `observe off` |
| `embed` model download | `phrour-repograph embed --backend fastembed`, or `up` when `fastembed` is installed | the named model's files are downloaded from the Hugging Face Hub on first use, unless already cached | keep the default `hash` backend; do not install the `[vectors]` extra. `up` prints `embed off` when `fastembed` is absent |
| `--open` | `up --open` | the loopback URL is handed to the local desktop browser; the browser then connects to `127.0.0.1` | omit `--open` |
| `--host` and `tailscale serve` | the operator binds a non-loopback address, or publishes the loopback port on the tailnet | the graph answers readers who can reach that address | keep `127.0.0.1` (the default). `serve-ui` refuses any other bind; `up --host` warns |
| `pip` / `pipx` install | install or upgrade | the package is fetched from PyPI or another index the operator chose | use an offline mirror or a local wheel |

`observe` is the only outbound connection in the package. It is opt-in twice: the operator must
write targets, and each address must sit inside an `[observe]` allow network. A built-in deny list
(unspecified, multicast, reserved, the cloud metadata address) is applied to the resolved IP just
before every connect. `observe --dry-run` prints the plan and the verdict per address and probes
nothing.

`embed` is the only other download. It is absent until the operator installs the optional extra.
`fastembed` fetches its model itself; the tool does not contact any other host.

## What never leaves

- File contents, node names, paths, findings and the store. No command uploads them.
- Environment variable values. The infrastructure indexer records names only.
- Secrets. Files with secret-like names and `.env` files are skipped before they are read.
- The indexed tree. It is data; nothing in it configures the indexer.

## Local subprocesses

The tool runs `git` for a diff, an archive, a ref list and the origin URL, and `mount` on macOS to
choose the journal mode. These are local processes. No command fetches a remote.

## Data at rest

The graph, history, observations and vector files are SQLite files under the store directory; the
UI reads them read-only. A browser that installs the page caches the last good answers in its own
profile; clear site data on a shared machine. See `docs/ui.md`.

## Reliability

- One writer at a time: `index`, `watch` and `record` queue on a lock file next to the store. The
  lock is advisory and the kernel drops it when the holder exits, so a crash leaves no stale lock.
- A store from another schema, an unreadable or read-only store, a full disk or a port that will
  not bind is reported as one line and a non-zero exit, never a traceback.
- Ctrl-C and SIGTERM finish the writer step, release the lock and exit 0.
- `serve-ui` answers GET and HEAD only. It never writes a store.

## Verify it yourself

```sh
python3 -m pytest -q tests/test_operations_promise.py
phrour-repograph observe --dry-run            # the probe plan, nothing is probed
```

To audit by hand, search the source for `socket`, `urllib`, `httpx`, `requests` and `http.client`;
the hits are `socket` in `observe.py` (the opt-in probe dials out) and in `doctor.py` (one
loopback bind and close for the `--port` check; it never dials out).
