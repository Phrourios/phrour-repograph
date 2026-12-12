# Bridge fixture

A tiny Flask-style shop for the PhrourRepograph and ExploitGraph bridge
(`docs/exploitgraph-bridge.md`). The code is never run; the tests only index it.

- `shop/`: `app.py` has two routes. `GET /fetch` uses `requests`; `GET /health` calls a helper
  that uses `yaml`. `shop_sync.main` is a console script that uses `six`. `tests/check_app.py`
  imports `pytest`, so `pytest` is test-only.
- `sbom.cdx.json`, `osv.json`, `services.json`: inputs for `exploit-graph assess`. The advisory
  ids are `TEST-BRIDGE-*` and are not real advisories. `urllib3` is installed and not imported.
- `exploitgraph-assess.json`: `exploit-graph assess --json` output for these inputs, with the
  reach document of `shop/`. The end-to-end test runs ExploitGraph itself when it finds the
  source tree, and falls back to this file when it does not.
