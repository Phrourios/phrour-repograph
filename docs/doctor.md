# doctor: why is my store or UI not working

`phrour-repograph doctor` runs 8 checks in one screen and tells you which one fails. It never
writes to the store, never migrates it, and makes no network call, except one loopback bind when
you pass `--port`.

```
phrour-repograph doctor [--db PATH] [--port 8765] [--json]
```

`--db` may come before or after the command. The default is `.phrour-repograph/graph.db`.
`--port` adds a check for the UI port. `--json` prints the full report as JSON.

## Output

One line per check, with the status first:

```
ok   python   3.12.3
ok   store    schema 3, 148 node(s)
ok   sidecars folder writable
ok   lock     free (no lock file)
ok   disk     41.2 GiB free on /home/me/repo
ok   observe  observe off (no config file)
ok   extras   fastembed installed
```

The JSON form is `{"ok": bool, "exit_code": int, "checks": [{"name", "status", "detail"}]}`.
The keys sort, and the output holds no timestamp, so two runs with the same state print the
same bytes.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every check is ok. |
| 1 | At least one warning, no failure. |
| 2 | At least one failure. |

## Checks, in order

1. `python`: the interpreter is 3.11 or newer.
2. `store`: the file exists and `Graph.open_readonly` opens it. Reports the schema version.
   A missing file, a store from another tool version, a failing sidecar, a foreign object
   or an SQLite error is a failure, with the exception text.
3. `sidecars`: the size of `graph.db-wal` and `graph.db-journal`, and whether the folder is
   writable.
4. `lock`: the real `graph.db.lock` file. A live writer holds it, or it is free. doctor never
   creates the file.
5. `disk`: free space on the store's filesystem. Under 2 GiB is a warning.
6. `observe`: the operator config is present and parses, or absent (observe off). An invalid
   config is a warning with the parser's message.
7. `port`, only with `--port`: `127.0.0.1:PORT` binds and closes. A port in use is a warning.
8. `extras`: whether `fastembed` is installed. It is optional.

## Remedy for each failure

| Check | Failure | What to do |
| --- | --- | --- |
| `python` | Older than 3.11 | Install Python 3.11 or newer and rerun. |
| `store` | Missing file | Run `phrour-repograph index .` in the repository root. |
| `store` | `StoreVersionError` | The store came from another tool version. It is disposable: delete it and run `phrour-repograph index .`. |
| `store` | `UntrustedDatabaseError` | The file holds objects outside the schema (a trigger, view or unknown table). Do not open it. Rebuild from source. |
| `store` | `UncheckpointedStore` | The folder is read-only and a `-wal` or `-journal` holds data. Copy the store and that sidecar into a writable folder, then open the copy. |
| `store` | `sqlite3` error | The file is not a SQLite database or is damaged. Rebuild it. |
| `sidecars` | Sidecar with bytes in a read-only folder | Copy the store and the sidecar into a writable folder and open the copy. |
| `disk` | Under 2 GiB free | Free space or move the store to another filesystem. |
| `observe` | Config parse error | Fix the keys the message names in the config file, or remove `[observe]` to turn probes off. |

A held `lock` is a warning, not a failure: an index or watch run is writing the store. Wait for
it to finish and run doctor again. A busy `port` is a warning too: another process serves
`127.0.0.1:PORT`.

The store check opens with `immutable=1` when no sidecar holds data, so the folder keeps its
file list and mtimes. When a sidecar does hold data, doctor opens the store normally because the
data has to be read; that open can create `-shm`, but no data is written.
