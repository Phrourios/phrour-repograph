# Windows and macOS: tested notes

Checked on 2026-12-12 against 0.2.0, installed from a wheel into a clean venv, no admin rights
and no network:

- Windows 10.0.26300 (a Windows test host), Python 3.13.17, git 2.56.1, Git Bash.
- macOS 26.7.3, Intel x86_64 (macbook), CPython 3.13.18 from python-build-standalone,
  because the system Python is 3.9 and the package needs 3.11 or newer.

Index, record, watch (with its file lock), `serve-ui` (loopback bind, host check, GET only),
`import-observed` twice, and paths with spaces all passed on both systems.

## Store location

The default store sits in the per-user application folder:

| System | Default store |
| --- | --- |
| Linux | `~/.local/share/phrour-repograph/store/graph.db` |
| macOS | `~/Library/Application Support/phrour-repograph/store/graph.db` |
| Windows | `%LOCALAPPDATA%\phrour-repograph\store\graph.db` |

Pass `--db PATH` before the subcommand to use another file:
`phrour-repograph --db D:\g\graph.db watch C:\code\repo`.

## What differs

- **Windows `python3` is a Store alias.** In cmd and Git Bash it fails with the Microsoft Store
  message. Use `python`, or the full path to `python.exe` (3.11 or newer).
- **No Homebrew or admin is needed on macOS** to get a newer Python: extract a
  python-build-standalone build in `/tmp` or `~/tools`, then use its `python3`.
- **Symlinks inside a repository are skipped**, on every system, by design.
- **Absolute paths work in `--files`.** A path inside the repository is made repo-relative; so is
  a Windows path with backslashes. A path outside the repository is kept as given, so it reports
  no match instead of matching the wrong file.
- **`--repo NAME` sets the repository identity.** Later commands that address the repository by
  folder compute the default identity and will not find it; pass the same `--repo NAME` to them.
- **Ctrl-C in a background shell job does nothing** on macOS because the shell starts background
  jobs with SIGINT ignored. Use SIGTERM to stop `serve-ui` or `watch` started that way.
- **The lock file stays on disk at 0 bytes.** The kernel drops the lock when the process exits.

## Version 0.3.0

The 0.3.0 Windows fixes handle 8.3 short paths (`RUNNER~1` against `runneradmin`), which had made
review paths, ignore rules and the Python indexer fail. The fixes were measured on Windows 11 with
`TEMP` forced to the short form.

## Not verified

A real Apple Silicon Mac, Windows 11, PowerShell (only Git Bash was used), and a service manager
(start the tool at login with Task Scheduler or launchd, not with this page).