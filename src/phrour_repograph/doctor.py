"""`doctor`: one screen that answers why a store or the UI is not working.

Every check is read-only: the command creates nothing next to the store, runs no migration,
and makes no network call unless `--port` asks for a plain loopback bind and close.

Exit codes: 0 every check ok, 1 at least one warning, 2 at least one failure.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import socket
import sqlite3
import sys
from pathlib import Path

from .graph import (
    CURRENT_SCHEMA_VERSION,
    Graph,
    StoreVersionError,
    UncheckpointedStore,
    UntrustedDatabaseError,
)

MIN_PYTHON = (3, 11)
MIN_FREE_BYTES = 2 * 1024**3
SIDECARS = ("-wal", "-journal")


def _result(name: str, status: str, detail: str) -> dict:
    return {"name": name, "status": status, "detail": detail}


def _sidecar_sizes(db: Path) -> dict[str, int | None]:
    """Size of each sidecar next to `db`; None when the file does not exist."""
    sizes: dict[str, int | None] = {}
    for suffix in SIDECARS:
        try:
            sizes[suffix] = db.with_name(db.name + suffix).stat().st_size
        except OSError:
            sizes[suffix] = None
    return sizes


def _check_python() -> dict:
    version = sys.version_info
    text = f"{version.major}.{version.minor}.{version.micro}"
    if (version.major, version.minor) < MIN_PYTHON:
        return _result(
            "python", "fail", f"{text} is older than {MIN_PYTHON[0]}.{MIN_PYTHON[1]}"
        )
    return _result("python", "ok", text)


def _check_store(db: Path) -> dict:
    if not db.exists():
        return _result(
            "store", "fail", f"no store at {db}; create one with: phrour-repograph index ."
        )
    # immutable=1 keeps the folder untouched (no -shm/-wal created). Only safe when no
    # sidecar holds data, so fall back to the normal read-only open in that case.
    pending = any(size for size in _sidecar_sizes(db).values() if size)
    try:
        graph = Graph.open_readonly(db, immutable=True if not pending else None)
    except (StoreVersionError, UntrustedDatabaseError, UncheckpointedStore, sqlite3.Error, OSError) as exc:
        return _result("store", "fail", f"{type(exc).__name__}: {exc}")
    try:
        version = graph.conn.execute("PRAGMA user_version").fetchone()[0]
        nodes = graph.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
    except sqlite3.Error as exc:
        return _result("store", "fail", f"{type(exc).__name__}: {exc}")
    finally:
        graph.close()
    if version != CURRENT_SCHEMA_VERSION:
        return _result(
            "store",
            "warn",
            f"schema {version}, this tool writes {CURRENT_SCHEMA_VERSION}; rebuild with: "
            "phrour-repograph index .",
        )
    return _result("store", "ok", f"schema {version}, {nodes} node(s)")


def _check_sidecars(db: Path) -> dict:
    sizes = _sidecar_sizes(db)
    folder = db.parent
    writable = folder.is_dir() and os.access(folder, os.W_OK)
    parts = []
    pending: list[str] = []
    for suffix, size in sizes.items():
        if size is None:
            continue
        parts.append(f"{db.name}{suffix} {size} B")
        if size:
            pending.append(f"{db.name}{suffix}")
    parts.append("folder writable" if writable else "folder read-only")
    detail = ", ".join(parts)
    if pending and not writable:
        detail += (
            f"; a read-only folder cannot apply {', '.join(pending)}: copy {db.name} and "
            f"{' and '.join(pending)} into a writable folder and open the copy"
        )
        return _result("sidecars", "fail", detail)
    return _result("sidecars", "ok", detail)


def _lock_state(path: Path) -> tuple[bool | None, str]:
    """True when a live writer holds the lock, False when free, None when unreadable."""
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError as exc:
            return None, f"cannot open {path.name}: {exc}"
    try:
        if sys.platform == "win32":
            import msvcrt

            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                return True, "held by a live writer"
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            return False, "free"
        import fcntl

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True, "held by a live writer"
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False, "free"
    finally:
        os.close(fd)


def _check_lock(db: Path) -> dict:
    from .storelock import lock_path

    path = lock_path(db)
    if not path.exists():
        return _result("lock", "ok", "free (no lock file)")
    held, detail = _lock_state(path)
    if held is True:
        return _result("lock", "warn", f"{path.name} {detail}; wait for the writer to finish")
    if held is False:
        return _result("lock", "ok", f"{path.name} free")
    return _result("lock", "warn", detail)


def _check_disk(db: Path) -> dict:
    anchor = db.parent
    while not anchor.exists() and anchor.parent != anchor:
        anchor = anchor.parent
    try:
        usage = shutil.disk_usage(anchor)
    except OSError as exc:
        return _result("disk", "warn", f"cannot read free space for {anchor}: {exc}")
    text = f"{usage.free / 1024**3:.1f} GiB free on {anchor}"
    if usage.free < MIN_FREE_BYTES:
        return _result("disk", "warn", f"{text}; under 2 GiB")
    return _result("disk", "ok", text)


def _check_observe() -> dict:
    from .observe import ObserveConfigError, load_config
    from .trust import config_path

    target = config_path()
    if not target.exists():
        return _result("observe", "ok", "observe off (no config file)")
    try:
        config = load_config()
    except ObserveConfigError as exc:
        return _result("observe", "warn", f"invalid config {target}: {exc}")
    return _result("observe", "ok", f"{target} parses, {len(config.targets)} target(s)")


def _check_port(port: int) -> dict:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError as exc:
            return _result(
                "port", "warn", f"127.0.0.1:{port} not free: {exc.strerror or exc}"
            )
        return _result("port", "ok", f"127.0.0.1:{port} free")
    finally:
        probe.close()


def _check_extras() -> dict:
    if importlib.util.find_spec("fastembed") is not None:
        return _result("extras", "ok", "fastembed installed")
    return _result("extras", "ok", "fastembed not installed (optional, [vectors])")


def run(db: str | Path, port: int | None = None) -> dict:
    """Run every check in order and return the report `{ok, exit_code, checks}`."""
    path = Path(db)
    checks = [
        _check_python(),
        _check_store(path),
        _check_sidecars(path),
        _check_lock(path),
        _check_disk(path),
        _check_observe(),
    ]
    if port is not None:
        checks.append(_check_port(port))
    checks.append(_check_extras())
    failed = any(check["status"] == "fail" for check in checks)
    warned = any(check["status"] == "warn" for check in checks)
    exit_code = 2 if failed else 1 if warned else 0
    return {"ok": exit_code == 0, "exit_code": exit_code, "checks": checks}
