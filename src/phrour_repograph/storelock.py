"""One writer per graph store: an advisory lock file next to the database.

SQLite already serialises single transactions. An index run is many transactions (one per
file, then the repository-wide passes), so two writers could interleave and a reader could
see one run's files with the other run's derived edges. `index` and every `watch` batch hold
this lock for the whole run. A second writer waits and retries; it never breaks the lock.
The lock is advisory and the kernel drops it when the holder exits, so a killed writer
leaves no stale lock behind.
"""

from __future__ import annotations

import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path


class LockTimeout(RuntimeError):
    pass


def lock_path(db: str | Path) -> Path:
    db = Path(db)
    return db.with_name(db.name + ".lock")


def _try_lock(fd: int) -> bool:
    if sys.platform == "win32":
        import msvcrt

        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _unlock(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def writer_lock(db: str | Path, *, timeout: float | None = None, poll: float = 0.1, on_wait=None, stop=None):
    """Hold the store's writer lock. Waits while another writer holds it.

    `timeout` None waits for ever; `on_wait()` is called once when the first try fails;
    `stop()` returning True ends the wait with LockTimeout (a watch that was told to exit).
    """
    path = lock_path(db)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        started = time.monotonic()
        told = False
        while not _try_lock(fd):
            if not told and on_wait is not None:
                on_wait()
                told = True
            if stop is not None and stop():
                raise LockTimeout(f"stopped while waiting for {path}")
            if timeout is not None and time.monotonic() - started >= timeout:
                raise LockTimeout(f"another writer holds {path}")
            time.sleep(poll)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)
