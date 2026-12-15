"""Private file modes for stores that hold sensitive data.

The graph and history stores describe code, infrastructure and known
vulnerabilities. They must not be readable by other local users. New files
get mode 0600 and new folders 0700 through the umask set in `main`; stores
made by older versions are tightened when they are opened.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

PRIVATE_UMASK = 0o077


def set_private_umask() -> None:
    os.umask(PRIVATE_UMASK)


def _tighten(path: Path, mode: int) -> None:
    try:
        st = path.stat()
    except OSError:
        return
    if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077 == 0:
        return
    try:
        path.chmod(stat.S_IMODE(st.st_mode) & ~0o077 | (mode & 0o700))
    except OSError:
        pass


def private_store(path: str | Path) -> Path:
    """Make the store folder if needed and remove group and other access.

    Only files this user owns are changed. On Windows this does nothing:
    access there follows the folder ACL.
    """
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        return path
    _tighten(path.parent, 0o700)
    for suffix in ("", "-wal", "-shm", "-journal"):
        _tighten(path.with_name(path.name + suffix), 0o600)
    if not path.exists():
        # Create the file 0600 now, so a library caller that never set the
        # umask does not get a 0644 store when sqlite creates it.
        try:
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        except OSError:
            pass
    return path
