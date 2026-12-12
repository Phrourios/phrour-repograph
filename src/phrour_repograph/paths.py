"""Repository-relative names, the same on every platform.

The graph keys files by a path relative to the tree root, with "/" separators. Windows can
name one directory two ways in the same process: the 8.3 short name (`RUNNER~1`) and the
long name (`runneradmin`). `Path.relative_to` compares text, so a path from a walk that
started under one name is not seen as inside a root that was resolved under the other.
`relative_path` keeps the fast text comparison and falls back to resolving both, then to a
case-insensitive relpath, before it gives up.
"""

from __future__ import annotations

import os
from pathlib import Path


def relative_path(path: str | Path, root: str | Path) -> Path:
    """`path` relative to `root`, or ValueError when it is outside.

    The return value uses the caller's platform separators; call `as_posix()` for the graph
    form.
    """
    inner = Path(path)
    outer = Path(root)
    try:
        return inner.relative_to(outer)
    except ValueError:
        pass
    try:
        return inner.resolve().relative_to(outer.resolve())
    except (ValueError, OSError):
        pass
    rel = os.path.relpath(os.path.normcase(str(inner)), os.path.normcase(str(outer)))
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        raise ValueError(f"{str(inner)!r} is not in the subpath of {str(outer)!r}")
    return Path(rel)
