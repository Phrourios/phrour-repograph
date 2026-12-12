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
    # Compare each part case-insensitively for the prefix, then return the original parts:
    # os.path.relpath(normcase(...)) would lowercase the names on Windows and corrupt graph keys.
    inner_parts = Path(str(inner)).parts
    outer_parts = Path(str(outer)).parts
    norm_inner = [os.path.normcase(part) for part in inner_parts]
    norm_outer = [os.path.normcase(part) for part in outer_parts]
    if len(norm_inner) > len(norm_outer) and norm_inner[: len(norm_outer)] == norm_outer:
        return Path(*inner_parts[len(norm_outer):])
    raise ValueError(f"{str(inner)!r} is not in the subpath of {str(outer)!r}")
