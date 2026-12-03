"""One canonical dotted module name per file, shared by the walk and the Python indexer.

The name is what an import statement would say. A file under `src/` or `lib/` drops that first
part, so `src/pkg/mod.py` and `import pkg.mod` agree. Both the module map and the indexer call
this function, so a key can never differ between them.
"""

from __future__ import annotations

from pathlib import PurePosixPath

MODULE_ROOTS = {"src", "lib"}


def canonical_dotted(relative: str) -> str | None:
    """Return the dotted module name for a repo-relative path, or None when it is not Python."""
    path = PurePosixPath(relative)
    if path.suffix != ".py":
        return None
    parts = list(path.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if len(parts) > 1 and parts[0] in MODULE_ROOTS:
        parts = parts[1:]
    return ".".join(parts) if parts else None
