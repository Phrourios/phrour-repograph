"""PhrourRepograph: a cybersecurity-native code and infrastructure graph.

The version has one source per situation, so it cannot drift again (0.1.1 and
0.1.2 shipped with a stale hardcoded string): a source checkout answers from
``pyproject.toml`` beside ``src/`` - this covers development and ``pip install
-e .``, and never hides behind an older installed distribution; an installed
wheel or sdist install carries no ``pyproject.toml``, so it answers from its
packaging metadata.
"""

__all__ = ["__version__"]


def _resolve() -> str:
    try:
        import tomllib
        from pathlib import Path as _Path

        pyproject = _Path(__file__).resolve().parents[2] / "pyproject.toml"
        if pyproject.is_file():
            return tomllib.loads(pyproject.read_text())["project"]["version"]
    except Exception:  # noqa: BLE001 - not a tree we can read; fall through
        pass
    try:
        from importlib.metadata import version as _dist_version

        return _dist_version("phrour-repograph")
    except Exception:  # noqa: BLE001 - no tree, no metadata: say so honestly
        return "0+unknown"


__version__ = _resolve()
