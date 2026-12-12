"""Suite-wide isolation: no test reads the operator config of the machine that runs it.

The operator config (`$XDG_CONFIG_HOME/phrour-repograph/config.toml`) carries ignore rules, an
origin allowlist and `[observe]` targets. A developer's real file must not change a test result.
A test that needs a config sets `PHROUR_REPOGRAPH_CONFIG` or `XDG_CONFIG_HOME` itself.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_operator_config(tmp_path_factory, monkeypatch):
    monkeypatch.delenv("PHROUR_REPOGRAPH_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("xdg-empty")))
