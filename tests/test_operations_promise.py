"""The operations promise: local only, no telemetry, every egress declared.

The scan fails when a module grows an import that can send bytes off the machine, or a URL
with a host, unless the file is named here with a reason. See `docs/operations-promise.md`.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from phrour_repograph.ui.server import UsageError, check_bind

SRC = Path(__file__).resolve().parents[1] / "src" / "phrour_repograph"

# Imports that can open an outbound connection or send bytes to another host.
OUTBOUND = {
    "socket", "ssl", "http.client", "urllib.request", "urllib.error",
    "ftplib", "smtplib", "telnetlib", "xmlrpc.client",
    "requests", "httpx", "aiohttp", "websockets", "websocket", "pycurl", "paramiko",
}

# Exempt files, each import with the reason it is allowed.
ALLOWED = {
    "observe.py": {
        "socket": "the opt-in TCP reachability probe against the operator's [observe] targets",
    },
    "ui/server.py": {
        "http.server": "binds the loopback HTTP server; it answers, it never dials out",
    },
    "up.py": {
        "http.server": "runs the loopback HTTP server in-process",
        "webbrowser": "--open hands the loopback URL to the local desktop browser",
    },
    "doctor.py": {
        "socket": "one loopback bind and close for the --port check; it never dials out",
    },
}

URL_WITH_HOST = re.compile(r"https?://[A-Za-z0-9.\-]+")

# URL literals that name a host, with the reason. Nothing fetches them.
ALLOWED_URLS: dict[str, str] = {}


def _sources() -> list[Path]:
    return sorted(SRC.rglob("*.py"))


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_no_undeclared_network_imports():
    problems = []
    for path in _sources():
        used = _imports(ast.parse(path.read_text(encoding="utf-8")))
        allowed = ALLOWED.get(path.name, {})
        for name in sorted(used & OUTBOUND):
            if name not in allowed:
                problems.append(f"{path.name}: imports {name}")
    assert not problems, "undeclared network import: " + "; ".join(problems)


def test_no_undeclared_url_with_host():
    problems = []
    for path in _sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if URL_WITH_HOST.search(node.value) and path.name not in ALLOWED_URLS:
                    problems.append(f"{path.name}: {URL_WITH_HOST.search(node.value).group(0)}")
    assert not problems, "undeclared URL: " + "; ".join(problems)


def test_socket_users_are_declared():
    socket_users = {p.name for p in _sources() if "socket" in _imports(ast.parse(p.read_text(encoding="utf-8")))}
    assert socket_users == {"doctor.py", "observe.py"}


def test_check_bind_accepts_loopback_only():
    assert check_bind("127.0.0.1") == "127.0.0.1"
    assert check_bind("::1") == "::1"
    assert check_bind("localhost") == "127.0.0.1"
    for host in ("0.0.0.0", "10.0.0.5", "192.168.1.10", "example.com", "::"):
        with pytest.raises(UsageError):
            check_bind(host)
