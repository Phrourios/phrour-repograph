"""Python third-party imports: which distribution an import name comes from.

An import statement names a module (`yaml`), not a distribution (`PyYAML`). The mapping is
proven only when a manifest in the repository declares a distribution with the same name;
everything else is inferred and labelled. See docs/exploitgraph-bridge.md for the tiers.

Standard library only: `tomllib` for TOML, `json` for Pipfile.lock, a line parser for
requirements files. Nothing here runs a package or opens the network.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

from .paths import relative_path

ECOSYSTEM = "PyPI"

# Import names whose distribution name differs. Short on purpose: a wrong entry is a wrong
# edge, a missing one falls back to the `identity` tier at a lower confidence.
IMPORT_TABLE = {
    "attr": "attrs",
    "bs4": "beautifulsoup4",
    "crypto": "pycryptodome",
    "cv2": "opencv-python",
    "dateutil": "python-dateutil",
    "dotenv": "python-dotenv",
    "fitz": "pymupdf",
    "git": "gitpython",
    "jose": "python-jose",
    "jwt": "pyjwt",
    "ldap": "python-ldap",
    "magic": "python-magic",
    "multipart": "python-multipart",
    "mysqldb": "mysqlclient",
    "nacl": "pynacl",
    "openssl": "pyopenssl",
    "pil": "pillow",
    "serial": "pyserial",
    "skimage": "scikit-image",
    "sklearn": "scikit-learn",
    "slugify": "python-slugify",
    "usb": "pyusb",
    "websocket": "websocket-client",
    "yaml": "pyyaml",
    "zmq": "pyzmq",
}

# Confidence tiers for the import-name to distribution mapping.
MAPPING_TIERS = {
    "declared": ("observed", 1.0),
    "table+declared": ("inferred", 0.9),
    "table": ("inferred", 0.7),
    "identity": ("inferred", 0.6),
}

_STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) | {"__future__", "__main__"}
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_PIN = re.compile(r"===?\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)")
_LOCKS = {"poetry.lock", "uv.lock", "pdm.lock"}


def normalize(name: str) -> str:
    """PEP 503 name: lower case, runs of `-`, `_` and `.` become one `-`."""
    return re.sub(r"[-_.]+", "-", name).lower()


def dependency_key(distribution: str, ecosystem: str = ECOSYSTEM) -> str:
    eco = ecosystem.lower()
    name = normalize(distribution) if eco == "pypi" else distribution.strip().lower()
    return f"dependency:{eco}:{name}"


def is_stdlib(top: str) -> bool:
    return top in _STDLIB


def _is_manifest(relative: str) -> bool:
    name = Path(relative).name
    if name == "pyproject.toml" or name in _LOCKS or name == "Pipfile.lock":
        return True
    return name.startswith("requirements") and name.endswith(".txt")


def _add(declared: dict, name: str, where: str, version: str | None) -> None:
    if not name:
        return
    entry = declared.setdefault(normalize(name), {"declared_in": [], "version": None})
    if where not in entry["declared_in"]:
        entry["declared_in"].append(where)
    if version and not entry["version"]:
        entry["version"] = version


def _requirement(declared: dict, line: str, where: str) -> None:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith("-") or "://" in line:
        return
    match = _REQ_NAME.match(line)
    if not match:
        return
    pin = _PIN.search(match.group(3).split(";", 1)[0])
    _add(declared, match.group(1), where, pin.group(1) if pin else None)


def _pyproject(declared: dict, scripts: dict, data: dict, where: str) -> None:
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    for spec in project.get("dependencies") or []:
        if isinstance(spec, str):
            _requirement(declared, spec, where)
    for group in (project.get("optional-dependencies") or {}).values():
        for spec in group if isinstance(group, list) else []:
            if isinstance(spec, str):
                _requirement(declared, spec, where)
    for name, target in (project.get("scripts") or {}).items():
        if isinstance(target, str) and ":" in target:
            scripts[target.split("[", 1)[0].strip()] = str(name)
    poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
    for table in ("dependencies", "dev-dependencies"):
        for name in (poetry.get(table) or {}):
            if isinstance(name, str) and name.lower() != "python":
                _add(declared, name, where, None)
    for name, target in (poetry.get("scripts") or {}).items():
        if isinstance(target, str) and ":" in target:
            scripts[target.strip()] = str(name)


def scan_manifests(root: Path, files: list[Path]) -> tuple[dict, dict, str]:
    """(declared, scripts, digest) for one repository.

    declared: normalized distribution -> {"declared_in": [relative paths], "version": pin}.
    scripts: "pkg.mod:func" -> console script name.
    digest: sha256 over the manifest paths and bytes, so a manifest change can re-index.
    A manifest that does not parse adds nothing; it never stops the index.
    """
    declared: dict[str, dict] = {}
    scripts: dict[str, str] = {}
    digest = hashlib.sha256()
    manifests: list[tuple[str, Path]] = []
    for path in files:
        relative = relative_path(path, root).as_posix()
        if _is_manifest(relative):
            manifests.append((relative, path))
    manifests.sort()
    for relative, path in manifests:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        digest.update(relative.encode() + b"\0" + hashlib.sha256(raw).digest())
        text = raw.decode("utf-8", errors="replace")
        name = Path(relative).name
        try:
            if name == "pyproject.toml":
                _pyproject(declared, scripts, tomllib.loads(text), relative)
            elif name in _LOCKS:
                for package in tomllib.loads(text).get("package") or []:
                    if isinstance(package, dict) and isinstance(package.get("name"), str):
                        version = package.get("version")
                        _add(declared, package["name"], relative, version if isinstance(version, str) else None)
            elif name == "Pipfile.lock":
                data = json.loads(text)
                for section in ("default", "develop"):
                    for dist, spec in (data.get(section) or {}).items():
                        version = spec.get("version") if isinstance(spec, dict) else None
                        pin = _PIN.search(version) if isinstance(version, str) else None
                        _add(declared, dist, relative, pin.group(1) if pin else None)
            else:
                for line in text.splitlines():
                    _requirement(declared, line, relative)
        except (tomllib.TOMLDecodeError, json.JSONDecodeError, AttributeError, TypeError, ValueError):
            continue
    for entry in declared.values():
        entry["declared_in"].sort()
    return declared, scripts, digest.hexdigest()


def resolve(import_name: str, declared: dict) -> dict:
    """Map a top-level import name to a distribution, with the tier that proves it."""
    top = import_name.split(".", 1)[0]
    lowered = top.lower()
    tabled = IMPORT_TABLE.get(lowered)
    own = normalize(top)
    if own in declared and not tabled:
        basis, dist = "declared", own
    elif tabled and normalize(tabled) in declared:
        basis, dist = "table+declared", normalize(tabled)
    elif own in declared:
        basis, dist = "declared", own
    elif tabled:
        basis, dist = "table", normalize(tabled)
    else:
        basis, dist = "identity", own
    provenance, confidence = MAPPING_TIERS[basis]
    entry = declared.get(dist) or {}
    return {
        "import": top,
        "distribution": dist,
        "basis": basis,
        "provenance": provenance,
        "confidence": confidence,
        "declared_in": list(entry.get("declared_in", [])),
        "version": entry.get("version"),
    }
