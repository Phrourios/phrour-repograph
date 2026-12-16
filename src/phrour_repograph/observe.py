"""Observed state: opt-in TCP reachability of the hosts and ports the operator names.

This is the live layer beside the deterministic graph. It never writes `graph.db`: results go
to their own SQLite file (`observations.db` next to the graph by default), so `export`, `impact`
and `paths` give the same answer before and after a probe run.

Scope comes only from the operator config (`[observe]` in the trust config file), never from an
indexed repository. A probe opens one TCP connection and closes it. It sends no bytes and reads
no banner. A refused connection proves the host is up; a timeout proves nothing.

Address rules, checked on the resolved IP right before each connect:

1. The built-in deny list always wins: unspecified, multicast, broadcast, reserved, and the
   cloud metadata address 169.254.169.254.
2. The operator `deny` list wins next.
3. The address must sit inside an operator `allow` network. No allow list means no probes.

Config shape:

    [observe]
    allow = ["192.168.1.0/24", "100.64.0.0/10"]
    deny = ["192.168.1.184"]
    timeout = 1.0          # seconds per connect, 0.1 to 5
    workers = 16           # parallel connects, 1 to 64

    [[observe.target]]
    address = "192.168.1.25"           # IP or host name
    name = "node1"             # label for the map (optional)
    node = "service:repo:web"       # graph key it stands for (optional)
    ports = [22, 8006]              # optional when `node` exposes ports in the graph
"""

from __future__ import annotations

import errno
import ipaddress
import socket
import sqlite3
import time
from .private import private_store
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

OBSERVE_SCHEMA_VERSION = 1

BUILTIN_DENY = (
    "0.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "169.254.169.254/32",
    "::/128",
    "ff00::/8",
    "fd00:ec2::254/128",
)

STATES = ("open", "closed", "filtered", "error", "denied")

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    started TEXT NOT NULL,
    finished TEXT,
    targets INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS observations (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    target TEXT NOT NULL,
    name TEXT,
    node TEXT,
    address TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    state TEXT NOT NULL,
    latency_ms REAL,
    detail TEXT,
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS observations_run ON observations(run_id);
CREATE INDEX IF NOT EXISTS observations_target ON observations(target, port);
"""


class ObserveConfigError(ValueError):
    """The `[observe]` config is unusable. The message names the field."""


@dataclass(frozen=True)
class Target:
    address: str
    ports: tuple[int, ...]
    name: str | None = None
    node: str | None = None


@dataclass
class ObserveConfig:
    allow: list[ipaddress._BaseNetwork] = field(default_factory=list)
    deny: list[ipaddress._BaseNetwork] = field(default_factory=list)
    targets: list[Target] = field(default_factory=list)
    timeout: float = 1.0
    workers: int = 16


def _network(text: str, where: str) -> ipaddress._BaseNetwork:
    try:
        return ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError as exc:
        raise ObserveConfigError(f"[observe] {where}: not an IP network: {text!r}") from exc


def _port(value, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ObserveConfigError(f"[observe] {where}: port must be an integer 1-65535, got {value!r}")
    return value


def parse_config(data: dict | None) -> ObserveConfig:
    """Build an ObserveConfig from the parsed `[observe]` table (or None)."""
    config = ObserveConfig(deny=[ipaddress.ip_network(item) for item in BUILTIN_DENY])
    if not data:
        return config
    if not isinstance(data, dict):
        raise ObserveConfigError("[observe] must be a table")
    config.allow = [_network(item, "allow") for item in data.get("allow", [])]
    config.deny += [_network(item, "deny") for item in data.get("deny", [])]
    timeout = data.get("timeout", 1.0)
    if not isinstance(timeout, (int, float)) or not 0.1 <= float(timeout) <= 5.0:
        raise ObserveConfigError("[observe] timeout must be 0.1 to 5 seconds")
    config.timeout = float(timeout)
    workers = data.get("workers", 16)
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= 64:
        raise ObserveConfigError("[observe] workers must be an integer 1 to 64")
    config.workers = workers
    for index, raw in enumerate(data.get("target", [])):
        where = f"target[{index}]"
        if not isinstance(raw, dict) or not isinstance(raw.get("address"), str) or not raw["address"].strip():
            raise ObserveConfigError(f"[observe] {where}: address is required")
        ports = tuple(sorted({_port(item, where) for item in raw.get("ports", [])}))
        config.targets.append(
            Target(
                address=raw["address"].strip(),
                ports=ports,
                name=str(raw["name"]) if raw.get("name") else None,
                node=str(raw["node"]) if raw.get("node") else None,
            )
        )
    return config


def load_config(path: str | Path | None = None) -> ObserveConfig:
    """Read `[observe]` from `path`, or from the operator config file. Missing file: no probes."""
    import tomllib

    from phrour_repograph.trust import config_path

    target = Path(path).expanduser() if path else config_path()
    if not target.exists():
        if path:
            raise ObserveConfigError(f"no such config file: {target}")
        return parse_config(None)
    try:
        with target.open("rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ObserveConfigError(f"cannot read {target}: {exc}") from exc
    return parse_config(data.get("observe"))


def address_verdict(address: str, config: ObserveConfig) -> str | None:
    """Return None when `address` (an IP) may be probed, else the reason it may not."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return f"not an IP address: {address}"
    for network in config.deny:
        if ip.version == network.version and ip in network:
            return f"denied by {network}"
    if not config.allow:
        return "no [observe] allow list"
    for network in config.allow:
        if ip.version == network.version and ip in network:
            return None
    return "outside the allow list"


def graph_ports(graph, node_key: str) -> tuple[int, ...]:
    """TCP ports the graph says `node_key` exposes, sorted."""
    ports: set[int] = set()
    for item in graph.neighbors(node_key, "out", kinds=["exposes"]):
        node = item.get("node")
        if not node or node.get("kind") != "port":
            continue
        attrs = node.get("attrs") or {}
        if str(attrs.get("protocol", "tcp")).lower() == "tcp" and isinstance(attrs.get("number"), int):
            ports.add(attrs["number"])
    return tuple(sorted(ports))


def resolve_targets(config: ObserveConfig, graph=None) -> list[Target]:
    """Fill each target's ports from the graph when the config names a node but no ports."""
    resolved: list[Target] = []
    for target in config.targets:
        ports = target.ports
        if not ports and target.node and graph is not None:
            ports = graph_ports(graph, target.node)
        resolved.append(Target(target.address, ports, target.name, target.node))
    return sorted(resolved, key=lambda item: (item.address, item.name or ""))


def _resolve(address: str) -> str:
    try:
        ipaddress.ip_address(address)
        return address
    except ValueError:
        pass
    infos = socket.getaddrinfo(address, None, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"no address for {address}")
    return sorted({info[4][0] for info in infos})[0]


def probe(ip: str, port: int, timeout: float) -> tuple[str, float | None, str | None]:
    """One TCP connect, nothing sent. Returns (state, latency_ms, detail)."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    start = time.perf_counter()
    try:
        sock.connect((ip, port))
        return "open", round((time.perf_counter() - start) * 1000, 2), None
    except ConnectionRefusedError:
        return "closed", round((time.perf_counter() - start) * 1000, 2), "refused"
    except (TimeoutError, socket.timeout):
        return "filtered", None, "timeout"
    except OSError as exc:
        if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "filtered", None, "unreachable"
        return "error", None, exc.strerror or str(exc)
    finally:
        sock.close()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class ObservationStore:
    def __init__(self, path: str | Path, readonly: bool = False):
        self.path = Path(path)
        if readonly:
            if not self.path.exists():
                raise FileNotFoundError(f"no such observations file: {self.path}")
            private_store(self.path)
            self.conn = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
            self.conn.execute("PRAGMA query_only = ON")
        else:
            private_store(self.path)
            self.conn = sqlite3.connect(self.path)
            self.conn.executescript(SCHEMA)
            self.conn.execute("PRAGMA user_version = %d" % OBSERVE_SCHEMA_VERSION)
            self.conn.commit()
        self.conn.row_factory = sqlite3.Row

    def close(self) -> None:
        self.conn.close()

    def latest(self) -> dict:
        """The newest finished run and its rows, sorted by target and port."""
        run = self.conn.execute(
            "SELECT * FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if run is None:
            return {"run": None, "observations": []}
        rows = self.conn.execute(
            "SELECT target, name, node, address, port, protocol, state, latency_ms, detail, observed_at"
            " FROM observations WHERE run_id=? ORDER BY target, name, port",
            (run["id"],),
        ).fetchall()
        return {"run": dict(run), "observations": [dict(row) for row in rows]}

    def history(self, target: str, port: int, limit: int = 50) -> list[dict]:
        rows = self.conn.execute(
            "SELECT o.state, o.latency_ms, o.observed_at FROM observations o"
            " WHERE o.target=? AND o.port=? ORDER BY o.run_id DESC LIMIT ?",
            (target, port, limit),
        ).fetchall()
        return [dict(row) for row in rows]


DEFAULT_KEEP_RUNS = 200  # 37 targets every 5 minutes is ~250k rows a month; keep ~2 days of detail


def run(config: ObserveConfig, store: ObservationStore, graph=None, *, prober=probe,
        keep_runs: int = DEFAULT_KEEP_RUNS) -> dict:
    """Probe every allowed (target, port) once and record one run. Returns the run summary."""
    targets = resolve_targets(config, graph)
    started = _now()
    cur = store.conn.execute("INSERT INTO runs(started, targets) VALUES(?, ?)", (started, len(targets)))
    run_id = cur.lastrowid
    jobs: list[tuple[Target, str | None, int, str | None]] = []
    rows: list[tuple] = []
    for target in targets:
        try:
            ip = _resolve(target.address)
        except OSError as exc:
            ip, reason = None, f"resolve failed: {exc}"
        else:
            reason = address_verdict(ip, config)
        for port in target.ports or ():
            jobs.append((target, ip, port, reason))

    def work(job):
        target, ip, port, reason = job
        if reason is not None:
            state = "error" if ip is None else "denied"
            return target, ip or "", port, state, None, reason
        # Re-check on the exact address we are about to connect to.
        again = address_verdict(ip, config)
        if again is not None:
            return target, ip, port, "denied", None, again
        state, latency, detail = prober(ip, port, config.timeout)
        return target, ip, port, state, latency, detail

    with ThreadPoolExecutor(max_workers=config.workers) as pool:
        results = list(pool.map(work, jobs))
    stamp = _now()
    for target, ip, port, state, latency, detail in results:
        rows.append((run_id, target.address, target.name, target.node, ip, port, "tcp", state, latency, detail, stamp))
    with store.conn:
        store.conn.executemany(
            "INSERT INTO observations(run_id, target, name, node, address, port, protocol, state,"
            " latency_ms, detail, observed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        store.conn.execute("UPDATE runs SET finished=? WHERE id=?", (_now(), run_id))
        if keep_runs and keep_runs > 0:
            # Prune in the same transaction that finishes the run: the store never holds more
            # than `keep_runs` runs, and a crash cannot leave half a prune behind.
            store.conn.execute(
                "DELETE FROM observations WHERE run_id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)",
                (keep_runs,),
            )
            store.conn.execute(
                "DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)", (keep_runs,),
            )
    counts = {state: 0 for state in STATES}
    for row in rows:
        counts[row[7]] += 1
    return {"run_id": run_id, "started": started, "targets": len(targets), "probes": len(rows), "states": counts}


def _sort_key(text: str):
    try:
        ip = ipaddress.ip_address(text)
        return (0, ip.version, int(ip), text)
    except ValueError:
        return (1, 0, 0, text)


def host_status(observations: list[dict]) -> list[dict]:
    """Fold port rows into one row per (target, name): up when any port answered (open or refused).

    Two inventory names on one address stay two rows. Rows sort by numeric address, then name.
    """
    hosts: dict[tuple[str, str], dict] = {}
    for row in observations:
        ident = (row["target"], row.get("name") or "")
        entry = hosts.setdefault(
            ident,
            {"target": row["target"], "name": row.get("name"), "node": row.get("node"),
             "address": row.get("address"), "ports": [], "status": "unknown"},
        )
        entry["ports"].append({k: row[k] for k in ("port", "state", "latency_ms", "detail")})
    for entry in hosts.values():
        entry["ports"].sort(key=lambda port: port["port"])
        states = {port["state"] for port in entry["ports"]}
        if states & {"open", "closed"}:
            entry["status"] = "up"
        elif states == {"denied"}:
            entry["status"] = "denied"
        elif "filtered" in states:
            entry["status"] = "no-answer"
    return [hosts[key] for key in sorted(hosts, key=lambda k: (_sort_key(k[0]), k[1]))]
