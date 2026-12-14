"""`up`: from install to a live UI in one foreground process.

One run picks a store, indexes the paths, records a history baseline, then starts three
threads in this process: a watcher per path group, a record loop, and the read-only web view.
Embed and observe join only when they can work (the vectors extra, `[observe]` targets).
A stop (Ctrl-C, SIGTERM or the caller's event) ends every thread; each writer step finishes
its transaction first, so the writer lock is free when `run` returns.
"""

from __future__ import annotations

import errno
import importlib.util
import ipaddress
import os
import shlex
import shutil
import signal
import sqlite3
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path

from .graph import Graph, StoreVersionError, UntrustedDatabaseError
from .index import SKIP_DIRS, index_repository
from .storelock import LockTimeout, writer_lock
from .trust import TrustConfig
from .watch import DEFAULT_DEBOUNCE, DEFAULT_INTERVAL, Watcher, _Stop

APP = "phrour-repograph"
DEFAULT_PORT = 8765
PORT_TRIES = 20
DEFAULT_RECORD_EVERY = 60.0
DEFAULT_OBSERVE_EVERY = 300.0
MIN_OBSERVE_EVERY = 30.0  # observe probes other hosts: never every few seconds by mistake
DECLARED_FILE = "declared-inventory.json"  # beside graph.db; Photophore reads it (bridge 1b)


def default_store(env: dict | None = None, platform: str | None = None) -> Path:
    """The per-user graph.db: XDG data dir on Linux, the usual app data dir elsewhere."""
    env = os.environ if env is None else env
    platform = sys.platform if platform is None else platform
    home = Path(env.get("HOME") or Path.home())
    if platform == "win32":
        base = Path(env.get("LOCALAPPDATA") or home / "AppData" / "Local")
    elif platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(env.get("XDG_DATA_HOME") or home / ".local" / "share")
    return base / APP / "store" / "graph.db"


def is_workspace(path: Path) -> bool:
    """True for a folder that is not a git repository itself but holds child repositories."""
    if (path / ".git").exists():
        return False
    try:
        return any(
            child.is_dir() and (child / ".git").exists() and child.name not in SKIP_DIRS
            for child in path.iterdir()
        )
    except OSError:
        return False


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def bind_free_port(make_server, port: int, tries: int = PORT_TRIES):
    """Call make_server(port) on `port`, then the next ports, until one binds."""
    last: OSError | None = None
    for candidate in range(port, port + tries) if port else [0]:
        try:
            return make_server(candidate)
        except OSError as exc:
            if exc.errno not in (errno.EADDRINUSE, errno.EACCES, getattr(errno, "WSAEADDRINUSE", -1)):
                raise
            last = exc
    raise OSError(errno.EADDRINUSE, f"no free port in {port} to {port + tries - 1}") from last


@dataclass
class UpOptions:
    db: Path
    paths: list[Path]
    trust: TrustConfig = field(default_factory=TrustConfig)
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    allow_hosts: list[str] = field(default_factory=list)
    record_every: float = DEFAULT_RECORD_EVERY
    observe_every: float = DEFAULT_OBSERVE_EVERY
    interval: float = DEFAULT_INTERVAL
    debounce: float = DEFAULT_DEBOUNCE
    open_browser: bool = False
    once: bool = False


class _ThreadWatcher(Watcher):
    """A watcher that sleeps on an event, so a stop from another thread ends it at once."""

    def __init__(self, *args, stop: threading.Event, say, **kwargs):
        super().__init__(*args, out=_Null(), **kwargs)
        self._event = stop
        self._say = say

    def _sleep(self, seconds: float) -> None:
        if self._event.wait(seconds) or self.stopping:
            raise _Stop()

    def batch(self, target, only):
        record = super().batch(target, only)
        if record and (record["nodes_added"] or record["nodes_removed"] or record["files_removed"]
                       or record["event"] == "change"):
            self._say(
                f"watch: {record['repo']}: {record['files']} file(s), +{record['nodes_added']}"
                f" -{record['nodes_removed']} nodes ({record['ms']} ms)"
            )
        return record


class _Null:
    def write(self, _text: str) -> int:
        return 0

    def flush(self) -> None:
        pass


class Up:
    def __init__(self, options: UpOptions, *, out=None, err=None):
        self.o = options
        self.out = out or sys.stdout
        self.err = err or sys.stderr
        self.stop = threading.Event()
        self.url: str | None = None
        self.server = None
        self.ready = threading.Event()
        self._threads: list[threading.Thread] = []
        self._watchers: list[_ThreadWatcher] = []
        self._observe = None

    # -- output ----------------------------------------------------------------------------

    def say(self, text: str) -> None:
        print(f"up: {text}", file=self.err, flush=True)

    # -- steps 1 to 3 ----------------------------------------------------------------------

    def groups(self) -> tuple[list[Path], list[Path]]:
        """(plain repositories, workspaces) from the paths."""
        plain, spaces = [], []
        for path in self.o.paths:
            (spaces if is_workspace(path) else plain).append(path)
        return plain, spaces

    def _trees(self) -> list[tuple[Path, bool]]:
        """(root, trust_origin) in the order `index` and `index --workspace` use."""
        plain, spaces = self.groups()
        trees = [(path, True) for path in plain]
        for root in spaces:
            for child in sorted(root.iterdir()):
                if child.is_dir() and (child / ".git").exists() and child.name not in SKIP_DIRS:
                    trees.append((child, False))
        return trees

    def index(self) -> int:
        trees = self._trees()
        if not trees:
            self.say("nothing to index")
            return 1

        def waiting() -> None:
            self.say(f"another writer holds {self.o.db}; waiting")

        with writer_lock(self.o.db, on_wait=waiting):
            graph = Graph(self.o.db)
            try:
                for number, (root, trust_origin) in enumerate(trees, 1):
                    self.say(f"[{number}/{len(trees)}] indexing {root}")
                    started = time.perf_counter()
                    summary = index_repository(graph, root, trust_origin=trust_origin, trust=self.o.trust)
                    self.say(
                        f"[{number}/{len(trees)}] {summary.repo}: {summary.indexed} of {summary.files} files"
                        f" indexed, {summary.nodes} nodes, {summary.edges} edges"
                        f" ({time.perf_counter() - started:.1f} s)"
                    )
                    if summary.failed:
                        self.say(f"warning: {summary.failed} file(s) failed to parse; run index --verbose for the list")
                    if summary.warning:
                        self.say(f"warning: {summary.warning}")
            finally:
                graph.close()
        return 0

    def record(self) -> dict | None:
        from .history import HistoryStore, record

        try:
            with writer_lock(self.o.db, stop=self.stop.is_set):
                store = HistoryStore(self.o.db.parent / "history.db")
                try:
                    return record(self.o.db, store, observations=self.o.db.parent / "observations.db")
                finally:
                    store.close()
        except LockTimeout:
            return None

    def write_declared(self) -> bool:
        """Write the declared inventory beside the store; True when the file changed.

        Photophore reads this file instead of opening `graph.db` (photophore-bridge.md, 1b). The
        bytes are deterministic, so the file is rewritten only when its content changes, and the
        write is atomic: a reader never sees half a document.
        """
        from .declared import build_declared, declared_text

        target = self.o.db.parent / DECLARED_FILE
        try:
            graph = Graph.open_readonly(self.o.db)
            try:
                text = declared_text(build_declared(graph))
            finally:
                graph.close()
            data = text.encode("utf-8")
            if target.is_file() and target.read_bytes() == data:
                return False
            tmp = target.with_name(target.name + ".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)
        except (sqlite3.Error, OSError) as exc:
            # The graph and the UI still work without the file; say so and go on.
            self.say(f"declared inventory not written: {exc}")
            return False
        return True

    def baseline(self) -> None:
        summary = self.record()
        if self.write_declared():
            self.say(f"declared inventory: {self.o.db.parent / DECLARED_FILE}")
        if summary is None:
            return
        if summary["baseline"]:
            self.say(f"history baseline: {summary['facts']} fact(s) ({summary['ms']} ms)")
        else:
            self.say(f"history: {summary['changes']} change(s), {summary['events']} event(s) since the last record")

    # -- step 4 and 5: the live part --------------------------------------------------------

    def _make_server(self):
        from http.server import ThreadingHTTPServer

        from .ui.server import App, check_bind, make_handler

        host = self.o.host
        if is_loopback(host):
            bind = check_bind(host)
        else:
            bind = host
            self.say(f"warning: binding {host}, which is not loopback; anyone who can reach it can read the graph")
        Graph.open_readonly(self.o.db).close()
        app = App(self.o.db)
        allowed = {"localhost", "127.0.0.1", "[::1]"}
        allowed |= {h.strip().lower() for h in self.o.allow_hosts if h.strip()}
        if not is_loopback(host):
            allowed.add(host.lower() if ":" not in host else f"[{host.lower()}]")

        def make(port: int):
            server = ThreadingHTTPServer((bind, port), make_handler(app, allowed))
            server.daemon_threads = True
            return server

        return bind_free_port(make, self.o.port)

    def _spawn(self, name: str, target) -> None:
        thread = threading.Thread(target=self._guard, args=(name, target), name=f"up-{name}", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _guard(self, name: str, target) -> None:
        try:
            target()
        except Exception as exc:  # one thread failing must not leave the others running blind
            self.say(f"{name} stopped: {exc}")
            self.stop.set()

    def _record_loop(self) -> None:
        last_observe = None
        while not self.stop.wait(self.o.record_every):
            due = last_observe is None or time.monotonic() - last_observe >= self.o.observe_every
            if self._observe is not None and due:
                last_observe = time.monotonic()
                self._run_observe()
            summary = self.record()
            if summary and summary.get("snapshot"):
                self.say(f"record: {summary['changes']} change(s), {summary['events']} event(s)")
            if self.write_declared():
                self.say("declared inventory updated")

    def _run_observe(self) -> None:
        from . import observe

        graph = Graph.open_readonly(self.o.db)
        store = observe.ObservationStore(self.o.db.parent / "observations.db")
        try:
            summary = observe.run(self._observe, store, graph)
        finally:
            store.close()
            graph.close()
        self.say(f"observe: {summary['probes']} probe(s) over {summary['targets']} target(s)")

    def _photophore_inventory(self) -> bool:
        """True when the store holds hosts that Photophore's inventory imported."""
        if not self.o.db.exists():
            return False
        from .photophore_bridge import has_observed_inventory

        graph = Graph.open_readonly(self.o.db)
        try:
            return has_observed_inventory(graph.conn)
        finally:
            graph.close()

    def _plan_observe(self) -> None:
        from . import observe

        if self._photophore_inventory():
            # Photophore scans the network. Probing the same hosts again would add load and a
            # second, weaker answer, so the hub owns the network while its inventory is here.
            self.say("observe off: Photophore inventory present")
            return
        try:
            config = observe.load_config()
        except observe.ObserveConfigError as exc:
            self.say(f"observe off: {exc}")
            return
        if not config.targets:
            self.say("observe off: no [observe] targets in the operator config")
            return
        self._observe = config
        self.say(f"observe on: {len(config.targets)} target(s), every {self.o.observe_every:g} s")

    def _embed(self) -> None:
        from .vectors import VectorStore, backend

        graph = Graph.open_readonly(self.o.db)
        try:
            impl = backend("fastembed")
            store = VectorStore(self.o.db.parent / "vectors.db")
            try:
                summary = store.build(graph, impl)
            finally:
                store.close()
        finally:
            graph.close()
        self.say(f"embed: {summary['embedded']} embedded, {summary['nodes']} node(s) indexed")

    def _start_watchers(self) -> None:
        plain, spaces = self.groups()
        for paths, workspace in ((plain, False), (spaces, True)):
            if not paths:
                continue
            watcher = _ThreadWatcher(
                str(self.o.db), paths, trust=self.o.trust, workspace=workspace,
                interval=self.o.interval, debounce=self.o.debounce, err=self.err,
                stop=self.stop, say=self.say,
            )
            self._watchers.append(watcher)
            self._spawn("watch", watcher.run)

    def serve(self) -> None:
        self.server = self._make_server()
        host, port = self.server.server_address[:2]
        shown = f"[{host}]" if ":" in host else host
        self.url = f"http://{shown}:{port}/"
        self._spawn("serve-ui", self.server.serve_forever)
        print(f"UI: {self.url}", file=self.out, flush=True)
        if self.o.port and port != self.o.port:
            self.say(f"port {self.o.port} is taken; using {port}")

    def live(self) -> None:
        self.serve()
        self._start_watchers()
        self._plan_observe()
        self._spawn("record", self._record_loop)
        if importlib.util.find_spec("fastembed") is not None:
            self.say("embed on: building the semantic index in the background")
            self._spawn("embed", self._embed)
        else:
            self.say("embed off: the vectors extra is not installed (pip install 'phrour-repograph[vectors]')")
        if self.o.open_browser:
            webbrowser.open(self.url)
        self.say("running; press Ctrl-C to stop")
        self.ready.set()

    # -- the whole run ---------------------------------------------------------------------

    def run(self) -> int:
        for path in self.o.paths:
            if not path.is_dir():
                print(f"{APP}: not a directory: {path}", file=self.err)
                return 2
        try:
            self.o.db.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"{APP}: cannot create the store folder {self.o.db.parent}: {exc}", file=self.err)
            return 2
        print(f"store: {self.o.db}", file=self.out, flush=True)
        try:
            return self._run()
        except (StoreVersionError, UntrustedDatabaseError, sqlite3.Error, OSError) as exc:
            # A store from another schema, a read-only or corrupt file, a full disk, or a port
            # that will not bind: say so once and exit non-zero, never a traceback.
            print(f"{APP}: {exc}", file=self.err)
            return 2
        finally:
            self.shutdown()

    def _run(self) -> int:
        code = self.index()
        if code or self.stop.is_set():
            return code
        self.baseline()
        if self.o.once or self.stop.is_set():
            return 0
        self.live()
        while not self.stop.wait(0.5):
            pass
        return 0

    def shutdown(self) -> None:
        self.stop.set()
        for watcher in self._watchers:
            watcher.stopping = True
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        for thread in self._threads:
            thread.join(timeout=30)
        self.ready.set()
        if self.url:
            self.say("stopped")


def run_up(options: UpOptions, *, stop: threading.Event | None = None, on_start=None) -> int:
    """Run in the foreground. SIGINT and SIGTERM stop it when called on the main thread."""
    up = Up(options)
    if stop is not None:
        up.stop = stop
    if on_start is not None:
        on_start(up)

    def handler(_signum, _frame) -> None:
        up.stop.set()

    previous = {}
    for name in ("SIGINT", "SIGTERM"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            previous[signum] = signal.signal(signum, handler)
        except ValueError:  # not the main thread: the caller owns signals and sets `stop`
            pass
    try:
        return up.run()
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)


def _systemd_quote(word: str) -> str:
    return shlex.quote(word).replace("%", "%%")


def service_unit(argv: list[str]) -> str:
    """A systemd user unit that runs `up` with `argv` (the up arguments, no --print-service)."""
    exe = shutil.which(APP)
    if exe:
        command = [exe]
    else:
        command = [sys.executable, "-c", "import sys; from phrour_repograph.cli import main; sys.exit(main())"]
    exec_start = " ".join(_systemd_quote(word) for word in command + argv)
    return "\n".join([
        "# PhrourRepograph: index, watch, record and serve the UI (from `phrour-repograph up --print-service`).",
        "# Install: save as ~/.config/systemd/user/phrour-repograph-up.service, then run",
        "#   systemctl --user daemon-reload && systemctl --user enable --now phrour-repograph-up",
        "[Unit]",
        "Description=PhrourRepograph up (index, watch, record, serve-ui)",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        f"ExecStart={exec_start}",
        "KillSignal=SIGINT",
        "Restart=on-failure",
        "RestartSec=10",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ])
