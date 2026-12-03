"""Web framework route registration: FastAPI, Flask, stdlib `http.server`.

Patterns only, no imports needed to parse (plan-0.2 M4): a decorator whose shape
names a route produces an `endpoint` node even when the framework import is absent.
A confirmed constructor (`app = FastAPI(...)`, `app = Flask(...)`, `router = APIRouter(...)`,
`bp = Blueprint(...)`) makes the link observed, recipe `WEB-RT-1`, confidence 1.0; a
shape-only match is inferred at 0.9, recipe `WEB-RT-2`, `framework: "unknown"`. A
`BaseHTTPRequestHandler` subclass with `do_GET` and friends is recipe `WEB-STD-1` at 0.9:
the method is literal, the fact that it faces a network is inferred.

Which service exposes the endpoints is deliberately not decided here: services come from
compose and Kubernetes, so `index.py` links them in one repo-wide pass (`WEB-SVC-1`) and
refuses when a repo names more than one service.
"""

from __future__ import annotations

import ast

from ..model import Edge, Node

# Constructor names that fix the framework. Matched by name, not by import: every real
# app constructs one of these, and chasing the import adds nothing the shape does not give.
_CONSTRUCTORS = {"FastAPI": "fastapi", "APIRouter": "fastapi", "Flask": "flask", "Blueprint": "flask"}
_METHOD_DECORATORS = {"get", "post", "put", "delete", "patch", "head", "options", "trace"}
_DO_METHODS = {
    "do_GET": "GET",
    "do_POST": "POST",
    "do_PUT": "PUT",
    "do_DELETE": "DELETE",
    "do_PATCH": "PATCH",
    "do_HEAD": "HEAD",
    "do_OPTIONS": "OPTIONS",
}
_MIDDLEWARE_DECORATORS = {"middleware", "before_request", "after_request", "errorhandler", "context_processor"}
_MIDDLEWARE_CALLS = {"add_middleware", "use", "before_request", "after_request"}


def endpoint_key(repo: str, method: str, path: str) -> str:
    return f"endpoint:{repo}:{method} {path}"


def middleware_key(repo: str, relative: str, name: str) -> str:
    return f"middleware:{repo}:{relative}#{name}"


def _constant_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def app_objects(tree: ast.Module) -> dict[str, str]:
    """Module-level names bound to a known web constructor: `app = FastAPI()` -> fastapi.

    One level into `try`, `if` and `match`-less fallback bodies: an app constructed
    behind a defensive import still serves routes.
    """
    apps: dict[str, str] = {}

    def take(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                for handler in stmt.handlers:
                    take(handler.body)
                take(stmt.body)
            elif isinstance(stmt, ast.If):
                take(stmt.body)
                take(stmt.orelse)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                value = stmt.value
                if value is None:
                    continue
                names: list[str] = []
                if isinstance(stmt, ast.Assign):
                    names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.simple:
                    names = [stmt.target.id]
                if (
                    names
                    and isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Name)
                    and value.func.id in _CONSTRUCTORS
                ):
                    for name in names:
                        apps[name] = _CONSTRUCTORS[value.func.id]

    take(list(tree.body))
    return apps


class WebFacts:
    """Endpoints and middleware found in one module."""

    def __init__(self) -> None:
        self.nodes: list[Node] = []
        self.edges: list[Edge] = []
        self.endpoint_keys: list[str] = []
        self.middleware_keys: list[str] = []


def scan_module(
    tree: ast.Module,
    repo: str,
    relative: str,
    apps: dict[str, str],
    symbol_of: dict[str, str],
) -> WebFacts:
    """Routes and middleware of one module. `symbol_of` maps a qualname to its symbol key."""
    facts = WebFacts()
    file_key = f"file:{repo}:{relative}"
    made_endpoints: set[str] = set()
    made_middleware: set[str] = set()

    def make_endpoint(method: str, path: str | None, framework: str, line: int | None, recipe: str, provenance: str, confidence: float, key_label: str | None = None) -> str:
        shown = path if path is not None else "*"
        key = endpoint_key(repo, method, key_label if key_label is not None else shown)
        if key not in made_endpoints:
            made_endpoints.add(key)
            facts.nodes.append(
                Node(
                    kind="endpoint",
                    key=key,
                    name=f"{method} {shown}",
                    repo=repo,
                    path=relative,
                    line=line,
                    attrs={"method": method, "path": path, "framework": framework, "recipe": recipe},
                )
            )
            facts.edges.append(
                Edge(
                    src=file_key,
                    dst=key,
                    kind="defines",
                    provenance=provenance,
                    confidence=confidence,
                    path=relative,
                    line=line,
                    attrs={"recipe": recipe},
                )
            )
            facts.endpoint_keys.append(key)
        return key

    def make_middleware(name: str, line: int | None, framework: str) -> str:
        key = middleware_key(repo, relative, name)
        if key not in made_middleware:
            made_middleware.add(key)
            facts.nodes.append(
                Node(
                    kind="middleware",
                    key=key,
                    name=name,
                    repo=repo,
                    path=relative,
                    line=line,
                    attrs={"framework": framework, "recipe": "WEB-MW-1"},
                )
            )
            facts.edges.append(
                Edge(src=file_key, dst=key, kind="defines", path=relative, line=line)
            )
            facts.middleware_keys.append(key)
        return key

    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            _scan_handler_class(stmt, facts, repo, relative, file_key, symbol_of, make_endpoint)
            continue
        if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in stmt.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            func = decorator.func
            if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)):
                continue
            var = func.value.id
            attr = func.attr
            framework = apps.get(var)
            if attr in _MIDDLEWARE_DECORATORS:
                make_middleware(f"{var}.{attr}:{stmt.name}", getattr(stmt, "lineno", None), framework or "unknown")
                continue
            if attr != "route" and attr not in _METHOD_DECORATORS:
                continue
            path = _constant_str(decorator.args[0]) if decorator.args else None
            if path is None:
                continue  # a computed path is not a fact we can name
            recipe = "WEB-RT-1" if framework else "WEB-RT-2"
            provenance = "observed" if framework else "inferred"
            confidence = 1.0 if framework else 0.9
            handler = symbol_of.get(stmt.name)
            line = getattr(stmt, "lineno", None)
            for method in _methods_of(attr, decorator):
                key = make_endpoint(method, path, framework or "unknown", line, recipe, provenance, confidence)
                if handler:
                    facts.edges.append(
                        Edge(
                            src=key,
                            dst=handler,
                            kind="handles",
                            provenance=provenance,
                            confidence=confidence,
                            path=relative,
                            line=line,
                            attrs={"recipe": recipe, "via": f"@{var}.{attr}"},
                        )
                    )

    # Module-level middleware registrations: app.add_middleware(Cors), app.use(...).
    # Statement-level only: a registration call buried in a function body runs too late
    # to matter and chasing it costs a full second walk (bench-critical).
    for stmt in tree.body:
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            continue
        func = stmt.value.func
        if not (isinstance(func, ast.Attribute) and func.attr in _MIDDLEWARE_CALLS):
            continue
        if not isinstance(func.value, ast.Name):
            continue
        if apps and func.value.id not in apps:
            continue  # with known apps, an unknown receiver is not one of them
        target = ""
        if stmt.value.args and isinstance(stmt.value.args[0], ast.Name):
            target = f"({stmt.value.args[0].id})"
        make_middleware(
            f"{func.value.id}.{func.attr}{target}",
            getattr(stmt, "lineno", None),
            apps.get(func.value.id, "unknown"),
        )

    return facts


def _methods_of(attr: str, call: ast.Call) -> list[str]:
    if attr != "route":
        return [attr.upper()]
    for keyword in call.keywords:
        if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple, ast.Set)):
            values = [text.upper() for element in keyword.value.elts if (text := _constant_str(element))]
            if values:
                return sorted(set(values))
    return ["GET"]  # Flask's documented default


def _scan_handler_class(
    stmt: ast.ClassDef,
    facts: WebFacts,
    repo: str,
    relative: str,
    file_key: str,
    symbol_of: dict[str, str],
    make_endpoint,
) -> None:
    """stdlib http.server: a BaseHTTPRequestHandler subclass turns do_* methods into endpoints.

    The path is unknown (the class answers whatever the server mounts), so the key carries
    the class name and no two handlers collide. The class name base is matched by suffix:
    the base class usually comes from an import we do not chase.
    """
    if not any(isinstance(base, ast.Name) and base.id.endswith("BaseHTTPRequestHandler") for base in stmt.bases):
        return
    for item in stmt.body:
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) or item.name not in _DO_METHODS:
            continue
        method = _DO_METHODS[item.name]
        line = getattr(item, "lineno", None)
        key = make_endpoint(method, None, "http.server", line, "WEB-STD-1", "inferred", 0.9, key_label=f"*#{stmt.name}")
        handler = symbol_of.get(f"{stmt.name}.{item.name}")
        if handler:
            facts.edges.append(
                Edge(
                    src=key,
                    dst=handler,
                    kind="handles",
                    provenance="inferred",
                    confidence=0.9,
                    path=relative,
                    line=line,
                    attrs={"recipe": "WEB-STD-1", "via": item.name},
                )
            )
