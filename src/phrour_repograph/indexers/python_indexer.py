"""Python indexer: modules, classes, functions, tests, imports and calls from the AST.

Calls resolve only when the target is visible in the same module or through a literal import
binding that is unshadowed and unambiguous at the use site. Everything else is skipped rather
than guessed. Inferred edges say so. Cross-module symbol edges are materialised by the
resolution pass in `index.py` once the whole symbol table is in.

Resolution rules (settled with the 0.2.0 adversarial review):

- Bindings are scope-aware. An import inside a function binds only inside that function; a
  parameter, a local assignment, or a same-name def shadows an outer binding at that site.
- `if TYPE_CHECKING:` blocks bind nothing: they never execute, and promoting their imports
  would fan out test selection across typed codebases.
- An alias bound twice at the same scope (try/except fallback, duplicate import) is ambiguous:
  no symbol edge materialises through it; the literal `imports` edges stay.
- Uses covered: calls, decorators (they execute), `match` class patterns (they run an
  isinstance check), f-string interiors, and first-class references (`map(m.fn, xs)`).
- Not covered, deliberately: attribute chains deeper than one hop, `getattr`, star imports,
  PEP 695 type-alias bodies, and annotations. Each is a silent miss, never noise.

Edges are keyed (src, dst, kind), so all uses from one scope into one module share a single
conservative `references` edge; every use is an entry in `attrs.cands`. The resolution pass
expands those entries into per-symbol edges once the symbol table is complete.

The file is read by one collection walk plus one resolution walk: the bench budget is 10%
over main, and per-def sub-walks blew it (measured 2026-12-03).
"""

from __future__ import annotations

import ast
from pathlib import Path

from .. import pydeps
from ..model import Edge, Node, module_key, symbol_key
from ..modulemap import canonical_dotted
from ..paths import relative_path
from . import Context, web

NAME = "python"

_USE_SEVERITY = {"call": 3, "decorator": 3, "match": 3, "test-binding": 2, "first-class": 1}


def matches(path: Path) -> bool:
    return path.suffix == ".py"


def _dotted(path: Path, root: Path) -> str | None:
    return canonical_dotted(relative_path(path, root).as_posix())


def _is_test_file(relative: str) -> bool:
    parts = Path(relative).parts
    name = parts[-1]
    return name.startswith("test_") or name.endswith("_test.py") or "tests" in parts[:-1]


def _is_type_checking(test: ast.expr) -> bool:
    """True for `if TYPE_CHECKING:` and `if typing.TYPE_CHECKING:`."""
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


# Only these AST types can carry a binding, a use, or a scope; every other node exits the
# collection walk on one set lookup (bench-critical: the graph's edges never come from more).
_WATCHED = frozenset(
    {
        ast.Name,
        ast.Attribute,
        ast.Call,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.Import,
        ast.ImportFrom,
        ast.ExceptHandler,
        ast.If,
        ast.MatchClass,
        *({ast.TypeAlias} if hasattr(ast, "TypeAlias") else set()),  # PEP 695, 3.12+
    }
)


def _range(node: ast.AST) -> tuple[int, int] | None:
    start = getattr(node, "lineno", None)
    end = getattr(node, "end_lineno", None)
    return (start, end) if start is not None and end is not None else None


def _in_ranges(line: int | None, ranges: list[tuple[int, int]]) -> bool:
    return line is not None and any(start <= line <= end for start, end in ranges)


def _local_parts(context: Context) -> set[str]:
    """Every dotted part of every module in the graph, computed once per run.

    A top-level import that equals any part is treated as local (code run from inside a
    package dir imports `utils` for `app/utils.py`): a silent miss, never a false dependency.
    """
    cached = getattr(context, "_py_local_parts", None)
    if cached is None or cached[0] != len(context.module_keys):
        parts = {part for dotted in context.module_keys for part in dotted.split(".")}
        cached = (len(context.module_keys), parts)
        setattr(context, "_py_local_parts", cached)
    return cached[1]


def index(path: Path, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return [], []

    module_dotted = _dotted(path, context.root)
    if not module_dotted:
        return [], []
    module = context.module_keys.get(module_dotted, module_key(context.repo, module_dotted))
    nodes: list[Node] = [
        Node(
            kind="module",
            key=module,
            name=module_dotted,
            repo=context.repo,
            path=relative,
            line=1,
        )
    ]
    edges: list[Edge] = [
        Edge(src=f"file:{context.repo}:{relative}", dst=module, kind="defines", path=relative, line=1)
    ]

    local_targets: dict[str, str] = {}
    test_file = _is_test_file(relative)
    declared = getattr(context, "py_declared", {}) or {}
    scripts = getattr(context, "py_scripts", {}) or {}
    local_parts = _local_parts(context)
    deps_seen: dict[str, dict] = {}  # dependency key -> mapping (see pydeps.resolve)

    def dependency_for(dotted: str) -> str | None:
        """Key of the third-party distribution an unresolved absolute import names, or None."""
        top = dotted.split(".", 1)[0]
        if not top or pydeps.is_stdlib(top):
            return None
        mapping = pydeps.resolve(top, declared)
        if top in local_parts and not mapping["declared_in"]:
            return None
        key = pydeps.dependency_key(mapping["distribution"])
        deps_seen.setdefault(key, mapping)
        return key

    def is_dependency(target: str | None) -> bool:
        return bool(target) and target.startswith("dependency:")

    def add_symbol(node: ast.AST, qualname: str, kind: str) -> str:
        key = symbol_key(context.repo, relative, qualname)
        attrs = {"qualname": qualname, "test_file": test_file}
        script = scripts.get(f"{module_dotted}:{qualname}")
        if script and kind == "function":
            attrs["entrypoint"] = f"console-script:{script}"
        nodes.append(
            Node(
                kind="test" if (test_file and kind == "function" and qualname.split(".")[-1].startswith("test_")) else kind,
                key=key,
                name=qualname,
                repo=context.repo,
                path=relative,
                line=getattr(node, "lineno", None),
                attrs=attrs,
            )
        )
        return key

    # Top-level defs and classes: symbols, local targets, `defines` edges.
    for statement in tree.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            key = add_symbol(statement, statement.name, "function")
            local_targets[statement.name] = key
            edges.append(Edge(src=module, dst=key, kind="defines", path=relative, line=statement.lineno))
        elif isinstance(statement, ast.ClassDef):
            class_key = add_symbol(statement, statement.name, "class")
            local_targets[statement.name] = class_key
            edges.append(Edge(src=module, dst=class_key, kind="defines", path=relative, line=statement.lineno))
            for item in statement.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    method_key = add_symbol(item, f"{statement.name}.{item.name}", "function")
                    edges.append(
                        Edge(src=class_key, dst=method_key, kind="defines", path=relative, line=item.lineno)
                    )

    # Facts keyed (src, dst): literal import bindings land in "bindings", uses pile up in
    # "cands". One `references` edge per pair is emitted at the end; every fact is kept.
    ref_facts: dict[tuple[str, str], dict] = {}

    def add_binding(target: str, name: str, lineno: int | None) -> None:
        facts = ref_facts.setdefault((module, target), {"bindings": [], "cands": [], "confidence": 1.0})
        facts["bindings"].append({"symbol": name, "line": lineno})

    def record_use(src: str, dst: str, entry: dict, *, confidence: float) -> None:
        facts = ref_facts.setdefault((src, dst), {"bindings": [], "cands": [], "confidence": 0.0})
        facts["cands"].append(entry)
        facts["confidence"] = max(facts["confidence"], confidence)

    # --- one collection walk ---------------------------------------------------------------
    # One flat ast.walk. It is breadth-first, so every enclosing def or `if TYPE_CHECKING`
    # block is recorded before anything inside it is visited: scope attribution is a reverse
    # scan over the ranges seen so far, and innermost wins. Imports inside class bodies
    # bind nowhere (their owner range is a class, which is not a binding scope).
    def_nodes: list[ast.AST] = []
    def_ranges: list[tuple[int, int, int]] = []  # (start, end, id(node)) of defs and classes
    tc_ranges: list[tuple[int, int]] = []
    alias_ranges: list[tuple[int, int]] = []
    imports_by_def: dict[int, list[ast.stmt]] = {}  # id(def node) -> its import statements
    locals_by_def: dict[int, set[str]] = {}
    shadowed: set[str] = set()
    call_uses: list[tuple[str, ast.expr, int | None]] = []  # (use kind, expression, line)
    load_uses: list[ast.expr] = []  # bare Names and Attributes in Load context
    consumed: set[int] = set()  # expressions already reported as call/decorator/match uses
    tree_id = id(tree)

    def owner_of_line(line: int | None) -> int:
        """id of the innermost def or class containing `line`; module scope -> tree's id."""
        if line is None:
            return tree_id
        for start, end, ident in reversed(def_ranges):
            if start <= line <= end:
                return ident
        return tree_id

    def note_decorators(node: ast.AST) -> None:
        # Decorators execute at definition time: a cross-module decorator is a real call.
        for decorator in node.decorator_list:
            expr = decorator.func if isinstance(decorator, ast.Call) else decorator
            if isinstance(expr, (ast.Name, ast.Attribute)):
                consumed.add(id(expr))
                call_uses.append(("decorator", expr, getattr(expr, "lineno", None)))

    for node in ast.walk(tree):
        node_type = type(node)
        if node_type not in _WATCHED:
            continue
        if node_type is ast.Name:
            if isinstance(node.ctx, ast.Load):
                load_uses.append(node)
            else:
                owner = owner_of_line(node.lineno)
                if owner == tree_id:
                    shadowed.add(node.id)
                elif owner in locals_by_def:
                    locals_by_def[owner].add(node.id)
        elif node_type is ast.Attribute:
            if isinstance(node.ctx, ast.Load):
                load_uses.append(node)
        elif node_type is ast.Call:
            func = node.func
            if type(func) is ast.Name or type(func) is ast.Attribute:
                consumed.add(id(func))
                call_uses.append(("call", func, node.lineno))
        elif node_type is ast.FunctionDef or node_type is ast.AsyncFunctionDef:
            def_nodes.append(node)
            rng = _range(node)
            if rng:
                def_ranges.append((rng[0], rng[1], id(node)))
            locals_by_def.setdefault(id(node), set())
            note_decorators(node)
        elif node_type is ast.ClassDef:
            rng = _range(node)
            if rng:
                def_ranges.append((rng[0], rng[1], id(node)))  # class: not a binding scope
            note_decorators(node)
        elif node_type is ast.Import or node_type is ast.ImportFrom:
            line = node.lineno
            if not _in_ranges(line, tc_ranges):
                imports_by_def.setdefault(owner_of_line(line), []).append(node)
        elif node_type is ast.ExceptHandler and node.name:
            owner = owner_of_line(node.lineno)
            if owner == tree_id:
                shadowed.add(node.name)
            elif owner in locals_by_def:
                locals_by_def[owner].add(node.name)
        elif node_type is ast.If and _is_type_checking(node.test):
            rng = _range(node)
            if rng:
                tc_ranges.append(rng)
        elif node_type is getattr(ast, "TypeAlias", ()) and _range(node):
            alias_ranges.append(_range(node))
        elif node_type is ast.MatchClass:
            cls = node.cls
            if isinstance(cls, (ast.Name, ast.Attribute)):
                consumed.add(id(cls))
                call_uses.append(("match", cls, cls.lineno))

    # Parameters belong to their def's locals too (they shadow outer bindings).
    for fn in def_nodes:
        names = locals_by_def.setdefault(id(fn), set())
        args = fn.args
        for group in (args.posonlyargs, args.args, args.kwonlyargs):
            for arg in group:
                names.add(arg.arg)
        if args.vararg:
            names.add(args.vararg.arg)
        if args.kwarg:
            names.add(args.kwarg.arg)

    # --- bindings ---------------------------------------------------------------------------
    imported_aliases: dict[str, str] = {}
    imported_symbols: dict[str, str] = {}
    ambiguous: set[str] = set()

    def bind_imports(
        statements: list[ast.stmt],
        aliases: dict[str, str],
        symbols: dict[str, str],
        ambiguous_out: set[str],
    ) -> None:
        """Record import bindings for one scope and emit the literal `imports`/binding edges."""
        counts: dict[str, int] = {}
        for statement in statements:
            lineno = getattr(statement, "lineno", None)
            if isinstance(statement, ast.Import):
                for alias in statement.names:
                    target = context.module_keys.get(alias.name)
                    alias_name = alias.asname or alias.name.split(".")[0]
                    if not target:
                        target = dependency_for(alias.name)
                        if not target:
                            continue
                        dependency_import(target, alias.name, lineno)
                    else:
                        edges.append(
                            Edge(src=module, dst=target, kind="imports", path=relative, line=lineno)
                        )
                    if alias_name in aliases or alias_name in counts:
                        aliases.pop(alias_name, None)
                        symbols.pop(alias_name, None)
                        ambiguous_out.add(alias_name)
                    else:
                        aliases[alias_name] = target
                        counts[alias_name] = 1
            elif isinstance(statement, ast.ImportFrom):
                if statement.level:
                    # Relative import: `from .mod import x` resolves against the containing
                    # package; `level` walks parents from it. A package __init__ IS its package.
                    # Importing past the package root is invalid Python: bind nothing.
                    parts = module_dotted.split(".")
                    pkg = parts if relative.endswith("__init__.py") else parts[:-1]
                    up = statement.level - 1
                    if up >= len(pkg):
                        continue
                    base_pkg = ".".join(pkg[: len(pkg) - up])
                    base = f"{base_pkg}.{statement.module}" if statement.module else base_pkg
                else:
                    base = statement.module or ""
                for alias in statement.names:
                    if alias.name == "*":
                        continue  # star imports add no named binding edge
                    dotted = f"{base}.{alias.name}" if base else alias.name
                    as_module = context.module_keys.get(dotted)
                    target = as_module or context.module_keys.get(base)
                    if not target and not statement.level and base:
                        # Third-party: the bound name is a symbol of the distribution.
                        target = dependency_for(base)
                        if target:
                            dependency_import(target, base, lineno)
                    elif target:
                        edges.append(
                            Edge(src=module, dst=target, kind="imports", path=relative, line=lineno)
                        )
                    if not target:
                        continue
                    alias_name = alias.asname or alias.name
                    if alias_name in aliases or alias_name in symbols or alias_name in counts:
                        aliases.pop(alias_name, None)
                        symbols.pop(alias_name, None)
                        ambiguous_out.add(alias_name)
                        continue
                    counts[alias_name] = 1
                    aliases[alias_name] = target
                    if as_module is None and target != module:
                        # A named symbol of the base module: literal, so it can be resolved to
                        # the symbol's key once every file is in. The edge is the binding record.
                        symbols[alias_name] = alias.name
                        add_binding(target, alias.name, lineno)

    def dependency_import(target: str, name: str, lineno: int | None) -> None:
        mapping = deps_seen[target]
        edges.append(
            Edge(
                src=module,
                dst=target,
                kind="imports",
                provenance=mapping["provenance"],
                confidence=mapping["confidence"],
                path=relative,
                line=lineno,
                attrs={
                    "import": name,
                    "distribution": mapping["distribution"],
                    "mapping": mapping["basis"],
                    "declared_in": mapping["declared_in"],
                    "version": mapping["version"],
                    "recipe": "PY-DEP-1",
                },
            )
        )

    bind_imports(imports_by_def.get(tree_id, []), imported_aliases, imported_symbols, ambiguous)

    # Every def is a scope: its line range, own locals, own imports (lazy imports are
    # pervasive in CLI and security tooling). Closures still contribute locals.
    sym_by_line = {n.line: n.key for n in nodes if n.kind in {"function", "test"}}
    # Each scope caches its merged view (module bindings plus its own): resolution runs per
    # name use, and rebuilding these dicts per use dominated the bench (measured 2026-12-03).
    module_bindings = (module, shadowed, imported_aliases, imported_symbols, ambiguous)
    scopes: list[tuple[int, int, tuple]] = []
    for fn in def_nodes:
        rng = _range(fn)
        if rng is None:
            continue
        scope_id = id(fn)
        scope_aliases: dict[str, str] = {}
        scope_symbols: dict[str, str] = {}
        scope_ambiguous: set[str] = set()
        bind_imports(imports_by_def.get(scope_id, []), scope_aliases, scope_symbols, scope_ambiguous)
        locals_ = locals_by_def.get(scope_id, set())
        bindings = (
            sym_by_line.get(rng[0], module),
            shadowed | locals_ if locals_ else shadowed,
            {**imported_aliases, **scope_aliases} if scope_aliases else imported_aliases,
            {**imported_symbols, **scope_symbols} if scope_symbols else imported_symbols,
            ambiguous | scope_ambiguous if scope_ambiguous else ambiguous,
        )
        scopes.append((rng[0], rng[1], bindings))
    scopes.sort(key=lambda scope: scope[0])

    # --- resolution walks --------------------------------------------------------------------
    def bindings_at(line: int | None):
        """(enclosing key, shadows, aliases, symbols, ambiguous) for the innermost def at `line`."""
        if line is None:
            return module_bindings
        best = None
        for scope in scopes:
            if scope[0] > line:
                break
            if scope[0] <= line <= scope[1] and (best is None or scope[0] > best[0]):
                best = scope
        return best[2] if best else module_bindings

    def resolve_name(name: str, line: int | None):
        """(target, symbol_name) a bare name refers to at `line`; target None means unresolved."""
        _, shadows, aliases, symbols, amb = bindings_at(line)
        if name in shadows or name in amb:
            return None, None
        if name in local_targets:
            return local_targets[name], None
        if name in symbols:
            return aliases.get(name), symbols[name]
        if name in aliases:
            return aliases[name], None  # a module binding: an attribute use carries the symbol
        return None, None

    def resolve_attribute(node: ast.expr, line: int | None):
        """For `base.attr` with a Name base: (target, attr, kind); kind in symbol|module|local."""
        if not (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)):
            return None, None, None
        base = node.value.id
        _, shadows, aliases, symbols, amb = bindings_at(line)
        if base in shadows or base in amb:
            return None, None, None
        if base in local_targets:
            return local_targets[base], node.attr, "local"
        if base in symbols:
            return aliases.get(base), node.attr, "symbol"
        if base in aliases:
            return aliases[base], node.attr, "module"
        return None, None, None

    def attribute_use(node: ast.Attribute, use: str, line: int | None) -> None:
        target, attr, kind = resolve_attribute(node, line)
        src = bindings_at(line)[0]
        if kind == "module" and target:
            record_use(
                src,
                target,
                {
                    "attribute": attr,
                    "use": use,
                    "call": use != "first-class",
                    "line": line,
                    "heuristic": "imported-module-attribute-use",
                },
                confidence=0.6,
            )
        elif kind == "symbol" and target and isinstance(node.value, ast.Name):
            resolved, own = resolve_name(node.value.id, line)
            if resolved and own:
                record_use(
                    src,
                    resolved,
                    {
                        "symbol": own,
                        "use": use,
                        "call": use != "first-class",
                        "line": line,
                        "chain_attr": attr,
                        "heuristic": "imported-symbol-use",
                    },
                    confidence=0.8,
                )

    def symbol_candidate(use: str, target: str, name: str, line: int | None) -> None:
        record_use(
            bindings_at(line)[0],
            target,
            {
                "symbol": name,
                "use": use,
                "call": use != "first-class",
                "line": line,
                "heuristic": "imported-symbol-use",
            },
            confidence=0.8,
        )

    for use, expr, line in call_uses:
        if isinstance(expr, ast.Name):
            target, symbol_name = resolve_name(expr.id, line)
            if (
                target is not None
                and symbol_name is None
                and not target.startswith("module:")
                and not is_dependency(target)
            ):
                edges.append(
                    Edge(
                        src=module,
                        dst=target,
                        kind="calls",
                        path=relative,
                        line=line,
                        attrs={"use": use, "note": "same-module call", "caller": bindings_at(line)[0]},
                    )
                )
            elif target is not None and symbol_name is not None:
                symbol_candidate(use, target, symbol_name, line)
        elif isinstance(expr, ast.Attribute):
            attribute_use(expr, use, line)

    # First-class uses: `map(m.fn, xs)`, `jobs = [worker]`, f-string interiors. Reporting a
    # use is not a claim it runs here; it says editing the definition must reach this site.
    # Without a named or module binding in this file, no load can resolve: skip the pass.
    if imported_symbols or imported_aliases:
        for node in load_uses:
            if id(node) in consumed:
                continue
            line = getattr(node, "lineno", None)
            if _in_ranges(line, alias_ranges):
                continue  # PEP 695 thunks never execute
            if isinstance(node, ast.Name):
                target, symbol_name = resolve_name(node.id, line)
                if target is not None and symbol_name is not None:
                    symbol_candidate("first-class", target, symbol_name, line)
            else:
                attribute_use(node, "first-class", line)

    # A test imports the module it exercises; record that as the test edge. A test that
    # binds a named symbol also pins that symbol, even when the call sits in a fixture.
    if test_file:
        for target in sorted(t for t in set(imported_aliases.values()) if not is_dependency(t)):
            test_keys = [n.key for n in nodes if n.kind == "test"]
            for test_key in test_keys:
                edges.append(
                    Edge(
                        src=test_key,
                        dst=target,
                        kind="tests",
                        provenance="inferred",
                        confidence=0.8,
                        path=relative,
                        line=None,
                        attrs={"heuristic": "test-file-imports-module"},
                    )
                )
        for name, original in sorted(imported_symbols.items()):
            target = imported_aliases.get(name)
            if not target or is_dependency(target):
                continue
            for test_key in [n.key for n in nodes if n.kind == "test"]:
                record_use(
                    test_key,
                    target,
                    {
                        "symbol": original,
                        "use": "test-binding",
                        "call": False,
                        "heuristic": "test-file-binds-symbol",
                    },
                    confidence=0.8,
                )

    # One `references` edge per (src, dst): literal bindings, every use, top-level attrs
    # mirroring the strongest use so plain graph queries stay readable.
    for (src, dst), facts in ref_facts.items():
        attrs: dict = {}
        if facts["bindings"]:
            attrs["symbol"] = facts["bindings"][0]["symbol"]
            attrs["bindings"] = facts["bindings"]
        if facts["cands"]:
            attrs["cands"] = facts["cands"]
            top = max(facts["cands"], key=lambda e: _USE_SEVERITY.get(e.get("use", ""), 0))
            attrs["use"] = top.get("use")
            attrs["call"] = top.get("call", True)
            for field in ("symbol", "attribute"):
                if field in top:
                    attrs[field] = top[field]
            # The contract every inferred edge keeps its label by still holds: an edge
            # that rests on any heuristic use says so at the top level.
            label = top.get("heuristic") or next(
                (e["heuristic"] for e in facts["cands"] if "heuristic" in e), None
            )
            if label:
                attrs["heuristic"] = label
        if facts["bindings"]:
            line = facts["bindings"][0]["line"]
        elif facts["cands"]:
            line = facts["cands"][0].get("line")
        else:
            line = None
        provenance = "observed" if facts["bindings"] else "inferred"
        confidence = facts["confidence"]
        if dst in deps_seen:
            # The binding is literal; which distribution it names is the mapping tier.
            mapping = deps_seen[dst]
            attrs["mapping"] = mapping["basis"]
            if provenance == "observed":
                provenance = mapping["provenance"]
            confidence = min(confidence, mapping["confidence"])
        edges.append(
            Edge(
                src=src,
                dst=dst,
                kind="references",
                provenance=provenance,
                confidence=confidence,
                path=relative,
                line=line,
                attrs=attrs,
            )
        )

    # Web routes: decorators and stdlib handler classes in this module. The scan is a
    # tree.body loop plus one small statement walk: free next to the parse.
    symbol_of = {
        node.attrs["qualname"]: node.key
        for node in nodes
        if node.kind in ("function", "test", "class") and "qualname" in node.attrs
    }
    web_facts = web.scan_module(tree, context.repo, relative, web.app_objects(tree), symbol_of)
    nodes.extend(web_facts.nodes)
    edges.extend(web_facts.edges)

    # Shared third-party nodes: no repository and no owning path, so every importer in every
    # repository writes the same row and the per-file cleanup never deletes another's node.
    for key, mapping in sorted(deps_seen.items()):
        nodes.append(
            Node(
                kind="dependency",
                key=key,
                name=mapping["distribution"],
                repo="",
                path=None,
                attrs={
                    "ecosystem": pydeps.ECOSYSTEM,
                    "purl": f"pkg:pypi/{mapping['distribution']}",
                    "source": "python-import",
                },
            )
        )

    return nodes, edges
