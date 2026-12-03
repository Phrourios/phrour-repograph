"""Python indexer: modules, classes, functions, tests, imports and calls from the AST.

Calls resolve only when the target is visible in the same module or through a local import.
Everything else is skipped rather than guessed. Inferred edges say so.
"""

from __future__ import annotations

import ast
from pathlib import Path

from ..model import Edge, Node, module_key, symbol_key
from ..modulemap import canonical_dotted
from . import Context

NAME = "python"


def matches(path: Path) -> bool:
    return path.suffix == ".py"


def _dotted(path: Path, root: Path) -> str | None:
    return canonical_dotted(path.relative_to(root).as_posix())


def _is_test_file(relative: str) -> bool:
    parts = Path(relative).parts
    name = parts[-1]
    return name.startswith("test_") or name.endswith("_test.py") or "tests" in parts[:-1]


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

    # Local call targets and imported module aliases, filled before call resolution.
    local_targets: dict[str, str] = {}
    imported_aliases: dict[str, str] = {}
    test_file = _is_test_file(relative)

    def add_symbol(node: ast.AST, qualname: str, kind: str) -> str:
        key = symbol_key(context.repo, relative, qualname)
        nodes.append(
            Node(
                kind="test" if (test_file and kind == "function" and qualname.split(".")[-1].startswith("test_")) else kind,
                key=key,
                name=qualname,
                repo=context.repo,
                path=relative,
                line=getattr(node, "lineno", None),
                attrs={"qualname": qualname, "test_file": test_file},
            )
        )
        return key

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
        elif isinstance(statement, ast.Import):
            for alias in statement.names:
                target = context.module_keys.get(alias.name)
                alias_name = alias.asname or alias.name.split(".")[0]
                if target:
                    edges.append(
                        Edge(src=module, dst=target, kind="imports", path=relative, line=statement.lineno)
                    )
                    imported_aliases[alias_name] = target
        elif isinstance(statement, ast.ImportFrom):
            base = statement.module or ""
            for alias in statement.names:
                dotted = f"{base}.{alias.name}" if base else alias.name
                target = context.module_keys.get(dotted) or context.module_keys.get(base)
                if target:
                    edges.append(
                        Edge(src=module, dst=target, kind="imports", path=relative, line=statement.lineno)
                    )
                    imported_aliases[alias.asname or alias.name] = target

    # Call edges, best effort and labelled when inferred.
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in local_targets:
            edges.append(
                Edge(
                    src=module,
                    dst=local_targets[func.id],
                    kind="calls",
                    path=relative,
                    line=getattr(node, "lineno", None),
                    attrs={"note": "module-level call or reference"},
                )
            )
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            target = imported_aliases.get(func.value.id)
            if target:
                edges.append(
                    Edge(
                        src=module,
                        dst=target,
                        kind="references",
                        provenance="inferred",
                        confidence=0.6,
                        path=relative,
                        line=getattr(node, "lineno", None),
                        attrs={"attribute": func.attr, "heuristic": "imported-module-attribute-use"},
                    )
                )

    # A test imports the module it exercises; record that as the test edge.
    if test_file:
        for target in sorted(set(imported_aliases.values())):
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

    return nodes, edges
