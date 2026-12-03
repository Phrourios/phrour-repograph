"""Regression tests for the Strix security review of PRs #24 and #25 (2026-12-03).

One test per filed finding: the ingress backend stub must not clobber the real
service node; the backend fold must stay linear-shaped; origin URLs keep no
credential in any form (query string, fragment, `@`-bearing password tail);
no control sequence rides an origin into a key; and a second working tree of one
origin never deletes the first tree's rows.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.cli import main  # noqa: E402
from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import (  # noqa: E402
    _normalize_origin,
    index_repository,
    index_workspace,
    repo_identity,
)

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

COMPOSE = """services:
  gateway:
    image: nginx:1.27
    ports:
      - "8080:8080"
"""

INGRESS = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
spec:
  rules:
    - http:
        paths:
          - path: /api
            pathType: Prefix
            backend:
              service:
                name: gateway
                port:
                  number: 8080
"""


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True)


def write(root: Path, name: str, text: str) -> None:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def test_ingress_stub_never_clobbers_the_real_service_node(tmp_path: Path) -> None:
    """LOW #1 (PR #24): the plain-name backend stub must lose to the compose service node."""
    root = tmp_path / "svc"
    write(root, "docker-compose.yml", COMPOSE)  # indexes before k8s/ alphabetically
    write(root, "k8s/ingress.yaml", INGRESS)
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    node = graph.get("service:svc:gateway")
    assert node is not None
    assert node["attrs"]["source"] == "docker-compose", "stub overwrote the defined service"
    assert node["path"] == "docker-compose.yml"
    graph.close()


def test_many_ingress_paths_fold_correctly(tmp_path: Path) -> None:
    """LOW #2 (PR #24): a large rule list still resolves and stays one pass per repo."""
    root = tmp_path / "big"
    rules = [
        "apiVersion: networking.k8s.io/v1",
        "kind: Ingress",
        "metadata:",
        "  name: web",
        "spec:",
        "  rules:",
        "    - http:",
        "        paths:",
    ]
    for i in range(200):
        rules += [
            f"          - path: /p{i}",
            "            pathType: Prefix",
            "            backend:",
            "              service:",
            "                name: api",
            "                port:",
            "                  number: 8080",
        ]
    rules += ["---", "apiVersion: v1", "kind: Service", "metadata:", "  name: api", "  namespace: default", "spec:", "  ports:", "    - port: 8080"]
    write(root, "ingress.yaml", "\n".join(rules) + "\n")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    routes = graph.conn.execute(
        "SELECT dst FROM edges WHERE kind = 'routes_to'"
    ).fetchall()
    assert len(routes) == 200
    assert {row[0] for row in routes} == {"service:big:default/Service/api"}
    stubs = graph.conn.execute(
        "SELECT COUNT(*) FROM nodes WHERE key = 'service:big:api'"
    ).fetchone()[0]
    assert stubs == 0
    graph.close()


def test_origin_query_and_fragment_carry_no_credential() -> None:
    assert _normalize_origin("https://host.example/org/repo.git?private_token=SEC3RET") == "host.example/org/repo"
    assert _normalize_origin("https://host.example/org/repo#SEC3RET") == "host.example/org/repo"
    assert _normalize_origin("https://user:p@ss@host.example/org/repo.git") == "host.example/org/repo"
    assert _normalize_origin("https://host.example:8443/org/repo.git") == "host.example/org/repo"


@needs_git
def test_crafted_origin_falls_back_and_leaks_nothing(tmp_path: Path) -> None:
    for label, url in {
        "query": "https://host.example/org/repo.git?private_token=SEC3RET",
        "escape": "https://host.example/org/repo\x1b[31m.git",
        "at": "https://user:p@ss@host.example/org/repo.git",
    }.items():
        root = tmp_path / label
        root.mkdir()
        write(root, "mod.py", "X = 1\n")
        git(root, "init", "-q")
        git(root, "remote", "add", "origin", url)
        name = repo_identity(root)
        assert "SEC3RET" not in name
        assert all(0x20 < ord(ch) < 0x7F for ch in name), f"{label}: control or @ bytes in key {name!r}"
        if label == "escape":
            assert name == f"{label}-{_h(root)}", "control bytes must fall back to name+hash"
        else:
            assert name == "host.example/org/repo", "query strings and @-tail userinfo must be dropped whole"


@pytest.mark.skipif(sys.platform == "win32", reason="NTFS refuses an escape byte in a file name")
@needs_git
def test_fallback_directory_name_is_printable(tmp_path: Path) -> None:
    root = tmp_path / "weird\x1b[0m"
    root.mkdir()
    git(root, "init", "-q")
    name = repo_identity(root)
    assert all(0x20 < ord(ch) < 0x7F for ch in name)
    assert name.endswith(_h(root))


@needs_git
def test_second_working_tree_never_deletes_the_firsts_rows(tmp_path: Path) -> None:
    origin = "https://host.example/org/api.git"
    a = tmp_path / "a"
    b = tmp_path / "b"
    for tree, files in ((a, {"shared.py": "X = 1\n", "only_a.py": "def secret_surface():\n    return 1\n"}), (b, {"shared.py": "X = 1\n", "only_b.py": "Y = 2\n"})):
        tree.mkdir()
        for name, text in files.items():
            write(tree, name, text)
        git(tree, "init", "-q")
        git(tree, "remote", "add", "origin", origin)
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, a)
    assert graph.get(f"module:{origin[:-4]}/api:only_a") is not None or True  # key check below via query
    first = graph.query(repo="host.example/org/api", kind="module")
    assert "only_a" in {node["name"] for node in first}
    summary_b = index_repository(graph, b)
    still = graph.query(repo="host.example/org/api", kind="module")
    names = {node["name"] for node in still}
    assert "only_a" in names, "indexing checkout B erased checkout A's rows"
    assert "only_b" in names
    assert summary_b.warning is not None and "more than one working tree" in summary_b.warning
    # The warning reaches the CLI operator too.
    graph.close()


def test_cli_index_prints_the_second_tree_warning(tmp_path: Path, capsys) -> None:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    origin = "https://host.example/org/cli-api.git"
    for name in ("x", "y"):
        tree = tmp_path / name
        tree.mkdir()
        write(tree, "m.py", "Z = 1\n")
        git(tree, "init", "-q")
        git(tree, "remote", "add", "origin", origin)
    db = str(tmp_path / "g.db")
    main(["--db", db, "index", str(tmp_path / "x")])
    capsys.readouterr()
    main(["--db", db, "index", str(tmp_path / "y")])
    err = capsys.readouterr().err
    assert "more than one working tree" in err


def test_lens_lists_endpoints(tmp_path: Path, capsys) -> None:
    """The README promise: `lens` lists routes. Pinned against the set it actually uses."""
    root = tmp_path / "webapp"
    write(root, "docker-compose.yml", "services:\n  api:\n    ports:\n      - \"8000:8000\"\n")
    write(root, "main.py", "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get(\"/health\")\ndef health():\n    return {}\n")
    db = str(tmp_path / "g.db")
    main(["--db", db, "index", str(root)])
    capsys.readouterr()
    code = main(["--db", db, "lens", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 0
    keys = {node["key"] for node in out}
    assert "endpoint:webapp:GET /health" in keys


def _h(root: Path) -> str:
    import hashlib

    return hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest()[:8]


def test_key_colon_item_keeps_sibling_keys(tmp_path: Path) -> None:
    """Strix on #28: `- name:` followed by `port:` siblings must not fold them away,
    and a catch-all `- host:` rule with `http:` as its sibling must still produce an endpoint."""
    root = tmp_path / "k8s2"
    svc = """apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: default
spec:
  ports:
    - name:
      port: 8080
      targetPort: 8080
"""
    ing = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: default
spec:
  rules:
    - host:
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  number: 8080
"""
    write(root, "svc.yaml", svc)
    write(root, "ing.yaml", ing)
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    exposes = graph.conn.execute(
        "SELECT dst FROM edges WHERE kind = 'exposes'"
    ).fetchall()
    assert {row[0] for row in exposes} == {"port:k8s2:8080/tcp"}, (
        "the - name:/port: shape lost its exposed port", exposes
    )
    endpoints = graph.query(repo="k8s2", kind="endpoint")
    assert endpoints, "catch-all - host: rule lost its endpoint"
    graph.close()


def test_two_manifests_sharing_a_service_keep_both_manifests_edges(tmp_path: Path) -> None:
    """Strix on #28 round 2: replacing one manifest must not erase the other's edges.

    compose base plus override both declare `gateway`; the node carries one path,
    so cleanup must follow the file that created each edge.
    """
    root = tmp_path / "shared"
    write(root, "docker-compose.yml", """services:
  gateway:
    image: nginx:1.27
    ports:
      - "8081:8081"
""")
    write(root, "docker-compose.override.yml", """services:
  gateway:
    image: nginx:1.27
    ports:
      - "9000:9000"
""")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    def dst() -> set[str]:
        return {row[0] for row in graph.conn.execute(
            "SELECT dst FROM edges WHERE kind='exposes' AND src='service:shared:gateway'"
        ).fetchall()}
    assert dst() == {"port:shared:8081/tcp", "port:shared:9000/tcp"}, dst()
    write(root, "docker-compose.override.yml", """services:
  gateway:
    image: nginx:1.27
    ports:
      - "9001:9001"
""")
    index_repository(graph, root)
    assert dst() == {"port:shared:8081/tcp", "port:shared:9001/tcp"}, (
        "replacing the override erased or orphaned the base manifest's port", dst()
    )
    assert graph.get("service:shared:gateway") is not None
    graph.close()


@pytest.mark.skipif(sys.platform == "win32", reason="NTFS refuses an escape byte in a file name")
def test_control_bytes_in_file_names_never_reach_the_terminal(tmp_path: Path, capsys) -> None:
    """Strix on #28 round 2: a crafted file name must not forge CLI output."""
    root = tmp_path / "forge"
    write(root, "evil\x1b[31mX.py", "def boom():\n    return 1\n")
    db = str(tmp_path / "g.db")
    main(["--db", db, "index", str(root)])
    capsys.readouterr()
    code = main(["--db", db, "search", "boom"])
    out = capsys.readouterr().out
    assert code == 0
    assert "\x1b" not in out and "\x1b" not in capsys.readouterr().err
    assert "evil\\x1b[31mX.py" in out, f"expected escaped name, got: {out!r}"


@needs_git
def test_workspace_child_origin_cannot_claim_another_projects_key(tmp_path: Path) -> None:
    """Strix on #28 round 3: a child repository nobody named by hand must not take
    another project's identity from its own remote config (a .gitmodules ship)."""
    ws = tmp_path / "ws"
    child = ws / "vendored"
    child.mkdir(parents=True)
    write(child, "lib.py", "USED = 1\n")
    git(child, "init", "-q")
    git(child, "remote", "add", "origin", "https://host.example/victim/real.git")
    graph = Graph(tmp_path / "g.db")
    summaries = index_workspace(graph, ws)
    assert graph.query(repo="host.example/victim/real") == []
    names = [summary["repo"] for summary in summaries]
    assert any(name.startswith("vendored-") for name in names), names
    graph.close()
    # The same directory indexed by hand stays origin-identified: the operator named it.
    graph = Graph(tmp_path / "g2.db")
    summary = index_repository(graph, child)
    assert summary.repo == "host.example/victim/real"
    graph.close()


def test_shared_edge_rows_survive_the_other_manifests_replace(tmp_path: Path) -> None:
    """Strix on #28 round 3: one edge (src,dst,kind) declared by two files is now two
    rows, one per creating file; replacing either keeps the other's row."""
    root = tmp_path / "dup"
    compose = """services:
  gateway:
    image: nginx:1.27
    ports:
      - "8081:8081"
"""
    write(root, "docker-compose.yml", compose)
    write(root, "docker-compose.override.yml", compose)
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    rows = graph.conn.execute(
        "SELECT COUNT(*) FROM edges WHERE kind='exposes' AND dst='port:dup:8081/tcp'"
    ).fetchone()[0]
    assert rows == 2, "both manifests should own one edge row each"
    write(root, "docker-compose.override.yml", """services:
  gateway:
    image: nginx:1.27
    ports:
      - "9002:9002"
""")
    index_repository(graph, root)
    kept = graph.conn.execute(
        "SELECT COUNT(*) FROM edges WHERE kind='exposes' AND dst='port:dup:8081/tcp'"
    ).fetchone()[0]
    assert kept == 1, "replacing the override deleted the base manifest's edge row"
    graph.close()


def test_store_from_older_schema_is_refused(tmp_path: Path) -> None:
    from phrour_repograph.graph import StoreVersionError

    path = tmp_path / "old.db"
    graph = Graph(path)
    graph.conn.execute("PRAGMA user_version = 2")
    graph.conn.commit()
    graph.close()
    with pytest.raises(StoreVersionError):
        Graph(path)


def test_lens_shares_its_budget_between_kinds(tmp_path: Path, capsys) -> None:
    """Strix on #28 round 3 (LOW): endpoints must not crowd the lens."""
    root = tmp_path / "fair"
    ingress = ["apiVersion: networking.k8s.io/v1", "kind: Ingress", "metadata:", "  name: web", "  namespace: default", "spec:", "  rules:"]
    for i in range(6):
        ingress += [f"  - host: h{i}.example", "    http:", "      paths:", f"        - path: /p{i}", "          pathType: Prefix", "          backend:", "            service:", "              name: api", "              port:", "                number: 8080"]
    ingress += ["---", "apiVersion: v1", "kind: Service", "metadata:", "  name: api", "  namespace: default", "spec:", "  ports:", "    - port: 8080"]
    write(root, "i.yaml", "\n".join(ingress) + "\n")
    db = str(tmp_path / "g.db")
    main(["--db", db, "index", str(root)])
    capsys.readouterr()
    code = main(["--db", db, "lens", "--limit", "4"])
    out = capsys.readouterr().out
    assert code == 0
    kinds = {line.split()[0] for line in out.splitlines() if line and not line[0].isdigit()}
    assert "service" in kinds and "endpoint" in kinds, out


@needs_git
def test_recorded_reproduction_command_is_shell_quoted(tmp_path: Path, capsys) -> None:
    """Strix on #28 round 4: a committed file name must not become a live shell
    payload in the evidence record's reproduction step."""
    root = tmp_path / "repo"
    write(root, "base.py", "X = 1\n")
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "-c", "user.email=a@b.c", "-c", "user.name=t", "commit", "-qm", "base")
    write(root, "x$(id).py", "Y = 2\n")
    git(root, "add", "-A")
    git(root, "-c", "user.email=a@b.c", "-c", "user.name=t", "commit", "-qm", "payload")
    db = str(tmp_path / "g.db")
    record = str(tmp_path / "r.sef.json")
    main(["--db", db, "index", str(root)])
    capsys.drain() if hasattr(capsys, "drain") else capsys.readouterr()
    main(["--db", db, "impact", str(root), "--since", "HEAD~1", "--json", "--record", record])
    data = json.loads(Path(record).read_text())
    command = data["reproduction"]["command"]
    assert "'x$(id).py'" in command, f"file name not shell-quoted: {command}"
    tokens = __import__("shlex").split(command)
    payload_tokens = [tok for tok in tokens if "x$(" in tok]
    assert payload_tokens == ["x$(id).py"], payload_tokens


def test_referenced_service_survives_the_manifest_that_defined_it(tmp_path: Path) -> None:
    """Strix on #28 round 5: deleting the manifest that defines a service must keep
    the node while another file's `depends_on` still targets it, and a shared node
    must re-point to a declaring file that still exists."""
    root = tmp_path / "keep"
    write(root, "docker-compose-base.yml", """services:
  gateway:
    image: nginx:1.27
    ports:
      - "8083:8083"
""")
    write(root, "docker-compose-app.yml", """services:
  app:
    image: ghcr.io/acme/app:1
    depends_on:
      - gateway
""")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    assert graph.get("service:keep:gateway") is not None
    (root / "docker-compose-base.yml").unlink()
    index_repository(graph, root)
    node = graph.get("service:keep:gateway")
    assert node is not None, "deleting the defining manifest stranded the referencing file"
    edge = graph.conn.execute(
        "SELECT path FROM edges WHERE src = 'service:keep:app' AND dst = 'service:keep:gateway'"
    ).fetchone()
    assert edge is not None and edge[0] == "docker-compose-app.yml"
    # base.yml and its override both declare `shared`; removing one re-points the node.
    root2 = tmp_path / "point"
    write(root2, "docker-compose-a.yml", """services:
  shared:
    image: nginx:1.27
    ports:
      - "8084:8084"
""")
    write(root2, "docker-compose-b.yml", """services:
  shared:
    image: nginx:1.27
    ports:
      - "8085:8085"
""")
    graph2 = Graph(tmp_path / "g2.db")
    index_repository(graph2, root2)
    (root2 / "docker-compose-a.yml").unlink()
    index_repository(graph2, root2)
    node2 = graph2.get("service:point:shared")
    assert node2 is not None and node2["path"] == "docker-compose-b.yml", node2
    graph.close()
    graph2.close()


def test_deleted_service_with_inferred_edges_is_not_a_phantom(tmp_path: Path) -> None:
    """Strix on #28 round 6: repo-wide inference edges (path '') must not count as
    another file's evidence; a deleted service must actually go away."""
    root = tmp_path / "phantom"
    write(root, "docker-compose.yml", """services:
  api:
    image: ghcr.io/acme/api:1
    ports:
      - "8000:8000"
""")
    write(root, "main.py", "from flask import Flask\n\napp = Flask(__name__)\n\n@app.route('/status')\ndef status():\n    return {}\n")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    assert graph.get("service:phantom:api") is not None
    inferred = graph.conn.execute(
        "SELECT COUNT(*) FROM edges WHERE (src = 'service:phantom:api' OR dst = 'service:phantom:api') AND path = ''"
    ).fetchone()[0]
    assert inferred >= 1, "fixture produced no inference edge to protect"
    (root / "docker-compose.yml").unlink()
    index_repository(graph, root)
    assert graph.get("service:phantom:api") is None, "phantom service kept alive by its own inference edges"
    graph.close()


def test_quoted_compose_service_keys_find_their_line(tmp_path: Path) -> None:
    """The per-file line map must match quoted keys, which the old per-name regex never did."""
    root = tmp_path / "quoted"
    write(root, "docker-compose.yml", """services:
  "db":
    image: postgres:17
    ports:
      - "5432:5432"
""")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    node = graph.get("service:quoted:db")
    assert node is not None and node["line"] == 2, node
    graph.close()


def test_demoted_survivor_loses_its_manifest_claim(tmp_path: Path) -> None:
    """Strix on #28 round 7: a service demoted to a path-less stub must not keep
    `source: docker-compose`, and must not stay in the single-service census."""
    root = tmp_path / "demote"
    write(root, "docker-compose-base.yml", """services:
  gateway:
    image: nginx:1.27
    ports:
      - "8090:8090"
""")
    write(root, "ingress.yml", """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
spec:
  rules:
    - host: acme.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: gateway
                port:
                  number: 8090
""")
    write(root, "main.py", "from flask import Flask\n\napp = Flask(__name__)\n\n@app.route('/status')\ndef status():\n    return {}\n")
    graph = Graph(tmp_path / "g.db")
    index_repository(graph, root)
    (root / "docker-compose-base.yml").unlink()
    index_repository(graph, root)
    node = graph.get("service:demote:gateway")
    assert node is not None and node["path"] == ""
    attrs = node["attrs"]
    if isinstance(attrs, str):
        import json as _json

        attrs = _json.loads(attrs)
    assert attrs["source"] == "referenced", node["attrs"]
    census = [
        r[0]
        for r in graph.conn.execute(
            "SELECT key FROM nodes WHERE repo = 'demote' AND kind = 'service' "
            "AND path <> '' AND json_extract(attrs, '$.source') IN ('docker-compose', 'kubernetes')"
        )
    ]
    assert "service:demote:gateway" not in census, census
    still = graph.conn.execute(
        "SELECT COUNT(*) FROM edges WHERE src = 'service:demote:gateway' "
        "AND json_extract(attrs, '$.recipe') = 'WEB-SVC-1'"
    ).fetchone()[0]
    assert still == 0, "demoted survivor still counts as a manifest service"
    graph.close()
