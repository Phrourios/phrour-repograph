"""End-to-end tests for the rule and documentation indexers.

Each test builds a small repository under `tmp_path`, runs `index_repository` and reads the
result back through `Graph` queries and neighbours. The tests never touch the network.
"""

from __future__ import annotations

import json
import sys
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phrour_repograph.graph import Graph  # noqa: E402
from phrour_repograph.index import index_repository  # noqa: E402
from phrour_repograph.indexers import docs, rules  # noqa: E402

APP = "def main():\n    return 0\n"

SIGMA = """title: Suspicious PowerShell Download
id: 8f2a1c1e-1111-4a2b-9c3d-000000000001
status: test
level: high
logsource:
    product: windows
    service: powershell
detection:
    selection:
        EventID: 4104
    condition: selection
tags:
    - attack.execution
    - attack.t1071.001
"""

YARA = """rule Suspicious_Strings : malware banking
{
    meta:
        author = "analyst"
        severity = "high"
        status = "stable"
    strings:
        $a = "evil.example"
    condition:
        $a
}

rule Second_Rule
{
    strings:
        $b = "other.example"
    condition:
        $b
}
"""


def write(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def build(tmp_path: Path, files: dict[str, str], name: str = "demo"):
    root = tmp_path / name
    root.mkdir()
    for relative, text in files.items():
        write(root, relative, text)
    graph = Graph(tmp_path / f"{name}.db")
    summary = index_repository(graph, root, now="2026-11-28T00:00:00Z")
    return graph, summary, root


def keys(items) -> set[str]:
    return {item["node"]["key"] for item in items if item["node"]}


# -- rule indexer ---------------------------------------------------------------


def test_sigma_rule_defines_technique_edge(tmp_path):
    graph, _summary, _root = build(tmp_path, {"rules/download.yml": SIGMA})
    rule_key = "rule:demo:rules/download.yml"
    rule = graph.get(rule_key)
    assert rule is not None and rule["kind"] == "rule"
    assert rule["attrs"]["format"] == "sigma"

    technique = graph.get("technique:MITRE:T1071.001")
    assert technique is not None and technique["kind"] == "technique"

    targets = keys(graph.neighbors(rule_key, "out", kinds=["detects"]))
    assert "technique:MITRE:T1071.001" in targets
    assert keys(graph.neighbors(rule_key, "in", kinds=["defines"])) == {
        "file:demo:rules/download.yml"
    }
    graph.close()


def test_sigma_metadata_and_logsource(tmp_path):
    graph, _summary, _root = build(tmp_path, {"rules/download.yml": SIGMA})
    rule = graph.get("rule:demo:rules/download.yml")
    assert rule["attrs"]["id"] == "8f2a1c1e-1111-4a2b-9c3d-000000000001"
    assert rule["attrs"]["level"] == "high"
    assert rule["attrs"]["status"] == "test"
    assert rule["attrs"]["logsource"] == {"product": "windows", "service": "powershell"}
    assert graph.file_record("demo", "rules/download.yml")["indexer"] == "rules"
    graph.close()


def test_yara_rules_and_tags(tmp_path):
    graph, _summary, _root = build(tmp_path, {"rules/sample.yar": YARA})
    first = graph.get("rule:demo:rules/sample.yar#Suspicious_Strings")
    second = graph.get("rule:demo:rules/sample.yar#Second_Rule")
    assert first is not None and second is not None
    assert first["attrs"]["level"] == "high"
    assert "banking" in first["attrs"]["tags"]
    assert graph.get("rule:demo:rules/sample.yar#Second_Rule")["attrs"]["format"] == "yara"
    graph.close()


def test_plain_yaml_is_not_a_rule_file(tmp_path):
    graph, _summary, _root = build(
        tmp_path,
        {
            "config.yml": "title: plain config\nvalue: 1\n",
            "rules/real.yml": SIGMA,
        },
    )
    assert graph.file_record("demo", "config.yml")["indexer"] == "base"
    assert graph.query(kind="rule", repo="demo")
    assert len(graph.query(kind="rule", repo="demo")) == 1
    graph.close()


def test_matches_is_strict(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    plain = write(root, "notes.yml", "title: notes\nvalue: 1\n")
    sigma = write(root, "sigma.yaml", SIGMA)
    yara = write(root, "rule.yar", YARA)
    assert rules.matches(sigma) is True
    assert rules.matches(yara) is True
    assert rules.matches(plain) is False
    assert rules.matches(write(root, "readme.md", "# hi\n")) is False


# -- docs indexer ---------------------------------------------------------------


def test_doc_documents_existing_file(tmp_path):
    graph, _summary, _root = build(
        tmp_path,
        {
            "README.md": "# Demo\n\nThe entry point is `src/app.py`.\n",
            "src/app.py": APP,
        },
    )
    doc_key = "doc:demo:README.md"
    assert graph.get(doc_key)["attrs"]["title"] == "Demo"
    targets = keys(graph.neighbors(doc_key, "out", kinds=["documents"]))
    assert "file:demo:src/app.py" in targets
    graph.close()


def test_doc_references_other_doc(tmp_path):
    graph, _summary, _root = build(
        tmp_path,
        {
            "README.md": "# Demo\n\nSee [the guide](docs/guide.md) for details.\n",
            "docs/guide.md": "# Guide\n\nNothing to see.\n",
        },
    )
    targets = keys(graph.neighbors("doc:demo:README.md", "out", kinds=["references"]))
    assert targets == {"doc:demo:docs/guide.md"}
    assert graph.get("doc:demo:docs/guide.md") is not None
    graph.close()


def test_doc_skips_fenced_code_and_missing_paths(tmp_path):
    graph, _summary, _root = build(
        tmp_path,
        {
            "README.md": (
                "# Demo\n\n"
                "```bash\n"
                "cat src/app.py\n"
                "```\n\n"
                "The file `src/missing.py` is not here.\n"
                "Nor is [gone](docs/gone.md).\n"
            ),
            "src/app.py": APP,
        },
    )
    doc_key = "doc:demo:README.md"
    assert graph.neighbors(doc_key) == []
    graph.close()


def test_doc_ignores_urls_and_escaping_paths(tmp_path):
    graph, _summary, _root = build(
        tmp_path,
        {
            "README.md": (
                "# Demo\n\n"
                "Read https://example.com/remote.py and ../../etc/passwd.\n"
                "Also [outside](../outside.md).\n"
            ),
        },
    )
    doc_key = "doc:demo:README.md"
    assert graph.neighbors(doc_key) == []
    assert docs.matches(Path("README.md")) is True
    assert docs.matches(Path("README.txt")) is False
    graph.close()


# -- end to end -----------------------------------------------------------------


def test_summary_counts_nodes_and_edges(tmp_path):
    graph, summary, _root = build(
        tmp_path,
        {
            "rules/download.yml": SIGMA,
            "README.md": "# Demo\n\nSee [rules](rules/download.yml).\n",
        },
    )
    assert summary.files == 2
    assert summary.indexed == 2
    stats = graph.stats()
    assert stats["nodes"]["rule"] == 1
    assert stats["nodes"]["technique"] == 1
    assert stats["nodes"]["doc"] == 1
    assert stats["edges"]["detects"] == 1
    assert stats["edges"]["documents"] == 1
    graph.close()


# -- infrastructure indexer -----------------------------------------------------

DOCKERFILE = """FROM python:3.12-slim AS base
ENV APP_ENV=super-secret-value PATH=/app
EXPOSE 8000/tcp
USER app
"""

COMPOSE = """services:
  web:
    image: nginx:1.25
    container_name: demo-web
    ports:
      - "8080:80"
    depends_on:
      - db
    environment:
      - APP_MODE=super-secret-value
      - DB_PASSWORD=super-secret-value
    networks:
      - backend
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: super-secret-value
"""

KUBERNETES = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: api
          image: registry.example/api:1.0
          env:
            - name: API_TOKEN
              value: super-secret-value
          ports:
            - containerPort: 8000
---
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: prod
spec:
  ports:
    - port: 80
      targetPort: 8000
"""

TERRAFORM = """provider "aws" {
  region = "us-east-1"
}

resource "aws_vpc" "main" {
  cidr_block = "192.168.0.0/16"
}

resource "aws_instance" "web" {
  ami        = "ami-123"
  subnet_id  = aws_vpc.main.id
  depends_on = [aws_vpc.main]
}

resource "docker_container" "app" {
  image = "nginx:1.25"
  ports = [8080]
}
"""


def test_dockerfile_image_ports_and_env_names(tmp_path):
    graph, _summary, _root = build(tmp_path, {"svc/Dockerfile": DOCKERFILE})
    image = graph.get("image:demo:svc/Dockerfile")
    assert image is not None and image["kind"] == "image"
    assert image["attrs"]["env"] == ["APP_ENV", "PATH"]
    assert image["attrs"]["user"] == "app"
    targets = keys(graph.neighbors(image["key"], "out", kinds=["references"]))
    assert "dependency:demo:image:python:3.12-slim" in targets
    ports = keys(graph.neighbors(image["key"], "out", kinds=["exposes"]))
    assert ports == {"port:demo:8000/tcp"}
    assert "super-secret-value" not in json.dumps(graph.export())
    graph.close()


def test_compose_services_dependencies_and_ports(tmp_path):
    graph, _summary, _root = build(tmp_path, {"docker-compose.yml": COMPOSE})
    web = graph.get("service:demo:web")
    db = graph.get("service:demo:db")
    assert web is not None and db is not None
    assert web["attrs"]["container_name"] == "demo-web"
    assert web["attrs"]["env"] == ["APP_MODE", "DB_PASSWORD"]
    assert keys(graph.neighbors("service:demo:web", "out", kinds=["depends_on"])) == {"service:demo:db"}
    assert keys(graph.neighbors("service:demo:web", "out", kinds=["exposes"])) == {"port:demo:80/tcp"}
    assert keys(graph.neighbors("service:demo:web", "out", kinds=["references"])) >= {
        "image:demo:nginx:1.25",
        "network:demo:backend",
    }
    assert json.dumps(graph.export()).count("super-secret-value") == 0
    graph.close()


def test_kubernetes_multidocument(tmp_path):
    graph, _summary, _root = build(tmp_path, {"k8s/app.yaml": KUBERNETES})
    container = graph.get("container:demo:prod/Deployment/api")
    service = graph.get("service:demo:prod/Service/api")
    assert container is not None and container["attrs"]["replicas"] == 2
    assert container["attrs"]["env"] == ["API_TOKEN"]
    assert service is not None and service["attrs"]["manifest_kind"] == "Service"
    assert keys(graph.neighbors(container["key"], "out", kinds=["references"])) == {
        "image:demo:registry.example/api:1.0"
    }
    assert keys(graph.neighbors(container["key"], "out", kinds=["exposes"])) == {"port:demo:8000/tcp"}
    assert keys(graph.neighbors(service["key"], "out", kinds=["exposes"])) == {"port:demo:80/tcp"}
    assert graph.file_record("demo", "k8s/app.yaml")["indexer"] == "infra"
    assert "super-secret-value" not in json.dumps(graph.export())
    graph.close()


def test_terraform_resources_references_and_image(tmp_path):
    graph, _summary, _root = build(tmp_path, {"infra/main.tf": TERRAFORM})
    host = graph.get("host:demo:tf:aws_instance.web")
    vpc = graph.get("network:demo:tf:aws_vpc.main")
    container = graph.get("container:demo:tf:docker_container.app")
    assert host is not None and vpc is not None and container is not None
    assert keys(graph.neighbors(host["key"], "out", kinds=["depends_on"])) == {vpc["key"]}
    assert vpc["key"] in keys(graph.neighbors(host["key"], "out", kinds=["references"]))
    assert keys(graph.neighbors(container["key"], "out", kinds=["references"])) == {"image:demo:nginx:1.25"}
    assert keys(graph.neighbors(container["key"], "out", kinds=["exposes"])) == {"port:demo:8080/tcp"}
    assert graph.file_record("demo", "infra/main.tf")["indexer"] == "infra"
    graph.close()


def test_infra_matches_is_strict(tmp_path):
    from phrour_repograph.indexers import infra

    root = tmp_path / "repo"
    root.mkdir()
    assert infra.matches(write(root, "Dockerfile", DOCKERFILE)) is True
    assert infra.matches(write(root, "svc/Dockerfile.dev", DOCKERFILE)) is True
    assert infra.matches(write(root, "docker-compose.yml", COMPOSE)) is True
    assert infra.matches(write(root, "main.tf", TERRAFORM)) is True
    assert infra.matches(write(root, "k8s/app.yaml", KUBERNETES)) is True
    assert infra.matches(write(root, "values.yaml", "replicas: 2\nname: demo\n")) is False
    assert infra.matches(write(root, "half.yaml", "apiVersion: v1\nmetadata:\n  name: x\n")) is False
    assert infra.matches(write(root, "sigma.yml", SIGMA)) is False


def test_full_repository_summary(tmp_path):
    graph, summary, _root = build(
        tmp_path,
        {
            "Dockerfile": DOCKERFILE,
            "docker-compose.yml": COMPOSE,
            "k8s/app.yaml": KUBERNETES,
            "infra/main.tf": TERRAFORM,
            "rules/download.yml": SIGMA,
            "README.md": "# Demo\n\nRuns from `Dockerfile` and [the rules](rules/download.yml).\n",
        },
    )
    assert summary.files == 6
    assert summary.indexed == 6
    stats = graph.stats()
    assert stats["nodes"]["image"] >= 3
    assert stats["nodes"]["service"] >= 3
    assert stats["edges"]["depends_on"] >= 2
    assert stats["edges"]["exposes"] >= 4
    assert graph.file_record("demo", "README.md")["indexer"] == "docs"
    graph.close()


# -- path canonicalisation collisions (Strix finding 2026-12-03) ----------------


@pytest.mark.skipif(sys.platform != "linux", reason="NTFS and APFS refuse these filenames; the attack is POSIX-only")
def test_backslash_collision_is_refused(tmp_path):
    graph, summary, root = build(
        tmp_path,
        {"a/b.py": "def keep(): pass\n", "a\\b.py": "def hidden(): pass\n"},
        name="clash",
    )
    assert summary.indexed == 1 and summary.failed == 1
    joined = " ".join(summary.errors)
    assert "collision" in joined and "a\\\\b.py" in joined and "a/b.py" in joined
    paths = {r[0] for r in graph.conn.execute("select path from nodes where kind='file'")}
    assert "a/b.py" in paths and sum(1 for p in paths if p == "a/b.py") == 1
    # The refused file is retried, never cached as indexed: the warning repeats.
    again = index_repository(graph, root, now="2026-11-28T00:00:00Z")
    assert again.failed == 1 and any("collision" in e for e in again.errors)


@pytest.mark.skipif(sys.platform != "linux", reason="APFS is normalisation-insensitive; twins cannot coexist there")
def test_nfc_nfd_twin_collision_is_refused(tmp_path):
    graph, summary, _root = build(
        tmp_path,
        {"\u00e9.py": "nfc = 1\n", "e\u0301.py": "nfd = 1\n"},
        name="twins",
    )
    assert summary.failed == 1 and any("collision" in e for e in summary.errors)
    paths = {r[0] for r in graph.conn.execute("select path from nodes where kind='file'")}
    py = [p for p in paths if p.endswith(".py")]
    assert len(py) == 1 and unicodedata.is_normalized("NFC", py[0])
