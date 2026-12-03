"""Hostile and advanced IaC inputs: the run survives, the facts land, nothing hangs."""

from __future__ import annotations

import json

import pytest

from phrour_repograph.graph import Graph
from phrour_repograph.index import index_repository
from phrour_repograph.cli import main


@pytest.fixture()
def corpus(tmp_path):
    root = tmp_path / "iac"
    root.mkdir(parents=True)
    (root / "rules").mkdir()
    (root / "deep.yml").write_text(
        "".join(f"{'  ' * i}level{i}:\n" for i in range(1, 200)) + "kind: X\napiVersion: v1\n",
        encoding="utf-8",
    )
    (root / "anchors.yaml").write_text(
        "apiVersion: v1\nkind: List\ncommon: &base\n  a: 1\nitems:\n  - <<: *base\n    b: 2\n",
        encoding="utf-8",
    )
    (root / "garbage.yml").write_bytes(b"\x00\xff\xfe" * 5000 + b"apiVersion: v1\nkind: Pod\n")
    (root / "app.tf").write_text(
        'resource "aws_instance" "web" {\n'
        '  ami = "ami-123"\n'
        '  user_data = <<-EOS\n'
        '    #!/bin/bash\n'
        '    echo "braces { } inside heredoc"\n'
        '    if [ -f x ]; then image = "fake:0.1"\n'
        "    fi\n"
        "  EOS\n"
        "  ingress {\n"
        "    from_port = 443\n"
        "    to_port   = 443\n"
        "  }\n"
        "}\n\n"
        'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n}\n\n'
        'resource "aws_instance" "worker" {\n'
        '  for_each = var.clusters\n'
        "  subnet   = aws_s3_bucket.logs.bucket\n"
        "}\n\n"
        'variable "db_password" {\n  default = "hunter2-secret"\n}\n\n'
        'variable "region" {\n  default = "us-east-1"\n}\n',
        encoding="utf-8",
    )
    (root / "template.yaml").write_text(
        "AWSTemplateFormatVersion: '2010-09-09'\n"
        "Conditions:\n"
        "  ProdEnv: !Equals [ !Ref Env, prod ]\n"
        "Resources:\n"
        "  WebServer:\n"
        "    Type: AWS::EC2::Instance\n"
        "    Properties:\n"
        "      ImageId: ami-1\n"
        "      BlockDeviceMapping:\n"
        "        Fn::If: [ProdEnv, {VolumeSize: 100}, {VolumeSize: 10}]\n"
        "  Bucket:\n"
        "    Type: AWS::S3::Bucket\n"
        "    Condition: ProdEnv\n",
        encoding="utf-8",
    )
    (root / "rules" / "detect.semgrep.yaml").write_text(
        "rules:\n"
        "  - id: dangerous-eval\n"
        "    severity: ERROR\n"
        "    languages: [python]\n"
        "    message: eval is dangerous\n"
        "    metadata:\n"
        "      tags:\n"
        "        - attack.t1059\n"
        "    pattern: eval(...)\n"
        "  - id: weak-hash\n"
        "    severity: WARNING\n"
        "    languages: [python]\n"
        "    pattern: md5(...)\n",
        encoding="utf-8",
    )
    return root


def index_corpus(tmp_path, root):
    store = Graph(tmp_path / "graph.db")
    summary = index_repository(store, root, now="2026-12-03T00:00:00Z")
    return store, summary


def test_hostile_files_fail_alone(corpus, tmp_path):
    store, summary = index_corpus(tmp_path, corpus)
    # deep.yml and anchors.yaml fail with clear errors; garbage.yml must only survive.
    assert summary.failed == 2
    joined = " ".join(summary.errors)
    assert "deep.yml" in joined
    assert "anchors.yaml" in joined
    # the healthy files in the same run are still indexed
    assert store.query(path="app.tf")
    assert store.query(path="template.yaml")
    store.close()


def test_deep_yaml_raises_cleanly(corpus, tmp_path):
    from phrour_repograph.indexers import ParseError
    from phrour_repograph.indexers.infra import _parse_yaml

    text = "".join(f"{'  ' * i}level{i}:\n" for i in range(1, 200))
    with pytest.raises(ParseError):
        _parse_yaml(text)


def test_anchors_rejected(corpus, tmp_path):
    from phrour_repograph.indexers import ParseError
    from phrour_repograph.indexers.infra import _parse_yaml

    with pytest.raises(ParseError):
        _parse_yaml("common: &base\n  a: 1\nitems:\n  - <<: *base\n    b: 2\n")


def test_heredoc_cannot_move_block_boundaries(corpus, tmp_path):
    store, _ = index_corpus(tmp_path, corpus)
    web = store.get("host:iac:tf:aws_instance.web")
    assert web is not None
    # the fake image line inside the heredoc must not create an image edge from web
    images = [
        row
        for row in store.conn.execute(
            "SELECT dst FROM edges WHERE src=? AND kind='references'", ("host:iac:tf:aws_instance.web",)
        )
    ]
    assert not any("fake" in row["dst"] for row in images)
    # the nested ingress block with equal from/to ports exposes 443/tcp
    exposes = [
        row["dst"]
        for row in store.conn.execute(
            "SELECT dst FROM edges WHERE src=? AND kind='exposes'", ("host:iac:tf:aws_instance.web",)
        )
    ]
    assert "port:iac:443/tcp" in exposes
    store.close()


def test_for_each_edges_are_heuristic(corpus, tmp_path):
    store, _ = index_corpus(tmp_path, corpus)
    worker = store.get("host:iac:tf:aws_instance.worker")
    assert worker["attrs"]["dynamic"] is True
    edge = store.conn.execute(
        "SELECT provenance, confidence, attrs FROM edges WHERE src=? AND dst=? AND kind='references'",
        ("host:iac:tf:aws_instance.worker", "dependency:iac:tf:aws_s3_bucket.logs"),
    ).fetchone()
    assert edge["provenance"] == "inferred"
    assert edge["confidence"] == 0.7
    assert json.loads(edge["attrs"])["heuristic"] == "for-each-dynamic-expansion"
    store.close()


def test_variable_defaults_never_store_values(corpus, tmp_path):
    store, _ = index_corpus(tmp_path, corpus)
    secret = store.get("dependency:iac:tf:var.db_password")
    plain = store.get("dependency:iac:tf:var.region")
    assert secret["attrs"]["default_literal"] is True
    assert plain["attrs"]["default_literal"] is True
    dump = json.dumps(store.export())
    assert "hunter2-secret" not in dump
    assert "us-east-1" not in dump
    store.close()


def test_cloudformation_conditions_and_refs(corpus, tmp_path):
    store, _ = index_corpus(tmp_path, corpus)
    condition = store.get("control:iac:cfn-cond:ProdEnv")
    assert condition["kind"] == "control"
    bucket = store.get("dependency:iac:cfn:Bucket")
    assert bucket is not None
    edge = store.conn.execute(
        "SELECT attrs FROM edges WHERE src=? AND dst=? AND kind='references'",
        ("host:iac:cfn:WebServer", "control:iac:cfn-cond:ProdEnv"),
    ).fetchone()
    assert json.loads(edge["attrs"])["via"] == "Fn::If"
    edge = store.conn.execute(
        "SELECT attrs FROM edges WHERE src=? AND dst=? AND kind='references'",
        ("dependency:iac:cfn:Bucket", "control:iac:cfn-cond:ProdEnv"),
    ).fetchone()
    assert json.loads(edge["attrs"])["via"] == "Condition"
    store.close()


def test_semgrep_severity_and_technique(corpus, tmp_path):
    store, _ = index_corpus(tmp_path, corpus)
    rule = store.get("rule:iac:rules/detect.semgrep.yaml#dangerous-eval")
    assert rule is not None
    assert rule["attrs"]["level"] == "ERROR"
    assert rule["attrs"]["format"] == "semgrep"
    detects = store.conn.execute(
        "SELECT dst FROM edges WHERE src=? AND kind='detects'", (rule["key"],)
    ).fetchall()
    assert [row["dst"] for row in detects] == ["technique:MITRE:T1059"]
    weak = store.get("rule:iac:rules/detect.semgrep.yaml#weak-hash")
    assert weak["attrs"]["level"] == "WARNING"
    store.close()


def test_cli_reports_parse_failures(corpus, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code = main(["--db", "g.db", "index", str(corpus)])
    assert code == 0
    out = capsys.readouterr().err
    assert "failed to parse" in out
    main(["--db", "g.db", "index", str(corpus), "--verbose"])
    err = capsys.readouterr().err
    assert "parse error:" in err and "anchors.yaml" in err
