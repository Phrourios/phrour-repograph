"""Infrastructure indexer for Dockerfile, Compose, Kubernetes and Terraform.

The YAML reader understands a small, documented subset: block mappings, block sequences,
single-line scalars, inline `[a, b]` lists and `|` or `>` block scalars. It does not expand
anchors, aliases, tags or multi-line flow collections. A mapping key needs a colon followed by
a space or the end of the line, as YAML requires.

Environment variable names are recorded. Environment variable values are never read into a node
or an edge. Guessed links are marked inferred and carry a confidence of 0.6 or less.

Shared nodes (images, ports, referenced dependencies) get no path. A file's edges carry its own
path, so replacing one file never drops another file's links. A shared node stays after the file
that named it is removed; only its edges go.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import Edge, Node
from . import Context

NAME = "infra"

DOCKERFILE_RE = re.compile(r"^(?:dockerfile|dockerfile\..+|.+\.dockerfile)$", re.IGNORECASE)
COMPOSE_RE = re.compile(r"^docker-compose.*\.ya?ml$", re.IGNORECASE)
YAML_SUFFIXES = {".yml", ".yaml"}
API_VERSION_RE = re.compile(r"(?m)^apiVersion:\s*\S")
KIND_RE = re.compile(r"(?m)^kind:\s*\S")

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob", "ReplicaSet"}
SERVICE_KINDS = {"Service", "Ingress", "Gateway"}
NETWORK_KINDS = {"NetworkPolicy", "NetworkAttachmentDefinition"}

TF_KIND_BY_TYPE = {
    "docker_container": "container",
    "docker_image": "image",
    "docker_network": "network",
    "aws_instance": "host",
    "google_compute_instance": "host",
    "azurerm_virtual_machine": "host",
    "aws_security_group": "network",
    "aws_vpc": "network",
    "google_compute_network": "network",
    "aws_lb": "service",
    "aws_alb": "service",
    "aws_elb": "service",
}

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TF_BLOCK_RE = re.compile(r'^\s*(resource|module|data|provider)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{')


def matches(path: Path) -> bool:
    """True only for the formats this indexer owns."""
    name = path.name
    if DOCKERFILE_RE.match(name):
        return True
    if COMPOSE_RE.match(name):
        return True
    if path.suffix == ".tf":
        return True
    if path.suffix.lower() in YAML_SUFFIXES:
        head = _head(path)
        return bool(API_VERSION_RE.search(head) and KIND_RE.search(head))
    return False


def index(path: Path, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if DOCKERFILE_RE.match(path.name):
        return _index_dockerfile(text, context, relative)
    if COMPOSE_RE.match(path.name):
        return _index_compose(text, context, relative)
    if path.suffix == ".tf":
        return _index_terraform(text, context, relative)
    return _index_kubernetes(text, context, relative)


# -- shared helpers -------------------------------------------------------------


class _Collector:
    """Deduplicates nodes by key and edges by endpoint plus kind."""

    def __init__(self, repo: str) -> None:
        self.repo = repo
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple[str, str, str], Edge] = {}

    def node(self, node: Node) -> str:
        current = self.nodes.get(node.key)
        # A node a file owns (it has a path) beats a shared stub.
        if current is None or (current.path is None and node.path is not None):
            self.nodes[node.key] = node
        return node.key

    def edge(self, edge: Edge) -> None:
        self.edges[(edge.src, edge.dst, edge.kind)] = edge

    def result(self) -> tuple[list[Node], list[Edge]]:
        nodes = [self.nodes[key] for key in sorted(self.nodes)]
        edges = [self.edges[key] for key in sorted(self.edges)]
        return nodes, edges


def _head(path: Path, limit: int = 64 * 1024) -> str:
    try:
        with path.open("rb") as handle:
            return handle.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _file_key(repo: str, relative: str) -> str:
    return f"file:{repo}:{relative}"


def _image_node(repo: str, reference: str) -> Node:
    return Node(kind="image", key=f"image:{repo}:{reference}", name=reference, repo=repo)


def _port_node(repo: str, number: int, protocol: str) -> Node:
    label = f"{number}/{protocol}"
    return Node(
        kind="port",
        key=f"port:{repo}:{label}",
        name=label,
        repo=repo,
        attrs={"number": number, "protocol": protocol},
    )


def _env_names(value) -> list[str]:
    """Collect variable names from a Compose or Kubernetes environment block."""
    names: list[str] = []
    if isinstance(value, dict):
        names.extend(str(key) for key in value)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                if isinstance(item.get("name"), str):
                    names.append(item["name"])
                else:
                    names.extend(str(key) for key in item)
            elif item is not None:
                names.append(str(item).split("=", 1)[0].strip())
    elif isinstance(value, str):
        names.append(value.split("=", 1)[0].strip())
    cleaned = {name for name in names if ENV_NAME_RE.match(name)}
    return sorted(cleaned)


def _port_number(value) -> tuple[int, str] | None:
    """Return (number, protocol) for a port literal, else None. Ranges and IPv6 are skipped."""
    protocol = "tcp"
    if isinstance(value, int):
        number = value
    elif isinstance(value, dict):
        protocol = str(value.get("protocol", "tcp")).lower()
        number = value.get("target", value.get("port", value.get("containerPort")))
        if isinstance(number, str) and number.isdigit():
            number = int(number)
        if not isinstance(number, int):
            return None
    else:
        text = str(value).strip()
        if "/" in text:
            text, protocol = text.rsplit("/", 1)
        last = text.rsplit(":", 1)[-1].strip()
        if not last.isdigit():
            return None
        number = int(last)
    if not 0 < number < 65536:
        return None
    return number, protocol


def _line_of(text: str, name: str) -> int | None:
    pattern = re.compile(rf"^\s*{re.escape(name)}:\s*$")
    for lineno, raw in enumerate(text.splitlines(), 1):
        if pattern.match(raw):
            return lineno
    return None


# -- YAML subset ----------------------------------------------------------------


class _Token:
    __slots__ = ("indent", "text", "line")

    def __init__(self, indent: int, text: str, line: int) -> None:
        self.indent = indent
        self.text = text
        self.line = line


def _strip_comment(raw: str) -> str:
    quote: str | None = None
    for position, char in enumerate(raw):
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (position == 0 or raw[position - 1] in " \t"):
            return raw[:position].rstrip()
    return raw.rstrip()


def _scan(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        if not line.strip():
            continue
        content = line.strip()
        if content in {"---", "..."}:
            continue
        indent = len(line) - len(line.lstrip(" "))
        tokens.append(_Token(indent, content, lineno))
    return tokens


def _split_flow(inner: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in inner:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
            current.append(char)
        elif char == ",":
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _scalar(text: str):
    text = text.strip()
    if not text:
        return None
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [_scalar(part) for part in _split_flow(inner)] if inner else []
    if text in {"null", "Null", "NULL", "~"}:
        return None
    if text.isdigit():
        return int(text)
    return text


def _is_item(text: str) -> bool:
    return text == "-" or text.startswith("- ")


def _is_mapping(text: str) -> bool:
    return bool(re.match(r"^[^\s][^:]*:(\s|$)", text))


def _parse_yaml(text: str):
    tokens = _scan(text)
    if not tokens:
        return {}
    value, _ = _parse_block(tokens, 0, tokens[0].indent)
    return value


def _parse_block(tokens: list[_Token], position: int, indent: int):
    if _is_item(tokens[position].text):
        return _parse_sequence(tokens, position, indent)
    return _parse_mapping(tokens, position, indent)


def _parse_mapping(tokens: list[_Token], position: int, indent: int):
    result: dict = {}
    total = len(tokens)
    while position < total and tokens[position].indent == indent and not _is_item(tokens[position].text):
        token = tokens[position]
        key, separator, rest = token.text.partition(":")
        if not separator:
            position += 1
            continue
        key = _scalar(key)
        rest = rest.strip()
        position += 1
        if rest in {"|", ">", "|-", ">-", "|+", ">+"}:
            body: list[str] = []
            while position < total and tokens[position].indent > indent:
                body.append(tokens[position].text)
                position += 1
            result[key] = "\n".join(body)
            continue
        if rest:
            result[key] = _scalar(rest)
            continue
        if position < total and tokens[position].indent > indent:
            result[key], position = _parse_block(tokens, position, tokens[position].indent)
        elif position < total and tokens[position].indent == indent and _is_item(tokens[position].text):
            result[key], position = _parse_sequence(tokens, position, indent)
        else:
            result[key] = None
    return result, position


def _parse_sequence(tokens: list[_Token], position: int, indent: int):
    result: list = []
    total = len(tokens)
    while position < total and tokens[position].indent == indent and _is_item(tokens[position].text):
        token = tokens[position]
        rest = token.text[1:].strip()
        position += 1
        if not rest:
            if position < total and tokens[position].indent > indent:
                value, position = _parse_block(tokens, position, tokens[position].indent)
            else:
                value = None
            result.append(value)
            continue
        if _is_mapping(rest):
            deeper = position < total and tokens[position].indent > indent
            child_indent = tokens[position].indent if deeper else indent + 2
            token.indent = child_indent
            token.text = rest
            value, position = _parse_mapping(tokens, position - 1, child_indent)
            result.append(value)
            continue
        result.append(_scalar(rest))
    return result, position


def _split_documents(text: str) -> list[tuple[int, str]]:
    documents: list[tuple[int, list[str]]] = []
    current: list[str] = []
    start = 1
    for lineno, raw in enumerate(text.splitlines(), 1):
        if raw.strip() in {"---", "..."}:
            if current:
                documents.append((start, current))
            current = []
            start = lineno + 1
            continue
        current.append(raw)
    if current:
        documents.append((start, current))
    return [(first, "\n".join(lines)) for first, lines in documents if "\n".join(lines).strip()]


# -- Dockerfile -----------------------------------------------------------------


def _logical_lines(text: str):
    buffer: list[str] = []
    first = 1
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not buffer:
            first = lineno
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].strip())
            continue
        buffer.append(stripped)
        yield first, " ".join(part for part in buffer if part)
        buffer = []
    if buffer:
        yield first, " ".join(part for part in buffer if part)


def _index_dockerfile(text: str, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    collector = _Collector(context.repo)
    image_key = f"image:{context.repo}:{relative}"
    file_key = _file_key(context.repo, relative)
    env: set[str] = set()
    stages: list[str] = []
    user: str | None = None

    collector.node(
        Node(
            kind="image",
            key=image_key,
            name=relative,
            repo=context.repo,
            path=relative,
            line=1,
            attrs={"build_file": relative},
        )
    )
    collector.edge(Edge(src=file_key, dst=image_key, kind="defines", path=relative, line=1))

    for lineno, line in _logical_lines(text):
        if not line or line.startswith("#"):
            continue
        instruction, _, rest = line.partition(" ")
        instruction = instruction.upper()
        rest = rest.strip()
        if instruction == "FROM":
            parts = rest.split()
            if not parts:
                continue
            reference = parts[0]
            stage = parts[2] if len(parts) >= 3 and parts[1].upper() == "AS" else None
            if stage:
                stages.append(stage)
            if reference.lower() == "scratch":
                continue
            dependency = f"dependency:{context.repo}:image:{reference}"
            collector.node(
                Node(
                    kind="dependency",
                    key=dependency,
                    name=reference,
                    repo=context.repo,
                    attrs={"source": "FROM"},
                )
            )
            collector.edge(
                Edge(
                    src=image_key,
                    dst=dependency,
                    kind="references",
                    path=relative,
                    line=lineno,
                    attrs={"base_image": reference},
                )
            )
        elif instruction in {"ENV", "ARG"}:
            if "=" in rest:
                env.update(re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=", " " + rest))
            else:
                first = rest.split()[0] if rest.split() else ""
                if ENV_NAME_RE.match(first):
                    env.add(first)
        elif instruction == "EXPOSE":
            for token in rest.split():
                spec = _port_number(token)
                if not spec:
                    continue
                number, protocol = spec
                collector.node(_port_node(context.repo, number, protocol))
                collector.edge(
                    Edge(
                        src=image_key,
                        dst=f"port:{context.repo}:{number}/{protocol}",
                        kind="exposes",
                        path=relative,
                        line=lineno,
                    )
                )
        elif instruction in {"COPY", "ADD"} and "--from=" in rest:
            source = rest.split("--from=", 1)[1].split()[0]
            if source.isdigit():
                continue
            if source in stages:
                key = f"dependency:{context.repo}:stage:{source}"
                label = f"stage:{source}"
                attrs = {"source": "build stage"}
            else:
                key = f"dependency:{context.repo}:image:{source}"
                label = source
                attrs = {"source": "COPY --from"}
            collector.node(Node(kind="dependency", key=key, name=label, repo=context.repo, attrs=attrs))
            collector.edge(
                Edge(
                    src=image_key,
                    dst=key,
                    kind="references",
                    provenance="inferred",
                    confidence=0.6,
                    path=relative,
                    line=lineno,
                    attrs={"reason": "build input", "heuristic": "copy-from-build-input"},
                )
            )
        elif instruction == "USER":
            user = rest.split()[0] if rest.split() else None

    node = collector.nodes[image_key]
    attrs = dict(node.attrs)
    attrs["env"] = sorted(env)
    if stages:
        attrs["stages"] = stages
    if user:
        attrs["user"] = user
    collector.nodes[image_key] = Node(
        kind=node.kind,
        key=node.key,
        name=node.name,
        repo=node.repo,
        path=node.path,
        line=node.line,
        attrs=attrs,
    )
    return collector.result()


# -- Compose --------------------------------------------------------------------


def _names(value) -> list[str]:
    if isinstance(value, dict):
        return [str(key) for key in value]
    if isinstance(value, list):
        return [str(item) for item in value if isinstance(item, (str, int))]
    if isinstance(value, str):
        return [value]
    return []


def _index_compose(text: str, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    collector = _Collector(context.repo)
    data = _parse_yaml(text)
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return [], []
    file_key = _file_key(context.repo, relative)

    def with_attrs(key: str, extra: dict) -> None:
        node = collector.nodes[key]
        collector.nodes[key] = Node(
            kind=node.kind,
            key=node.key,
            name=node.name,
            repo=node.repo,
            path=node.path,
            line=node.line,
            attrs={**node.attrs, **extra},
        )

    for service_name, spec in services.items():
        if not isinstance(spec, dict):
            spec = {}
        name = str(service_name)
        service_key = f"service:{context.repo}:{name}"
        line = _line_of(text, name)
        collector.node(
            Node(
                kind="service",
                key=service_key,
                name=name,
                repo=context.repo,
                path=relative,
                line=line,
                attrs={"source": "docker-compose"},
            )
        )
        collector.edge(Edge(src=file_key, dst=service_key, kind="defines", path=relative, line=line))

        image = spec.get("image")
        if isinstance(image, str) and image.strip():
            reference = image.strip()
            collector.node(_image_node(context.repo, reference))
            collector.edge(
                Edge(
                    src=service_key,
                    dst=f"image:{context.repo}:{reference}",
                    kind="references",
                    path=relative,
                    line=line,
                    attrs={"image": reference},
                )
            )

        for dependency in _names(spec.get("depends_on")):
            target = f"service:{context.repo}:{dependency}"
            collector.node(
                Node(
                    kind="service",
                    key=target,
                    name=dependency,
                    repo=context.repo,
                    attrs={"source": "referenced"},
                )
            )
            collector.edge(
                Edge(
                    src=service_key,
                    dst=target,
                    kind="depends_on",
                    path=relative,
                    line=line,
                    attrs={"declared_by": "depends_on"},
                )
            )

        ports = spec.get("ports")
        if ports is not None and not isinstance(ports, list):
            ports = [ports]
        for entry in ports or []:
            spec_port = _port_number(entry)
            if not spec_port:
                continue
            number, protocol = spec_port
            collector.node(_port_node(context.repo, number, protocol))
            collector.edge(
                Edge(
                    src=service_key,
                    dst=f"port:{context.repo}:{number}/{protocol}",
                    kind="exposes",
                    path=relative,
                    line=line,
                    attrs={"container_port": number, "protocol": protocol},
                )
            )

        env = _env_names(spec.get("environment"))
        if env:
            with_attrs(service_key, {"env": env})

        network_value = spec.get("networks")
        if isinstance(network_value, dict):
            networks = [str(key) for key in network_value]
        elif isinstance(network_value, list):
            networks = [str(item) for item in network_value if isinstance(item, str)]
        elif isinstance(network_value, str):
            networks = [network_value]
        else:
            networks = []
        for network in sorted(set(networks)):
            network_key = f"network:{context.repo}:{network}"
            collector.node(Node(kind="network", key=network_key, name=network, repo=context.repo))
            collector.edge(
                Edge(src=service_key, dst=network_key, kind="references", path=relative, line=line)
            )

        container_name = spec.get("container_name")
        if isinstance(container_name, str) and container_name.strip():
            with_attrs(service_key, {"container_name": container_name.strip()})

    return collector.result()


# -- Kubernetes -----------------------------------------------------------------


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _containers(spec: dict) -> list[dict]:
    inner = spec
    template = spec.get("template") if isinstance(spec, dict) else None
    if isinstance(template, dict) and isinstance(template.get("spec"), dict):
        inner = template["spec"]
    containers = inner.get("containers") if isinstance(inner, dict) else None
    if not isinstance(containers, list):
        return []
    return [item for item in containers if isinstance(item, dict)]


def _index_kubernetes(text: str, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    collector = _Collector(context.repo)
    file_key = _file_key(context.repo, relative)

    for start_line, document in _split_documents(text):
        data = _parse_yaml(document)
        if not isinstance(data, dict):
            continue
        kind = data.get("kind")
        api_version = data.get("apiVersion")
        metadata = data.get("metadata")
        if not isinstance(kind, str) or not isinstance(api_version, str):
            continue
        name = metadata.get("name") if isinstance(metadata, dict) else None
        if not isinstance(name, str) or not name:
            continue
        namespace = "default"
        if isinstance(metadata, dict) and isinstance(metadata.get("namespace"), str):
            namespace = metadata["namespace"]
        spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
        address = f"{namespace}/{kind}/{name}"

        if kind in SERVICE_KINDS:
            key = f"service:{context.repo}:{address}"
            collector.node(
                Node(
                    kind="service",
                    key=key,
                    name=name,
                    repo=context.repo,
                    path=relative,
                    line=start_line,
                    attrs={"source": "kubernetes", "manifest_kind": kind, "namespace": namespace},
                )
            )
            collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative, line=start_line))
            for entry in _as_list(spec.get("ports")):
                if not isinstance(entry, dict):
                    continue
                spec_port = _port_number(entry.get("port", entry.get("targetPort")))
                if not spec_port:
                    continue
                number, protocol = spec_port
                collector.node(_port_node(context.repo, number, protocol))
                collector.edge(
                    Edge(
                        src=key,
                        dst=f"port:{context.repo}:{number}/{protocol}",
                        kind="exposes",
                        path=relative,
                        line=start_line,
                        attrs={"manifest_kind": kind},
                    )
                )
        elif kind in WORKLOAD_KINDS:
            key = f"container:{context.repo}:{address}"
            containers = _containers(spec)
            env: set[str] = set()
            container_names: list[str] = []
            for container in containers:
                container_names.append(str(container.get("name", "")))
                env.update(_env_names(container.get("env")))
            attrs = {
                "source": "kubernetes",
                "manifest_kind": kind,
                "namespace": namespace,
                "containers": [item for item in container_names if item],
            }
            if env:
                attrs["env"] = sorted(env)
            if "replicas" in spec:
                attrs["replicas"] = spec["replicas"]
            collector.node(
                Node(
                    kind="container",
                    key=key,
                    name=name,
                    repo=context.repo,
                    path=relative,
                    line=start_line,
                    attrs=attrs,
                )
            )
            collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative, line=start_line))
            for container in containers:
                image = container.get("image")
                if isinstance(image, str) and image.strip():
                    reference = image.strip()
                    collector.node(_image_node(context.repo, reference))
                    collector.edge(
                        Edge(
                            src=key,
                            dst=f"image:{context.repo}:{reference}",
                            kind="references",
                            path=relative,
                            line=start_line,
                            attrs={"image": reference},
                        )
                    )
                for entry in _as_list(container.get("ports")):
                    if not isinstance(entry, dict):
                        continue
                    spec_port = _port_number(entry.get("containerPort"))
                    if not spec_port:
                        continue
                    number, protocol = spec_port
                    collector.node(_port_node(context.repo, number, protocol))
                    collector.edge(
                        Edge(
                            src=key,
                            dst=f"port:{context.repo}:{number}/{protocol}",
                            kind="exposes",
                            path=relative,
                            line=start_line,
                            attrs={"container": container.get("name", "")},
                        )
                    )
        elif kind in NETWORK_KINDS:
            key = f"network:{context.repo}:{address}"
            collector.node(
                Node(
                    kind="network",
                    key=key,
                    name=name,
                    repo=context.repo,
                    path=relative,
                    line=start_line,
                    attrs={"source": "kubernetes", "manifest_kind": kind, "namespace": namespace},
                )
            )
            collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative, line=start_line))
        else:
            key = f"dependency:{context.repo}:{address}"
            collector.node(
                Node(
                    kind="dependency",
                    key=key,
                    name=name,
                    repo=context.repo,
                    path=relative,
                    line=start_line,
                    attrs={
                        "source": "kubernetes",
                        "manifest_kind": kind,
                        "api_version": api_version,
                        "namespace": namespace,
                    },
                )
            )
            collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative, line=start_line))

    return collector.result()


# -- Terraform ------------------------------------------------------------------


def _code_lines(text: str) -> list[str]:
    """Lines with trailing comments removed, for brace counting and block bodies only."""
    stripped: list[str] = []
    for raw in text.splitlines():
        line = raw
        for marker in ("//", "#"):
            if marker in line:
                line = line.split(marker, 1)[0]
        stripped.append(line)
    return stripped


def _brace_delta(line: str) -> int:
    delta = 0
    quote: str | None = None
    for char in line:
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "{":
            delta += 1
        elif char == "}":
            delta -= 1
    return delta


def _block_bodies(lines: list[str]) -> list[tuple[int, str, str, str, str]]:
    """Return (line, section, type, name, body) for each top-level HCL block."""
    blocks: list[tuple[int, str, str, str, str]] = []
    position = 0
    total = len(lines)
    while position < total:
        match = TF_BLOCK_RE.match(lines[position])
        if not match:
            position += 1
            continue
        section, first, second = match.group(1), match.group(2), match.group(3)
        depth = _brace_delta(lines[position])
        body: list[str] = []
        cursor = position + 1
        while cursor < total and depth > 0:
            depth += _brace_delta(lines[cursor])
            if depth > 0:
                body.append(lines[cursor])
            cursor += 1
        if section == "resource":
            blocks.append((position + 1, section, first, second or "", "\n".join(body)))
        elif section in {"module", "data"}:
            blocks.append((position + 1, section, section, second or first, "\n".join(body)))
        else:
            blocks.append((position + 1, section, section, first, "\n".join(body)))
        position = cursor
    return blocks


def _terraform_node_key(context: Context, section: str, type_name: str, name: str) -> tuple[str, str]:
    if section == "resource":
        kind = TF_KIND_BY_TYPE.get(type_name, "dependency")
        return kind, f"{kind}:{context.repo}:tf:{type_name}.{name}"
    if section == "module":
        return "dependency", f"dependency:{context.repo}:tf:module.{name}"
    if section == "data":
        return "dependency", f"dependency:{context.repo}:tf:data.{type_name}.{name}"
    return "dependency", f"dependency:{context.repo}:tf:provider.{name}"


def _index_terraform(text: str, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    collector = _Collector(context.repo)
    file_key = _file_key(context.repo, relative)
    lines = _code_lines(text)
    blocks = _block_bodies(lines)
    declared: dict[str, str] = {}

    for line, section, type_name, name, _body in blocks:
        kind, key = _terraform_node_key(context, section, type_name, name)
        declared[f"{type_name}.{name}"] = key
        if section == "module":
            declared[f"module.{name}"] = key
        if section == "data":
            declared[f"data.{type_name}.{name}"] = key
        attrs = {"terraform_section": section, "terraform_type": type_name}
        collector.node(
            Node(kind=kind, key=key, name=name, repo=context.repo, path=relative, line=line, attrs=attrs)
        )
        collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative, line=line))

    for line, section, type_name, name, body in blocks:
        kind, key = _terraform_node_key(context, section, type_name, name)
        if kind == "container" or type_name == "docker_image":
            for reference in re.findall(r'^\s*image\s*=\s*"([^"]+)"', body, re.MULTILINE):
                if reference.startswith(("var.", "local.", "data.")):
                    continue
                collector.node(_image_node(context.repo, reference))
                collector.edge(
                    Edge(
                        src=key,
                        dst=f"image:{context.repo}:{reference}",
                        kind="references",
                        path=relative,
                        line=line,
                        attrs={"image": reference},
                    )
                )

        for target in re.findall(r"^\s*depends_on\s*=\s*\[([^\]]*)\]", body, re.MULTILINE):
            for item in re.findall(r"[A-Za-z_][\w.-]*\.[A-Za-z_][\w.-]*", target):
                destination = declared.get(item)
                if destination:
                    collector.edge(
                        Edge(
                            src=key,
                            dst=destination,
                            kind="depends_on",
                            path=relative,
                            line=line,
                            attrs={"declared_by": "depends_on"},
                        )
                    )

        for reference in sorted(set(re.findall(r"\b([A-Za-z_]\w*\.[A-Za-z_]\w*)\b", body))):
            destination = declared.get(reference)
            if not destination or destination == key:
                continue
            collector.edge(
                Edge(
                    src=key,
                    dst=destination,
                    kind="references",
                    path=relative,
                    line=line,
                    attrs={"terraform_reference": reference},
                )
            )

        if kind in {"container", "service"}:
            for literal in re.findall(r"^\s*(?:ports|port)\s*=\s*(\[[^\]]*\]|\d+)", body, re.MULTILINE):
                for number in re.findall(r"\d+", literal):
                    spec_port = _port_number(int(number))
                    if not spec_port:
                        continue
                    port_number, protocol = spec_port
                    collector.node(_port_node(context.repo, port_number, protocol))
                    collector.edge(
                        Edge(
                            src=key,
                            dst=f"port:{context.repo}:{port_number}/{protocol}",
                            kind="exposes",
                            path=relative,
                            line=line,
                        )
                    )
    return collector.result()
