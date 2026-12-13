"""Infrastructure indexer for Dockerfile, Compose, Kubernetes and Terraform.

The YAML reader understands a small, documented subset: block mappings, block sequences,
single-line scalars, inline `[a, b]` lists and `|` or `>` block scalars. Anchors, aliases and
merge keys are rejected with a clear ParseError instead of being half-parsed; nesting is capped
at 64 levels and the token count at 400,000, so a hostile file fails alone. A mapping key needs
a colon followed by a space or the end of the line, as YAML requires.

Terraform is scanned structurally: comments, quoted strings and heredocs cannot move block
boundaries; nested blocks, `for_each` and `variable` defaults are understood (default values
are never stored, only their presence). CloudFormation templates (YAML or JSON) contribute
resource and condition nodes with `Ref`, `Fn::GetAtt`, `Fn::If` and `Condition` edges.

Environment variable names are recorded. Environment variable values are never read into a node
or an edge. Guessed links are marked inferred and carry a confidence of 0.6 or less.

Shared nodes (images, ports, referenced dependencies) get no path. A file's edges carry its own
path, so replacing one file never drops another file's links. A shared node stays after the file
that named it is removed; only its edges go.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..model import Edge, Node
from . import Context, ParseError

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
CFN_MARKER = "AWSTemplateFormatVersion"
MAX_YAML_DEPTH = 64
MAX_YAML_TOKENS = 400_000


def matches(path: Path) -> bool:
    """True only for the formats this indexer owns."""
    name = path.name
    if DOCKERFILE_RE.match(name):
        return True
    if COMPOSE_RE.match(name):
        return True
    if path.suffix == ".tf":
        return True
    if path.suffix.lower() in YAML_SUFFIXES | {".json"}:
        head = _head(path)
        if CFN_MARKER in head:
            return True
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
    if path.suffix.lower() == ".json" or CFN_MARKER in text or re.search(r"(?m)^Resources:\s*$", text):
        nodes, edges = _index_cloudformation(text, context, relative)
        if nodes or edges:
            return nodes, edges
    return _index_kubernetes(text, context, relative)


def _ingress_endpoints(collector: "_Collector", context: Context, relative: str, start_line: int, spec: dict) -> None:
    """Turn Ingress rules into endpoint nodes routed to their backend service (WEB-K8S-1).

    A rule path is a literal network entry point, so the node is observed data; which
    Service answers it is written in the manifest too. The backend is named plainly
    (`gateway`) while the Kubernetes indexer keys Services by `namespace/Service/name`, so
    the edge points at the plain key and `index.py` folds the stub onto the real node when
    exactly one matches.
    """
    for rule in _as_list(spec.get("rules")):
        if not isinstance(rule, dict):
            continue
        http = rule.get("http")
        if not isinstance(http, dict):
            continue
        host = rule.get("host")
        for entry in _as_list(http.get("paths")):
            if not isinstance(entry, dict):
                continue
            path = entry.get("path")
            if not isinstance(path, str) or not path.strip():
                continue
            backend = entry.get("backend")
            backend = backend if isinstance(backend, dict) else {}
            service = backend.get("service")
            service = service if isinstance(service, dict) else {}
            name = service.get("name") or backend.get("serviceName") or entry.get("serviceName")
            if not isinstance(name, str) or not name.strip():
                continue
            name = name.strip()
            attrs: dict = {"method": "ANY", "path": path, "framework": "k8s-ingress", "recipe": "WEB-K8S-1"}
            path_type = entry.get("pathType")
            if isinstance(path_type, str):
                attrs["path_type"] = path_type
            if isinstance(host, str):
                attrs["host"] = host
            endpoint = f"endpoint:{context.repo}:ANY {path.strip()}"
            collector.node(
                Node(
                    kind="endpoint",
                    key=endpoint,
                    name=f"ANY {path.strip()}",
                    repo=context.repo,
                    path=relative,
                    line=start_line,
                    attrs=attrs,
                )
            )
            collector.edge(
                Edge(
                    src=f"file:{context.repo}:{relative}",
                    dst=endpoint,
                    kind="defines",
                    path=relative,
                    line=start_line,
                    attrs={"recipe": "WEB-K8S-1"},
                )
            )
            service_key = f"service:{context.repo}:{name}"
            collector.node(
                Node(
                    kind="service",
                    key=service_key,
                    name=name,
                    repo=context.repo,
                    attrs={"source": "referenced"},
                )
            )
            collector.edge(
                Edge(
                    src=endpoint,
                    dst=service_key,
                    kind="routes_to",
                    path=relative,
                    line=start_line,
                    attrs={"recipe": "WEB-K8S-1"},
                )
            )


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


def _port_mapping(value) -> dict:
    """The host side of a Compose port mapping: `127.0.0.1:8080:8080` names an address and a port.

    Compose publishes what `ports:` lists. `8080` publishes container 8080 on every address with a
    host port the runtime picks, `8080:8080` names the host port, and `127.0.0.1:8080:8080` names
    the address too. A range or an IPv6 address is reported with no host side rather than guessed,
    which is what `_port_number` does with the port itself. The declared inventory needs this, so
    the hub can tell a published port from one the file keeps inside the network.
    """
    if isinstance(value, int):
        return {}
    if isinstance(value, dict):
        mapping = {}
        host_ip = value.get("host_ip")
        if isinstance(host_ip, str) and host_ip.strip():
            mapping["host_ip"] = host_ip.strip()
        published = value.get("published", value.get("host_port"))
        if isinstance(published, str) and published.isdigit():
            published = int(published)
        if isinstance(published, int) and 0 < published < 65536:
            mapping["host_port"] = published
        return mapping
    text = str(value).strip()
    if text.startswith("[") or "[" in text:  # an IPv6 host: not guessed here
        return {}
    if "/" in text:
        text = text.rsplit("/", 1)[0]
    parts = [part.strip() for part in text.split(":")]
    if len(parts) == 2:
        host, _container = parts
    elif len(parts) >= 3:
        host_ip, host, _container = parts[-3], parts[-2], parts[-1]
    else:
        return {}
    mapping: dict = {}
    if len(parts) >= 3 and host_ip:
        mapping["host_ip"] = host_ip
    if host.isdigit():
        number = int(host)
        if 0 < number < 65536:
            mapping["host_port"] = number
    return mapping


_MAPPING_KEY_RE = re.compile(r'^\s*(?:"([^"]+)"|([^":#\s]+))\s*:\s*$')


def _first_lines(text: str) -> dict[str, int]:
    """First line of every mapping key in one pass, quoted or plain.

    Replacing a per-name rescan of the whole file: a manifest with many services
    was quadratic, and a quoted key (`"db":`) never matched and always scanned to
    end of file.
    """
    lines: dict[str, int] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        match = _MAPPING_KEY_RE.match(raw)
        if not match:
            continue
        key = match.group(1) if match.group(1) is not None else match.group(2)
        lines.setdefault(key, lineno)
    return lines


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
        if len(tokens) > MAX_YAML_TOKENS:
            raise ParseError(f"file has more than {MAX_YAML_TOKENS} YAML tokens")
    return tokens


def _reject_anchor(text: str) -> None:
    """Anchors, aliases and merge keys are documented as unsupported; fail, never half-parse."""
    if re.match(r"^(&|\*)[A-Za-z_][\w.-]*$", text) or text == "<<" or text.startswith("<<:"):
        raise ParseError(
            "YAML anchors, aliases or merge keys are not supported; rewrite the file with plain values"
        )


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


def _split_key(text: str) -> tuple[str, str] | None:
    """Split `key: value` at the first colon followed by a space or end, as YAML requires.

    A colon inside the key (`Fn::If`, `!Ref x`) is not a separator. None when the line has
    no mapping on it.
    """
    quote: str | None = None
    for position, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            continue
        if char == ":" and (position + 1 == len(text) or text[position + 1] in " \t"):
            return text[:position], text[position + 1 :].strip()
    return None


def _is_mapping(text: str) -> bool:
    return bool(re.match(r"^[^\s][^:]*:(\s|$)", text))


def _parse_yaml(text: str):
    tokens = _scan(text)
    if not tokens:
        return {}
    value, _ = _parse_block(tokens, 0, tokens[0].indent, 0)
    return value


def _parse_block(tokens: list[_Token], position: int, indent: int, depth: int):
    if depth > MAX_YAML_DEPTH:
        raise ParseError(f"YAML nesting deeper than {MAX_YAML_DEPTH} levels")
    if _is_item(tokens[position].text):
        return _parse_sequence(tokens, position, indent, depth)
    return _parse_mapping(tokens, position, indent, depth)


def _parse_mapping(tokens: list[_Token], position: int, indent: int, depth: int):
    result: dict = {}
    total = len(tokens)
    while position < total and tokens[position].indent == indent and not _is_item(tokens[position].text):
        token = tokens[position]
        split = _split_key(token.text)
        if split is None:
            position += 1
            continue
        key, rest = split
        _reject_anchor(key.strip())
        key = _scalar(key)
        _reject_anchor(rest)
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
            result[key], position = _parse_block(tokens, position, tokens[position].indent, depth + 1)
        elif position < total and tokens[position].indent == indent and _is_item(tokens[position].text):
            result[key], position = _parse_sequence(tokens, position, indent, depth + 1)
        else:
            result[key] = None
    return result, position


def _parse_sequence(tokens: list[_Token], position: int, indent: int, depth: int):
    result: list = []
    total = len(tokens)
    while position < total and tokens[position].indent == indent and _is_item(tokens[position].text):
        token = tokens[position]
        rest = token.text[1:].strip()
        _reject_anchor(rest)
        position += 1
        if not rest:
            if position < total and tokens[position].indent > indent:
                value, position = _parse_block(tokens, position, tokens[position].indent, depth + 1)
            else:
                value = None
            result.append(value)
            continue
        if _is_mapping(rest) and rest.rstrip().endswith(":"):
            # `- key:` with nothing after the colon. The item's own mapping starts at
            # its content column (first byte after the dash): keys at that column are
            # the item's siblings, and only a block indented PAST it belongs to `key`.
            # Common in Kubernetes: `- http:` owning a deeper `paths:` list, and
            # `- name:` followed by its `port:` sibling.
            key = _scalar(rest.rstrip()[:-1])
            if key.endswith(":"):
                result.append(_scalar(rest))
                continue
            after_dash = token.text[1:]
            content = token.indent + 1 + (len(after_dash) - len(after_dash.lstrip()))
            value = None
            block_indent = None
            if position < total and tokens[position].indent > content:
                block_indent = tokens[position].indent
                value, position = _parse_block(tokens, position, block_indent, depth + 1)
            item = {key: value}
            if (
                position < total
                and indent < tokens[position].indent
                and not _is_item(tokens[position].text)
                and (tokens[position].indent <= content or (block_indent is not None and tokens[position].indent < block_indent))
            ):
                siblings, position = _parse_mapping(tokens, position, tokens[position].indent, depth + 1)
                item.update(siblings)
            result.append(item)
            continue
        if _is_mapping(rest):
            deeper = position < total and tokens[position].indent > indent
            child_indent = tokens[position].indent if deeper else indent + 2
            token.indent = child_indent
            token.text = rest
            value, position = _parse_mapping(tokens, position - 1, child_indent, depth + 1)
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

    first_lines = _first_lines(text)
    for service_name, spec in services.items():
        if not isinstance(spec, dict):
            spec = {}
        name = str(service_name)
        service_key = f"service:{context.repo}:{name}"
        line = first_lines.get(name)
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
            attrs: dict = {"container_port": number, "protocol": protocol}
            attrs.update(_port_mapping(entry))  # host_ip and host_port, when the file names them
            collector.node(_port_node(context.repo, number, protocol))
            collector.edge(
                Edge(
                    src=service_key,
                    dst=f"port:{context.repo}:{number}/{protocol}",
                    kind="exposes",
                    path=relative,
                    line=line,
                    attrs=attrs,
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
            if kind == "Ingress":
                _ingress_endpoints(collector, context, relative, start_line, spec)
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

# Terraform and HCL are read with a line-based structural scanner. Comments (`#`, `//`,
# `/* */`), quoted strings and heredocs (`<<EOF`, `<<-EOF`, `<<"EOF"`) are honoured, so a
# brace inside a string or a heredoc can never move a block boundary. Nested blocks,
# `for_each`/`count` and `variable` defaults are understood. A variable's default value is
# never stored: only the fact that a default exists, so a committed secret cannot enter the
# graph as a node attribute.

TF_MAX_DEPTH = 64
_HEREDOC_RE = re.compile(r"<<(-?)\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s*$")


class _TfBlock:
    __slots__ = ("words", "line", "attrs", "children", "body")

    def __init__(self, words: list[str], line: int) -> None:
        self.words = words
        self.line = line
        self.attrs: dict[str, str] = {}
        self.children: list[_TfBlock] = []
        self.body: list[str] = []


def _tf_unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _tf_words(text: str) -> list[str]:
    """Whitespace-split a line, keeping quoted labels (resource "aws_instance" "web")."""
    words: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in text:
        if quote:
            current.append(char)
            if char == quote:
                words.append(_tf_unquote("".join(current)))
                current = []
                quote = None
            continue
        if char in "\"'":
            quote = char
            current.append(char)
            continue
        if char.isspace():
            if current:
                words.append("".join(current))
                current = []
            continue
        current.append(char)
    if current:
        words.append("".join(current))
    return words


def _tf_mask(text: str) -> str:
    """Blank out quoted spans so brace and bracket counting ignores string content."""
    out: list[str] = []
    quote: str | None = None
    for char in text:
        if quote:
            out.append(" ")
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            out.append(" ")
            continue
        out.append(char)
    return "".join(out)


def _tf_strip(text: str) -> list[tuple[int, str]]:
    """(lineno, code) per line with comments removed; strings kept, heredocs kept raw."""
    lines: list[tuple[int, str]] = []
    in_block_comment = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw
        if in_block_comment:
            if "*/" in line:
                in_block_comment = False
                line = line.split("*/", 1)[1]
            else:
                lines.append((lineno, ""))
                continue
        out: list[str] = []
        quote: str | None = None
        position = 0
        while position < len(line):
            char = line[position]
            if quote:
                out.append(char)
                if char == "\\" and quote == '"' and position + 1 < len(line):
                    out.append(line[position + 1])
                    position += 2
                    continue
                if char == quote:
                    quote = None
                position += 1
                continue
            if char in "\"'":
                quote = char
                out.append(char)
                position += 1
                continue
            if char == "#" or line.startswith("//", position):
                break
            if line.startswith("/*", position):
                rest = line[position + 2 :]
                if "*/" in rest:
                    line = "".join(out) + rest.split("*/", 1)[1]
                    out = []
                    position = 0
                    continue
                in_block_comment = True
                break
            out.append(char)
            position += 1
        lines.append((lineno, "".join(out).rstrip()))
    return lines


def _tf_blocks(lines: list[tuple[int, str]]) -> list[_TfBlock]:
    """Structural scan into top-level blocks with children and attribute values.

    Unclosed input is tolerated: whatever closed before the end is kept. A nesting deeper
    than TF_MAX_DEPTH raises ParseError instead of recursing.
    """
    roots: list[_TfBlock] = []
    stack: list[_TfBlock] = []
    pending_list: tuple[_TfBlock, str, list[str], int] | None = None
    heredoc: tuple[_TfBlock, str, list[str], str] | None = None
    for lineno, code in lines:
        stripped = code.strip()
        if heredoc is not None:
            block, name, parts, end = heredoc
            if stripped == end:
                block.attrs[name] = "\n".join(parts)
                heredoc = None
            else:
                parts.append(code)
            continue
        if pending_list is not None:
            block, name, parts, balance = pending_list
            parts.append(stripped)
            masked = _tf_mask(stripped)
            balance += masked.count("[") + masked.count("{")
            balance -= masked.count("]") + masked.count("}")
            if stack:
                stack[0].body.append(stripped)
            if balance <= 0:
                block.attrs[name] = " ".join(parts)
                pending_list = None
            continue
        if not stripped:
            continue
        masked = _tf_mask(stripped)
        assignment = re.match(r"^([A-Za-z_][\w-]*)\s*=\s*(.*)$", stripped)
        if assignment and stack and "(" not in masked.split("=")[0]:
            name, value = assignment.group(1), assignment.group(2).strip()
            block = stack[-1]
            stack[0].body.append(stripped)
            if not value:
                continue
            heredoc_match = _HEREDOC_RE.search(value)
            if heredoc_match:
                heredoc = (block, name, [], heredoc_match.group(2))
                continue
            if value.startswith(("[", "{")):
                balance = masked.count("[") + masked.count("{") - masked.count("]") - masked.count("}")
                if balance > 0:
                    pending_list = (block, name, [value], balance)
                else:
                    block.attrs[name] = value
                continue
            block.attrs[name] = value
            continue
        if "{" in masked:
            head = stripped[: masked.index("{")].strip()
            words = _tf_words(head) if head else []
            block = _TfBlock(words, lineno)
            if len(stack) + 1 > TF_MAX_DEPTH:
                raise ParseError(f"HCL nesting deeper than {TF_MAX_DEPTH} at line {lineno}")
            if stack:
                stack[-1].children.append(block)
            else:
                roots.append(block)
            stack.append(block)
            if stack:
                stack[0].body.append(stripped)
            tail = masked[masked.index("{") :]
            if tail.count("{") == tail.count("}"):
                stack.pop()
            continue
        closes = masked.count("}")
        if closes:
            if stack:
                stack[0].body.append(stripped)
            for _ in range(closes):
                if stack:
                    stack.pop()
            continue
        if stack:
            stack[0].body.append(stripped)
    return roots


def _tf_section(block: _TfBlock) -> tuple[str, str, str] | None:
    """(section, type, name) for a top-level block, or None when the block is not a resource."""
    words = block.words
    if not words:
        return None
    section = words[0]
    if section == "resource" and len(words) >= 3:
        return section, words[1], words[2]
    if section == "module" and len(words) >= 2:
        return section, "module", words[1]
    if section == "data" and len(words) >= 3:
        return section, words[1], words[2]
    if section == "provider" and len(words) >= 2:
        return section, "provider", words[1]
    if section == "variable" and len(words) >= 2:
        return section, "variable", words[1]
    return None


def _terraform_node_key(context: Context, section: str, type_name: str, name: str) -> tuple[str, str]:
    if section == "resource":
        kind = TF_KIND_BY_TYPE.get(type_name, "dependency")
        return kind, f"{kind}:{context.repo}:tf:{type_name}.{name}"
    if section == "module":
        return "dependency", f"dependency:{context.repo}:tf:module.{name}"
    if section == "data":
        return "dependency", f"dependency:{context.repo}:tf:data.{type_name}.{name}"
    if section == "variable":
        return "dependency", f"dependency:{context.repo}:tf:var.{name}"
    return "dependency", f"dependency:{context.repo}:tf:provider.{name}"


def _index_terraform(text: str, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    collector = _Collector(context.repo)
    file_key = _file_key(context.repo, relative)
    blocks = _tf_blocks(_tf_strip(text))
    declared: dict[str, str] = {}
    prepared: list[tuple[_TfBlock, str, str]] = []

    for block in blocks:
        sectioned = _tf_section(block)
        if sectioned is None:
            continue
        section, type_name, name = sectioned
        kind, key = _terraform_node_key(context, section, type_name, name)
        declared[f"{type_name}.{name}"] = key
        if section == "module":
            declared[f"module.{name}"] = key
        if section == "data":
            declared[f"data.{type_name}.{name}"] = key
        dynamic = "for_each" in block.attrs or "count" in block.attrs
        attrs = {"terraform_section": section, "terraform_type": type_name}
        if section == "variable":
            # The value is never read; a default in a variable can be a committed secret.
            attrs["default_literal"] = "default" in block.attrs
        if dynamic:
            attrs["dynamic"] = True
        collector.node(
            Node(kind=kind, key=key, name=name, repo=context.repo, path=relative, line=block.line, attrs=attrs)
        )
        collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative, line=block.line))
        prepared.append((block, kind, key))

    for block, kind, key in prepared:
        dynamic = "for_each" in block.attrs or "count" in block.attrs
        provenance = "inferred" if dynamic else "observed"
        confidence = 0.7 if dynamic else 1.0
        heuristic = {"heuristic": "for-each-dynamic-expansion"} if dynamic else {}
        body = "\n".join(block.body)

        for reference in re.findall(r'^\s*image\s*=\s*"([^"]+)"', body, re.MULTILINE):
            if reference.startswith(("var.", "local.", "data.")):
                continue
            collector.node(_image_node(context.repo, reference))
            collector.edge(
                Edge(
                    src=key,
                    dst=f"image:{context.repo}:{reference}",
                    kind="references",
                    provenance=provenance,
                    confidence=confidence,
                    path=relative,
                    line=block.line,
                    attrs={"image": reference, **heuristic},
                )
            )

        for target in re.findall(r"^\s*depends_on\s*=\s*\[([^\]]*)\]", body, re.MULTILINE):
            for item in re.findall(r"[A-Za-z_][\w.-]*\.[A-Za-z_][\w.-]*", target):
                destination = declared.get(item)
                if destination and destination != key:
                    collector.edge(
                        Edge(
                            src=key,
                            dst=destination,
                            kind="depends_on",
                            provenance=provenance,
                            confidence=confidence,
                            path=relative,
                            line=block.line,
                            attrs={"declared_by": "depends_on", **heuristic},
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
                    provenance=provenance,
                    confidence=confidence,
                    path=relative,
                    line=block.line,
                    attrs={"terraform_reference": reference, **heuristic},
                )
            )

        if kind in {"container", "service", "host"}:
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
                            provenance=provenance,
                            confidence=confidence,
                            path=relative,
                            line=block.line,
                            attrs=dict(heuristic),
                        )
                    )
            for child in block.children:
                if child.words and child.words[0] in {"ingress", "egress"}:
                    low = child.attrs.get("from_port")
                    high = child.attrs.get("to_port")
                    if low and low.isdigit() and low == high:
                        spec_port = _port_number(int(low))
                        if spec_port:
                            port_number, protocol = spec_port
                            collector.node(_port_node(context.repo, port_number, protocol))
                            collector.edge(
                                Edge(
                                    src=key,
                                    dst=f"port:{context.repo}:{port_number}/{protocol}",
                                    kind="exposes",
                                    provenance=provenance,
                                    confidence=confidence,
                                    path=relative,
                                    line=child.line,
                                    attrs={"from": child.words[0], **heuristic},
                                )
                            )
    return collector.result()


# -- CloudFormation --------------------------------------------------------------

CFN_KIND_BY_TYPE = {
    "AWS::EC2::Instance": "host",
    "AWS::EC2::VPC": "network",
    "AWS::EC2::SecurityGroup": "network",
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "service",
    "AWS::ElasticLoadBalancing::LoadBalancer": "service",
    "AWS::RDS::DBInstance": "service",
    "AWS::EKS::Cluster": "service",
}


def _is_cloudformation(data: object) -> bool:
    return (
        isinstance(data, dict)
        and isinstance(data.get("Resources"), dict)
        and (
            "AWSTemplateFormatVersion" in data
            or any(
                isinstance(spec, dict) and str(spec.get("Type", "")).startswith("AWS::")
                for spec in data["Resources"].values()
            )
        )
    )


def _cfn_refs(value: object, depth: int = 0) -> list[tuple[str, str]]:
    """(kind, target) for Ref, Fn::GetAtt, Fn::If and Condition links inside a template value."""
    found: list[tuple[str, str]] = []
    if depth > TF_MAX_DEPTH:
        return found
    if isinstance(value, dict):
        for key, inner in value.items():
            if key == "Ref" and isinstance(inner, str):
                found.append(("Ref", inner))
            elif key == "Fn::GetAtt" and isinstance(inner, list) and inner and isinstance(inner[0], str):
                found.append(("Fn::GetAtt", inner[0]))
            elif key == "Fn::If" and isinstance(inner, list) and inner and isinstance(inner[0], str):
                found.append(("Fn::If", inner[0]))
            elif key == "Condition" and isinstance(inner, str):
                found.append(("Condition", inner))
            else:
                found.extend(_cfn_refs(inner, depth + 1))
    elif isinstance(value, list):
        for item in value:
            found.extend(_cfn_refs(item, depth + 1))
    return found


def _index_cloudformation(text: str, context: Context, relative: str) -> tuple[list[Node], list[Edge]]:
    collector = _Collector(context.repo)
    file_key = _file_key(context.repo, relative)
    if text.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as error:
            raise ParseError(f"invalid JSON template: {error}") from error
    else:
        data = _parse_yaml(text)
    if not _is_cloudformation(data):
        return [], []
    assert isinstance(data, dict)
    conditions = data.get("Conditions")
    conditions = conditions if isinstance(conditions, dict) else {}
    resources = data["Resources"]

    for name in sorted(conditions):
        key = f"control:{context.repo}:cfn-cond:{name}"
        collector.node(
            Node(
                kind="control",
                key=key,
                name=name,
                repo=context.repo,
                path=relative,
                attrs={"source": "cloudformation", "template_role": "condition"},
            )
        )
        collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative))

    for logical in sorted(resources):
        spec = resources[logical]
        if not isinstance(spec, dict):
            continue
        template_type = str(spec.get("Type", ""))
        kind = CFN_KIND_BY_TYPE.get(template_type, "dependency")
        key = f"{kind}:{context.repo}:cfn:{logical}"
        collector.node(
            Node(
                kind=kind,
                key=key,
                name=logical,
                repo=context.repo,
                path=relative,
                attrs={"source": "cloudformation", "template_type": template_type},
            )
        )
        collector.edge(Edge(src=file_key, dst=key, kind="defines", path=relative))
        for via, target in sorted(set(_cfn_refs(spec))):
            if target in conditions:
                destination = f"control:{context.repo}:cfn-cond:{target}"
            elif target in resources and target != logical:
                target_spec = resources[target]
                target_type = str(target_spec.get("Type", "")) if isinstance(target_spec, dict) else ""
                destination = f"{CFN_KIND_BY_TYPE.get(target_type, 'dependency')}:{context.repo}:cfn:{target}"
            else:
                continue
            collector.edge(
                Edge(
                    src=key,
                    dst=destination,
                    kind="references",
                    path=relative,
                    attrs={"via": via},
                )
            )
    return collector.result()
