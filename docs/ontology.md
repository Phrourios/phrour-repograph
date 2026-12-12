# Ontology, version 0.3

The ontology is code. `src/phrour-repograph/model.py` holds the closed sets, and `ONTOLOGY_VERSION`
in that file is the version. A new kind is a schema change: bump the version, add the kind, add a
test that a reader uses it, and update this page.

Keys are stable strings, unique in the graph:

| Helper | Shape |
| --- | --- |
| `repo_key(repo)` | `repo:<repo>` |
| `file_key(repo, path)` | `file:<repo>:<path>` |
| `symbol_key(repo, path, qualname)` | `symbol:<repo>:<path>#<qualname>` |
| `module_key(repo, dotted)` | `module:<repo>:<dotted>` |

Every edge carries `provenance` (`observed` or `inferred`) and a `confidence` from 0.0 to 1.0.
An inferred edge is always labelled. A ranker or a model never sets an edge.

## Node kinds

Kinds marked "used" are produced by an indexer today. The rest are reserved: the ontology names
them so an infra, rule, doc or identity indexer can land without a schema break.

| Kind | One line |
| --- | --- |
| `repository` | One indexed root, keyed `repo:<name>`, and the start of every `contains` walk. Used. |
| `file` | One file in the repository at a repo-relative path. Used. |
| `module` | One Python module, named by its dotted path. Used. |
| `class` | A class defined in a module. Used. |
| `function` | A function or method, or a top-level callable. Used. |
| `test` | A test function or test file entry that exercises code. Used. |
| `doc` | A Markdown document that describes or constrains the system. Used. |
| `policy` | A written rule an operator or a process must follow. Reserved. |
| `service` | A running unit that exposes behavior, such as an application server. Used. |
| `container` | A container definition or running container. Used. |
| `image` | A container image reference, pinned or not. Used. |
| `host` | A machine, virtual or physical. Used. |
| `network` | A subnet or network boundary. Used. |
| `port` | A listening or connected port on a host or service. Used. |
| `rule` | A Sigma or YARA detection rule. Used. |
| `technique` | A MITRE ATT&CK technique named by a rule tag, keyed `technique:MITRE:T####`. Used. |
| `dependency` | A third-party package or module the code depends on. Python imports key it `dependency:pypi:<PEP 503 name>`, shared by every repository. Used. |
| `vulnerability` | A known flaw, advisory or CVE that affects something in the graph. `import-findings` keys it `vulnerability:osv:<id>`. Used. |
| `control` | A security control, such as a boundary, a check or an auth gate. Reserved. |
| `identity` | A user, role, service account or token subject. Reserved. |
| `endpoint` | A network entry point: an HTTP route (`GET /health`), keyed `endpoint:<repo>:<METHOD> <path>`; stdlib handlers and Ingress paths key `*` or `ANY`. Used. |
| `middleware` | Request handling that runs around a service's endpoints: `add_middleware`, `before_request`. Used. |
| `device` | A physical or embedded device. Reserved. |
| `firmware` | A firmware image or component. Reserved. |

## Edge kinds

All edges go from `src` to `dst`. The kind names the relationship, and the direction is read as
"src <kind> dst".

| Kind | One line |
| --- | --- |
| `contains` | The source holds the target: a repository holds a file. Used. |
| `defines` | The source declares the target: a module defines a function, a class defines a method, a file defines a module. Used. |
| `imports` | The source module imports the target module, or a third-party `dependency` (the mapping tier sets provenance and confidence). Used. |
| `calls` | The source calls the target. Today it fires for a module-level name visible in the same module. Used. |
| `references` | The source refers to the target without a resolved call. Python attributes through an import land here as inferred; a Markdown doc links another doc. Used. |
| `tests` | The source test exercises the target module. Used. |
| `exposes` | The source exposes the target: a service exposing a port, or the app's endpoints (`WEB-SVC-1`). Used. |
| `depends_on` | The source needs the target to work, where `imports` is the wrong word, such as an image depending on a base image. Reserved. |
| `detects` | The source detection rule detects the target technique. Used. |
| `documents` | The source doc names the target file. Used. |
| `affects` | The source vulnerability or change affects the target. `import-findings` adds it from ExploitGraph output. Used. |
| `owns` | The source identity or process owns the target resource. Reserved. |
| `handles` | The endpoint is answered by the target function: FastAPI and Flask decorators, `do_GET` and friends. Used. |
| `sits_before` | The source runs ahead of the target's request handling: middleware before a service. Used. |
| `routes_to` | Traffic on the source endpoint is routed to the target service: Kubernetes Ingress rules. Used. |
| `runs` | The source port answers with the target service: `import-observed` adds `port --runs--> service` from a Photophore banner or AI check, confidence 0.8. Used. |

## Security highlight set

`SECURITY_KINDS` in `model.py` names `rule`, `control`, `vulnerability`, `endpoint`,
`identity`, `service` and `technique`. The impact engine and `lens` use `HIGHLIGHT_KINDS`
from `impact.py`: the same list minus `technique` (a technique is a label, not a target),
plus a `function` with `attrs.entrypoint`. A change that reaches an `endpoint` highlights:
an endpoint is where a defect becomes reachable.

2026-12-11: `dependency` gained Python import nodes, and `vulnerability` and `affects` moved
from reserved to used, for the ExploitGraph bridge (`docs/exploitgraph-bridge.md`). No kind was
added, so `ONTOLOGY_VERSION` stays 0.2.

2026-12-12: ontology 0.3 adds the edge kind `runs` for the Photophore bridge
(`docs/photophore-bridge.md`). `import-observed` writes `host:observed:<address>`,
`port:observed:<address>:<port>/tcp` and `service:observed:<address>:<port>` nodes, with
`host --exposes--> port` and `port --runs--> service`. `exposes` already existed and keeps its
meaning. The store schema (`PRAGMA user_version` 3) does not change. The page title said
version 0.1 while the code said 0.2; it now says 0.3.

## Changing the ontology

1. Add the kind to `NODE_KINDS` or `EDGE_KINDS` and bump `ONTOLOGY_VERSION`.
2. Add the test that proves a reader uses it. An unused kind is dead vocabulary.
3. Update this page and the summary in `README.md`.
4. If two Phrourios projects could own the concept, reconcile the shared boundaries document
   first, with a date.
