# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Two distinct files that canonicalise to one key (a POSIX `a\\b.py` name next to `a/b.py`, or a
  precomposed filename next to its decomposed twin) no longer overwrite each other silently. The
  first file keeps the key; the second is refused with a `collision` error naming both paths, and
  the refusal repeats on every run (`index --verbose` shows it). Found by the Strix review,
  2026-12-03.

## [0.1.0] - 2026-12-03

First release. Started 2026-11-29 as an internal scaffold named CyberGraph; renamed before
any public release (decision D-061, `docs/NAME-CHECK.md`). Index databases written under the
old default path are not migrated: run `phrour-repograph index .` again.

### Added

- Licence: all rights reserved, Soteria Solutions LLC (decision D-063, 2026-12-03);
  see `LICENSE` and `CONTRIBUTING.md`.
- A persistent cybersecurity graph of code and infrastructure in one SQLite file, with
  deterministic queries: `init`, `index` (with `--workspace`, `--repo`, `--force`,
  `SOURCE_DATE_EPOCH` for reproducible exports), `search` (FTS5), `query`, `trace`, `paths`,
  `impact` (SEF 1.0 records via `--record`), `select-tests`, `detections`, `uncovered`,
  `tests-for`, `lens`, `stats`, `export`, `mcp`.
- Indexers: Python (ast), Dockerfile/Compose/Kubernetes/Terraform/CloudFormation, Docker
  Compose secrets as `secret_ref`, Sigma/YARA/Semgrep rules with MITRE ATT&CK technique links,
  Markdown documents.
- Store hardening: `STRICT` tables, `PRAGMA user_version` refusing newer stores, allowlist
  validation that rejects foreign databases (`UntrustedDatabaseError`) before any query runs,
  read-only URI + `query_only` for opening foreign files, WAL only on local filesystems.
- Every edge carries `provenance` (`observed` or `inferred`) and a confidence tier; `--min-confidence`
  filters walk and impact queries (README table, `docs/ontology.md`).
- Parser hardening: per-file failure isolation with retries and `index --verbose` reporting;
  Terraform scanner honours comments, strings and heredocs; anchors/aliases and 64+ nesting
  are refused with a clear error; variable defaults are recorded as present, never copied.
- MCP server speaking protocol `2026-07-28` (stateless per-request `_meta`,
  `server/discover`, `resultType`, `ttlMs`/`cacheScope`, `-32022` version negotiation) with a
  `2025-11-25` legacy path; all five tools annotated read-only.
- Benchmarks with CI gates (`scripts/bench_1k.py`, `docs/BENCH.md`), determinism tests, OS x
  Python test matrix, zizmor-audited workflows, OpenSSF Scorecard, SECURITY scope additions,
  `DEPRECATION.md`, `TRADEMARK.md`, `docs/ONTOLOGY_ORIGIN.md`, `server.json` for the MCP
  registry.
