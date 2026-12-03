# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Renamed from CyberGraph to `phrour-repograph` (package, CLI, config directory
  `.phrour-repograph`, MCP server identity, docs). The old name is taken on PyPI by an
  unrelated project in the same niche and contested elsewhere; see `docs/NAME-CHECK.md`.
  Index databases written under the old default path are not migrated automatically:
  run `phrour-repograph index .` again.

## [0.1.0] - 2026-11-29

### Added

- Initial public scaffold: A persistent cybersecurity graph of code and infrastructure, with deterministic queries.
