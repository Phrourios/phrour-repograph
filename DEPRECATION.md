# Deprecation policy

PhrourRepograph is pre-1.0. Breaking changes land in minor versions with a CHANGELOG entry.
After 1.0, breaking changes need a major version and twelve months of notice.

## Protocol revisions (MCP)

- `2026-07-28` is the primary revision. It stays supported in every release.
- `2025-11-25` is served as a legacy fallback. It will be dropped no earlier than twelve
  months after the `2026-07-28` server shipped (so not before 2027-12), in a minor version,
  with a CHANGELOG note.
- `2024-11-05`, `2025-03-26` and `2025-06-18` were dropped on 2026-12-02 (decision D-062)
  before any public release, so no user was affected.

## Store and ontology

- The store schema version is `PRAGMA user_version`, mapped 1:1 to `ONTOLOGY_VERSION`.
- A release can read any older store and migrate it forward, or refuse it with a rebuild
  message naming the command to run. It never silently rewrites a newer store.
- An ontology version bump (new node kind, changed key form) is documented in
  `docs/ontology.md` and the CHANGELOG, and states the `phrour-repograph index .` command to
  rebuild.

## CLI and tools

- A removed command or MCP tool prints the replacement in its error for one minor version,
  then disappears.
- `--help` and `docs/` always describe the shipped behavior, never a planned one.
