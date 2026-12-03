# Vendored: Security Evidence Format 1.0

| | |
|---|---|
| Source | https://github.com/Phrourios/security-evidence-schema (private) |
| Commit | `c12ade0fe8908ea8032bf42e72c09fa59e76ce4a` |
| Vendored | 2026-12-03 |
| Files | `schemas/sef-1.0.schema.json`, `validators/validate.py`, `LICENSE` (Apache-2.0) |
| License | Apache-2.0, Soteria Solutions LLC (same org; no third-party terms) |

Copied as plain files, not a submodule: `Phrourios/security-evidence-schema` is private, and a
hosted GitHub Actions runner with the default workflow token cannot clone a same-org private
sibling (`repository not found`, measured 2026-12-03 on PR #20). A credential for CI was
declined as the cheaper fix; a vendored copy keeps every clone and every runner self-contained.

To resync after a schema change: copy the new `schemas/sef-1.0.schema.json` and
`validators/validate.py` here, update the commit line and date above, run
`pytest tests/test_sef_schema.py tests/test_impact.py`. If the schema repo ever goes public,
switching back to a submodule is a one-line CI change.
