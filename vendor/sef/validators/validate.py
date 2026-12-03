#!/usr/bin/env python3
"""Validate a SEF record or a dataset manifest.

Exit codes:
  0  every file is valid
  1  at least one file is invalid
  2  usage error, or the validator cannot run
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

VERSION = "0.1.0"
ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = {
    "sef": ROOT / "schemas" / "sef-1.0.schema.json",
    "dataset": ROOT / "schemas" / "dataset-1.0.schema.json",
}


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def pick_schema(document: dict) -> str:
    if "schema_version" in document:
        return "sef"
    if "dataset" in document and "cases" in document:
        return "dataset"
    raise ValueError(
        "cannot tell the document type: no 'schema_version' (SEF) and no 'dataset' key (manifest)"
    )


def semantic_errors(document: dict, schema_name: str) -> list[str]:
    """Checks the JSON Schema cannot express."""
    errors: list[str] = []
    if schema_name != "sef":
        return errors

    evidence = document.get("evidence", [])
    ids = [item.get("id") for item in evidence if isinstance(item, dict)]
    seen: set[str] = set()
    for item_id in ids:
        if item_id in seen:
            errors.append(f"duplicate evidence id: {item_id}")
        seen.add(item_id)

    for finding in document.get("findings", []):
        if not isinstance(finding, dict):
            continue
        rule = finding.get("rule_id", "?")
        status = finding.get("status")
        refs = finding.get("evidence", [])
        if status in {"confirmed", "likely"} and not refs:
            errors.append(
                f"finding {rule} is {status} but cites no evidence; cite an ev- id or lower the status"
            )
        for ref in refs:
            if ref not in seen:
                errors.append(f"finding {rule} cites unknown evidence id: {ref}")
    return errors


def validate_file(path: Path, schema_choice: str | None) -> list[str]:
    from jsonschema import Draft202012Validator, FormatChecker

    try:
        document = load_json(path)
    except json.JSONDecodeError as exc:
        return [f"{path}: not valid JSON: {exc}"]
    if not isinstance(document, dict):
        return [f"{path}: top level must be a JSON object"]

    schema_name = schema_choice or pick_schema(document)
    schema = load_json(SCHEMAS[schema_name])
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    errors: list[str] = []
    for error in sorted(validator.iter_errors(document), key=lambda item: list(item.path)):
        where = "/".join(str(part) for part in error.path) or "<root>"
        errors.append(f"{path}: {schema_name} {where}: {error.message}")
    errors.extend(f"{path}: {message}" for message in semantic_errors(document, schema_name))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sef-validate",
        description="Validate SEF records and dataset manifests against the versioned schemas.",
    )
    parser.add_argument("files", nargs="+", type=Path, help="JSON file to validate")
    parser.add_argument(
        "--schema",
        choices=sorted(SCHEMAS),
        help="Force a schema instead of detecting it from the document",
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable result on stdout")
    parser.add_argument("--version", action="version", version=f"sef-validate {VERSION}")
    args = parser.parse_args(argv)

    try:
        import jsonschema  # noqa: F401
    except ImportError:
        print(
            "sef-validate: the 'jsonschema' package is missing. "
            "Install it with: python3 -m pip install jsonschema",
            file=sys.stderr,
        )
        return 2

    all_errors: list[str] = []
    results = []
    for path in args.files:
        if not path.is_file():
            all_errors.append(f"{path}: not a file")
            results.append({"file": str(path), "valid": False, "errors": ["not a file"]})
            continue
        errors = validate_file(path, args.schema)
        all_errors.extend(errors)
        results.append({"file": str(path), "valid": not errors, "errors": errors})

    if args.json:
        print(json.dumps({"valid": not all_errors, "results": results}, indent=2, sort_keys=True))
    else:
        for result in results:
            if result["valid"]:
                print(f"valid   {result['file']}")
            else:
                for error in result["errors"]:
                    print(f"invalid {error}")
    return 0 if not all_errors else 1


if __name__ == "__main__":
    sys.exit(main())
