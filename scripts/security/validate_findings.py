#!/usr/bin/env python3
"""validate_findings.py — machine-checked schema conformance for findings files.

usage:
    validate_findings.py --schema .scanning/findings-schema.json <findings.json> [...]

Exits 0 when every findings file conforms to the schema, 1 on any violation.
Also refuses to read a schema file that is not itself a findings schema
($id/title must say mitred.findings, schema const must be pinned).

The validator implements the SUBSET of JSON Schema (draft 2020-12) that
.scanning/findings-schema.json uses: type, required, properties, additionalProperties
(false / schema), enum, const, pattern, minLength, minItems, items, $defs/$ref,
x-mitred-* documentation keys are ignored for validation but must parse. No
external dependency — python3 stdlib only (docs/SECURITY_SCANNING.md contract).
"""

from __future__ import annotations

import argparse
import json
import re
import sys

SCHEMA_CONST = "mitred.findings/v1"


def load_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as error:
        raise ValueError(f"cannot read {path}: {error}") from error
    except json.JSONDecodeError as error:
        raise ValueError(f"{path} is not valid JSON: {error}") from error


def resolve_ref(root: dict, ref: str) -> dict:
    """Local-only $ref resolution (#/$defs/<name>). Cross-file refs are a
    schema bug, loudly rejected."""
    if not ref.startswith("#/$defs/"):
        raise ValueError(f"schema uses an unsupported non-local $ref: {ref}")
    node = root
    for part in ref[len("#/") :].split("/"):
        node = node[part]
    return node


def check_type(value, expected: str) -> bool:
    mapping = {
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
    }
    if expected in mapping:
        return mapping[expected](value)
    raise ValueError(f"schema declares an unsupported type {expected!r}")


def validate(node, schema: dict, path: str, violations: list[str], root: dict | None) -> None:
    """Recursive subset-walker: appends human-readable violation strings."""
    if "$ref" in schema:
        if root is None:
            raise ValueError("$ref encountered without a root schema context")
        validate(node, resolve_ref(root, schema["$ref"]), path, violations, root)
        return

    expected_type = schema.get("type")
    if expected_type is not None:
        # allow "type": ["string","null"] style only as a single string here
        if isinstance(expected_type, list):
            raise ValueError("schema declares a list type — unsupported subset")
        if not check_type(node, expected_type):
            violations.append(f"{path}: expected type {expected_type}, got {type(node).__name__}")
            return  # further checks on the wrong type are noise

    if "const" in schema and node != schema["const"]:
        violations.append(f"{path}: must be {schema['const']!r}, got {node!r}")

    if "enum" in schema and node not in schema["enum"]:
        violations.append(f"{path}: {node!r} not in enum {schema['enum']}")

    if isinstance(node, str):
        if "pattern" in schema and not re.search(schema["pattern"], node):
            violations.append(
                f"{path}: {node!r} does not match pattern {schema['pattern']!r}"
            )
        if "minLength" in schema and len(node) < schema["minLength"]:
            violations.append(f"{path}: string shorter than {schema['minLength']}: {node!r}")

    if isinstance(node, dict) and expected_type == "object":
        for required in schema.get("required", []):
            if required not in node:
                violations.append(f"{path}: missing required property {required!r}")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extras = sorted(set(node) - set(properties))
            for extra in extras:
                violations.append(f"{path}: unknown property {extra!r} (additionalProperties=false)")
        else:
            if "additionalProperties" in schema and isinstance(
                schema["additionalProperties"], dict
            ):
                extras = sorted(set(node) - set(properties))
                for extra in extras:
                    validate(
                        node[extra],
                        schema["additionalProperties"],
                        f"{path}.{extra}",
                        violations,
                        root,
                    )
        for key, value in node.items():
            if key in properties:
                validate(value, properties[key], f"{path}.{key}", violations, root)

    if isinstance(node, list) and expected_type == "array":
        if "minItems" in schema and len(node) < schema["minItems"]:
            violations.append(f"{path}: fewer than {schema['minItems']} items")
        items_schema = schema.get("items")
        if items_schema is not None:
            for index, item in enumerate(node):
                validate(item, items_schema, f"{path}[{index}]", violations, root)


def load_and_check_schema(path: str) -> dict:
    schema = load_json(path)
    if not isinstance(schema, dict):
        raise ValueError(f"{path}: schema root must be an object")
    if schema.get("properties", {}).get("schema", {}).get("const") != SCHEMA_CONST:
        raise ValueError(
            f"{path}: schema does not pin the findings const {SCHEMA_CONST!r} "
            "(this validator serves exactly one contract; refusing to validate against a foreign schema)"
        )
    if schema.get("title") != SCHEMA_CONST:
        raise ValueError(f"{path}: schema title must be {SCHEMA_CONST!r}")
    return schema


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=True)
    parser.add_argument("--schema", required=True, help="path to findings-schema.json")
    parser.add_argument("findings", nargs="+", help="findings JSON file(s) to validate")
    args = parser.parse_args()

    try:
        schema = load_and_check_schema(args.schema)
    except ValueError as error:
        print(f"validate_findings: SCHEMA INVALID: {error}", file=sys.stderr)
        return 1

    failed = False
    for findings_path in args.findings:
        try:
            document = load_json(findings_path)
            violations: list[str] = []
            validate(document, schema, "$", violations, schema)
            if violations:
                failed = True
                print(f"validate_findings: {findings_path}: FAILED")
                for violation in violations:
                    print(f"  - {violation}", file=sys.stderr)
            else:
                kind = document.get("scan_kind")
                count = len(document.get("observations", []))
                print(
                    f"validate_findings: {findings_path}: OK "
                    f"(tool={document.get('tool')}, scan_kind={kind}, observations={count})"
                )
        except ValueError as error:
            # Invalid JSON also means the findings file failed the gate.
            failed = True
            print(f"validate_findings: {findings_path}: FAILED — {error}", file=sys.stderr)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
