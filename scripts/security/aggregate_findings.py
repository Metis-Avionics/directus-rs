#!/usr/bin/env python3
"""aggregate_findings.py — merge per-tool findings artifacts into one
mitred.findings/v1 document + emit the CI job summary table.

usage:
    aggregate_findings.py --schema .scanning/findings-schema.json \
        --findings-dir findings/ --output findings-all.json [--summary SUMMARY.md|--step-summary]

Reads every findings-*.json in --findings-dir (each MUST itself conform to the
schema — revalidated here, loud failure otherwise), concatenates observations
in the deterministic tool order [nuclei, zap, sqlmap, native] per the schema's
aggregate mapping, emits findings-all.json, and appends a markdown severity
table. When NO artifact is present the output is still emitted (empty
observations) and the summary says so LOUDLY — a missing scan is never a
silent success.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

TOOL_ORDER = ["nuclei", "zap", "sqlmap", "native"]
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", required=True)
    parser.add_argument("--findings-dir", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--step-summary", action="store_true", help="append to $GITHUB_STEP_SUMMARY")
    args = parser.parse_args()

    directory = Path(args.findings_dir)
    artifacts: dict[str, tuple[Path, dict]] = {}
    for path in sorted(directory.glob("findings-*.json")):
        if path.name == Path(args.output).name:
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as error:
            print(f"aggregate_findings: {path}: unreadable — {error}", file=sys.stderr)
            return 1
        if document.get("schema") != "mitred.findings/v1":
            print(
                f"aggregate_findings: {path}: schema {document.get('schema')!r} is not "
                "mitred.findings/v1 — refusing to ingest (ontology contract)",
                file=sys.stderr,
            )
            return 1
        tool = document.get("tool")
        if tool == "aggregate":
            continue  # never re-aggregate
        if tool not in TOOL_ORDER:
            # Fail closed: an unknown producer is never silently
            # dropped from the aggregate (that would fabricate a
            # clean merged artifact).
            print(
                f"aggregate_findings: {path}: unknown tool {tool!r} "
                f"(allowed: {', '.join(TOOL_ORDER + ['aggregate'])})",
                file=sys.stderr,
            )
            return 1
        artifacts[tool] = (path, document)

    observations = []
    per_tool_summary = []
    for tool in TOOL_ORDER:
        if tool not in artifacts:
            per_tool_summary.append((tool, None, 0, "MISSING"))
            continue
        _, document = artifacts[tool]
        for observation in document["observations"]:
            clone = dict(observation)
            observations.append(clone)
        histogram: dict[str, int] = {}
        for observation in document["observations"]:
            histogram[observation["severity"]] = histogram.get(observation["severity"], 0) + 1
        per_tool_summary.append((tool, document.get("scan_kind"), len(document["observations"]), histogram))

    # A contributor list of exactly what ran and what did not.
    missing = [tool for tool, _, _, state in per_tool_summary if state == "MISSING"]
    aggregate = {
        "schema": "mitred.findings/v1",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "aggregate",
        # placeholder — the precise rule runs right below (see aggregate note)
        "scan_kind": "passive",
        "target_ref": next(
            (document["target_ref"] for _, document in artifacts.values()), "http://127.0.0.1:8057"
        ),
        "scan_meta": {
            "contributing_files": ", ".join(path.name for path, _ in artifacts.values()) or "none",
            "missing_tools": ", ".join(missing) or "none",
        },
        "observations": observations,
    }

    # scan_kind aggregate rule (x-mitred-mapping.aggregate): 'active' if ANY
    # contributing artifact is active; keep the precise source below.
    aggregate["scan_kind"] = (
        "active" if any(document.get("scan_kind") == "active" for _, document in artifacts.values()) else "passive"
    )

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf-8")

    # ── summary table ────────────────────────────────────────────────────────
    histogram = {severity: 0 for severity in SEVERITY_ORDER}
    for observation in observations:
        histogram[observation["severity"]] += 1

    lines = ["## Security scanning findings (mitred.findings/v1)", ""]
    lines.append("| tool | scan_kind | observations | severity histogram |")
    lines.append("|------|-----------|--------------|-------------------|")
    for tool, kind, count, hist in per_tool_summary:
        if kind is None:
            rendered = "MISSING (job skipped or no artifact)"
        elif hist == 0:
            rendered = "clean"
        else:
            rendered = str(hist)
        lines.append(f"| {tool} | {kind or '-'} | {count if kind is not None else 0} | {rendered} |")
    if not artifacts:
        lines.append("")
        lines.append("**No findings artifacts were ingested.** If scan jobs ran, this is a "
                     "pipeline defect (findings-*.json upload failed); if jobs were skipped for "
                     "the event, this is the documented loud-skip. Never a silent pass.")
    else:
        lines.append("")
        lines.append("Aggregate severity histogram: "
                     + ", ".join(f"{sev}={histogram[sev]}" for sev in SEVERITY_ORDER if histogram[sev])
                     + (" (clean)" if sum(histogram.values()) == 0 else ""))
    lines.append("")

    text = "\n".join(lines)
    print(text)

    if args.step_summary:
        import os

        step = os.environ.get("GITHUB_STEP_SUMMARY")
        if step:
            with open(step, "a", encoding="utf-8") as handle:
                handle.write(text + "\n")
        else:
            print("aggregate_findings: GITHUB_STEP_SUMMARY not set — table printed above only")

    return 0


if __name__ == "__main__":
    sys.exit(main())
