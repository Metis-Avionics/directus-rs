#!/usr/bin/env python3
"""baseline_diff.py — the strict weekly ZAP gate: fail on NEW high-risk alerts
vs the committed baseline (.zap/baseline-full.json, itself a
mitred.findings/v1 file whose observations are the accepted noise floor).

usage:
    baseline_diff.py --baseline .zap/baseline-full.json --findings findings-zap.json \
        [--min-severity high|medium|low]

A finding is "new" when its fingerprint (tool_id + severity-weighted title +
request path) appears in the current findings but NOT in the baseline. The
baseline is data: maintainers extend it by PR when an alert was triaged as
accepted noise (documented fork quirks, e.g. the aggregate crash-bytes
parity posture) — never silently, never deleted. Exit 0 = nothing new;
exit 2 = new high-risk observations exist (the CI job fails).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def fingerprint(observation: dict) -> str:
    """tool_id + title + the URL-ish prefix of the request excerpt — stable
    across reruns (severity changes do NOT create false 'new' findings; the
    re-graded finding stays visible in the review table)."""
    excerpt = observation.get("request_excerpt") or ""
    path = excerpt.split(" ")[0] if excerpt else ""
    return f"{observation.get('tool_id')}|{observation.get('title')}|{path}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--findings", required=True)
    parser.add_argument("--min-severity", choices=list(SEVERITY_RANK), default="high")
    args = parser.parse_args()

    baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    current = json.loads(Path(args.findings).read_text(encoding="utf-8"))

    if baseline.get("schema") != "mitred.findings/v1" or current.get("schema") != "mitred.findings/v1":
        print("baseline_diff: both files must be mitred.findings/v1", file=sys.stderr)
        return 1

    threshold = SEVERITY_RANK[args.min_severity]
    seen = {fingerprint(observation) for observation in baseline.get("observations", [])}
    new_findings = [
        observation
        for observation in current.get("observations", [])
        if SEVERITY_RANK.get(observation["severity"], -1) >= threshold
        and fingerprint(observation) not in seen
    ]

    total = len(current.get("observations", []))
    accepted = len(baseline.get("observations", []))
    print(
        f"baseline_diff: {total} current observations vs {accepted} baseline-fingerprinted; "
        f"threshold >= {args.min_severity}"
    )
    if new_findings:
        print(
            f"baseline_diff: STRICT GATE FAILED — {len(new_findings)} new high-risk "
            "observation(s) not in the committed baseline (triage them, then extend "
            ".zap/baseline-full.json by PR if they are accepted noise):",
            file=sys.stderr,
        )
        for observation in new_findings:
            print(
                f"  - [{observation['severity']}] {observation['title']} "
                f"(tool_id={observation['tool_id']}) :: {observation.get('request_excerpt', '')[:160]}",
                file=sys.stderr,
            )
        return 2
    print("baseline_diff: PASS — no new high-risk observations vs baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
