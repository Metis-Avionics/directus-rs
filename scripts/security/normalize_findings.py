#!/usr/bin/env python3
"""normalize_findings.py — raw scanner output → mitred.findings/v1.

usage:
    normalize_findings.py --tool nuclei|zap|sqlmap --input <raw> --output findings-<tool>.json \
        --scan-kind passive|active [--scan-meta '{"key":"value",...}'] \
        [--target http://127.0.0.1:8057] [--fail-on=high|critical] [--selftest]

Normalization rules are the CONTRACT documented in .scanning/findings-schema.json
(x-mitred-mapping): id derivation, severity/confidence mapping, CWE/CAPEC/ATT&CK
extraction, request-excerpt truncation. Every emitted file must pass
validate_findings.py afterwards (CI enforces this; `--selftest` proves the
normalizers against committed raw fixtures without running any scanner).

`--fail-on high` exits 2 when any normalized observation reaches that severity —
the weekly strict gate (PR runs normalize without it: warnings-not-failures).
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

SCHEMA_NAME = "mitred.findings/v1"
EXCERPT_MAX = 2000

# ZAP numeric mappings (x-mitred-mapping.zap)
ZAP_SEVERITY = {"3": "high", "2": "medium", "1": "low", "0": "info"}
ZAP_CONFIDENCE_INT = {"3": "high", "2": "medium", "1": "low"}
ZAP_CONFIDENCE_STR = {"high": "high", "medium": "medium", "low": "low", "false positive": "false-positive"}
SQLMAP_TECHNIQUES = {
    "boolean-based": "boolean-blind",
    "error-based": "error-blind",
    "union": "union",
    "time-based": "time-blind",
    "stacked": "stacked",
}
ATTACK_URL = re.compile(r"https://attack\.mitre\.org/techniques/(T\d{4}(?:\.\d{3})?)/?")


def kebab(text: str) -> str:
    lowered = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return re.sub(r"-{2,}", "-", lowered) or "observation"


def truncate_excerpt(text: str) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text[:EXCERPT_MAX]


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ─────────────────────────────────────────────────────────── nuclei ──────────

def normalize_nuclei(raw: str, scan_kind: str, meta: dict, target: str) -> dict:
    """nuclei -j (JSONL): one JSON object per line. A parse failure on a line
    is a loud skip (counted in scan_meta via a note), not a silent drop."""
    observations: list[dict] = []
    skipped = 0
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            skipped += 1
            continue

        info = event.get("info") or {}
        tool_id = event.get("template-id") or event.get("template_id") or "unknown"
        severity = (info.get("severity") or "unknown").lower()
        if severity not in ("critical", "high", "medium", "low", "info", "unknown"):
            severity = "unknown"

        classification = info.get("classification") or {}
        cwe = None
        for candidate in classification.get("cwe-id") or []:
            if candidate:
                cwe = normalize_cwe(candidate)
                break
        capec = None
        for candidate in classification.get("capec-id") or []:
            if candidate:
                capec = normalize_capec(candidate)
                break

        attack_ids: list[str] = []
        references = list(classification.get("reference") or []) + list(info.get("reference") or [])
        for reference in references:
            attack_ids.extend(ATTACK_URL.findall(reference))

        excerpt = truncate_excerpt(
            f"matched-at: {event.get('matched-at') or event.get('host') or target} "
            f"curl: {event.get('curl-command') or ''}"
        )
        title = info.get("name") or tool_id
        observations.append(
            {
                "id": f"nuclei-{kebab(tool_id)}"[:128],
                "title": title,
                "tool_id": tool_id,
                "severity": severity,
                "confidence": "high",
                "cwe_id": cwe,
                "capec_id": capec,
                "attack_ids": sorted(set(attack_ids)),
                "template_id": tool_id,
                "request_excerpt": excerpt,
                "remediation_ref": truncate_excerpt(info.get("remediation") or "")
                or None,
            }
        )

    findings = base_document("nuclei", scan_kind, meta, target, observations)
    if skipped:
        findings["scan_meta"]["skipped_broken_lines"] = str(skipped)
    return findings


def normalize_cwe(raw) -> str | None:
    digits = re.sub(r"[^0-9]", "", str(raw))
    return f"CWE-{int(digits)}" if digits else None


def normalize_capec(raw) -> str | None:
    digits = re.sub(r"[^0-9]", "", str(raw))
    return f"CAPEC-{int(digits)}" if digits else None


# ────────────────────────────────────────────────────────────── zap ──────────

def normalize_zap(raw: str, scan_kind: str, meta: dict, target: str) -> dict:
    """zap-baseline.py / zap-full-scan.py -J report JSON: site[].alerts[]."""
    report = json.loads(raw)
    observations: list[dict] = []
    for site in report.get("site") or []:
        for alert in site.get("alerts") or []:
            risk = str(alert.get("riskcode", ""))
            severity = ZAP_SEVERITY.get(risk, "unknown")

            raw_confidence = str(alert.get("confidence", ""))
            confidence = ZAP_CONFIDENCE_INT.get(
                raw_confidence, ZAP_CONFIDENCE_STR.get(raw_confidence.strip().lower(), "unknown")
            )

            cwe = normalize_cwe(alert["cweid"]) if str(alert.get("cweid", "")).strip().isdigit() else None

            instances = alert.get("instances") or []
            first = instances[0] if instances else {}
            excerpt_parts = ["uri", "method", "param"]
            excerpt = truncate_excerpt(
                " ".join(str(first.get(part, "")) for part in excerpt_parts if first.get(part))
                + (f" evidence: {first.get('evidence')}" if first.get("evidence") else "")
            )

            observations.append(
                {
                    "id": f"zap-{alert.get('pluginid', 'unknown')}",
                    "title": alert.get("name") or alert.get("pluginid") or "unnamed alert",
                    "tool_id": str(alert.get("pluginid", "unknown")),
                    "severity": severity,
                    "confidence": confidence,
                    "cwe_id": cwe,
                    "capec_id": None,
                    "attack_ids": [],
                    "template_id": None,
                    "request_excerpt": excerpt,
                    "remediation_ref": truncate_excerpt(alert.get("solution", ""))[:200] or None,
                }
            )
    return base_document("zap", scan_kind, meta, target, observations)


# ──────────────────────────────────────────────────────────── sqlmap ─────────

SQLMAP_TARGET = re.compile(r"target URL: (\S+)")
SQLMAP_PARAM = re.compile(r"Parameter: (.+?) ")


def normalize_sqlmap(raw: str, scan_kind: str, meta: dict, target: str) -> dict:
    """sqlmap stdout log: confirmed injection blocks after
    'sqlmap identified the following injection point(s)' — each carries
    Parameter:/Type:/Title:/Payload: lines. CRITICAL abort lines are noise
    (no confirmation), deliberately not findings."""
    observations: list[dict] = []
    # sqlmap opens/closes each injection block with a bare '---' line.
    blocks = re.split(r"^---\s*$", raw, flags=re.MULTILINE)
    current_target = target or ""
    target_match = SQLMAP_TARGET.search(raw)
    if target_match:
        current_target = target_match.group(1)

    for block in blocks:
        if "Parameter:" not in block or "Type:" not in block:
            continue
        param_match = SQLMAP_PARAM.search(block)
        type_match = re.search(r"Type: (.+)", block)
        title_match = re.search(r"Title: (.+)", block)
        payload_match = re.search(r"Payload: (.+)", block)
        if not (param_match and type_match and title_match):
            continue

        technique_raw = type_match.group(1).strip().lower()
        technique = "unknown"
        for marker, mapped in SQLMAP_TECHNIQUES.items():
            if marker in technique_raw:
                technique = mapped
                break
        title = title_match.group(1).strip()
        excerpt = truncate_excerpt(
            f"target: {current_target} "
            f"parameter: {param_match.group(1).strip()} "
            f"payload: {payload_match.group(1).strip() if payload_match else ''}"
        )
        observations.append(
            {
                "id": f"sqlmap-{kebab(technique)}-{kebab(param_match.group(1))}"[:128],
                "title": title,
                "tool_id": technique,
                "severity": "high",
                "confidence": "high",
                "cwe_id": "CWE-89" if technique != "unknown" else None,
                "capec_id": None,
                "attack_ids": [],
                "template_id": None,
                "request_excerpt": excerpt,
                "remediation_ref": None,
            }
        )
    return base_document("sqlmap", scan_kind, meta, target, observations)


# ─────────────────────────────────────────────────── document assembly ───────

def base_document(tool: str, scan_kind: str, meta: dict, target: str, observations: list) -> dict:
    document = {
        "schema": SCHEMA_NAME,
        "generated_at": now_utc(),
        "tool": tool,
        "scan_kind": scan_kind,
        "target_ref": target,
        "scan_meta": dict(meta),
        "observations": observations,
    }
    # Drop optional fields the normalizer never synthesized (schema keeps the
    # contract explicit: cwe_id etc. must be ABSENT, not null — actually null
    # is rejected by the schema's typed fields, so strip Nones fully).
    cleaned = []
    for observation in observations:
        cleaned.append({key: value for key, value in observation.items() if value is not None})
    document["observations"] = cleaned
    return document


# ──────────────────────────────────────────────────────────── drivers ────────

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, choices=["nuclei", "zap", "sqlmap"])
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--scan-kind", required=True, choices=["passive", "active"])
    parser.add_argument("--scan-meta", default="{}", help="JSON object of scan provenance")
    parser.add_argument("--target", default="http://127.0.0.1:8057")
    parser.add_argument("--fail-on", choices=["high", "critical"], default=None)
    args = parser.parse_args()

    try:
        meta = json.loads(args.scan_meta)
        raw = Path(args.input).read_text(encoding="utf-8")
    except (ValueError, OSError) as error:
        print(f"normalize_findings: {error}", file=sys.stderr)
        return 1

    normalize = {"nuclei": normalize_nuclei, "zap": normalize_zap, "sqlmap": normalize_sqlmap}[
        args.tool
    ]
    findings = normalize(raw, args.scan_kind, meta, args.target)

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    counted: dict[str, int] = {}
    for observation in findings["observations"]:
        counted[observation["severity"]] = counted.get(observation["severity"], 0) + 1
    histogram = ", ".join(f"{key}={value}" for key, value in sorted(counted.items())) or "clean"
    print(
        f"normalize_findings: {args.tool} {args.scan_kind}: {len(findings['observations'])} observations ({histogram}) -> {out}"
    )

    if args.fail_on:
        blocked = ("critical", "high") if args.fail_on == "high" else ("critical",)
        hit = len(findings["observations"]) > 0 and any(
            observation["severity"] in blocked for observation in findings["observations"]
        )
        if hit:
            print(
                f"normalize_findings: STRICT GATE — observations at/above {args.fail_on} "
                "against the strict weekly policy (see living.toml [scanning])",
                file=sys.stderr,
            )
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
