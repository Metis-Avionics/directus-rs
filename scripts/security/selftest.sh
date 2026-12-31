#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# selftest.sh — machine-checked conformance of the scanning pipeline WITHOUT
# running any scanner:
#
#   1. every committed valid synthetic fixture conforms to the schema;
#   2. the deliberately-invalid fixture is REJECTED by the validator
#      (positive + negative proof, so CI can never silently lose validation);
#   3. each normalizer turns its committed RAW fixture (real tool output
#      shapes) into a schema-conformant findings file;
#   4. the aggregate script merges the synthetic files and emits the summary;
#   5. baseline_diff correctly FAILS on the new high observation in the
#      synthetic zap fixture and PASSES at a higher threshold.
#
# Exit 0 = all machine-checks green. Runs in CI (security.yml FINDINGS job)
# and locally (scripts/security/run-scans.sh --validate, docs gate).
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(git -C "$script_dir" rev-parse --show-toplevel 2>/dev/null || echo "$script_dir/..")"
schema="$root/.scanning/findings-schema.json"
fixtures="$root/.scanning/fixtures"
validator="$root/scripts/security/validate_findings.py"
normalizer="$root/scripts/security/normalize_findings.py"
baseline_diff="$root/scripts/security/baseline_diff.py"
aggregator="$root/scripts/security/aggregate_findings.py"

python3="$(command -v python3)" || { echo "selftest: python3 required" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

deny() { echo "selftest: FAIL — $*" >&2; exit 1; }
[ -f "$schema" ] || deny "findings schema missing: $schema"

echo "== 1. valid synthetic fixtures conform =="
for fixture in findings-synthetic-nuclei.json findings-synthetic-zap.json findings-synthetic-sqlmap.json findings-synthetic-native.json findings-synthetic-baseline.json; do
    "$python3" "$validator" --schema "$schema" "$fixtures/$fixture" \
        || deny "$fixture does not conform (it must)"
done

echo "== 2. the invalid fixture is rejected =="
if "$python3" "$validator" --schema "$schema" "$fixtures/findings-synthetic-invalid.json" >/dev/null 2>&1; then
    deny "the validator ACCEPTED findings-synthetic-invalid.json — it must reject it"
fi
echo "   the validator rejects the invalid fixture (correct)"

echo "== 3. normalizers on committed raw fixtures =="
"$python3" "$normalizer" --tool nuclei --input "$fixtures/raw-nuclei.jsonl" \
    --output "$tmp/findings-nuclei.json" --scan-kind active \
    --target http://127.0.0.1:8057 --scan-meta '{"selftest":"true"}' \
    || deny "nuclei normalizer failed"
"$python3" "$normalizer" --tool zap --input "$fixtures/raw-zap.json" \
    --output "$tmp/findings-zap.json" --scan-kind active \
    --target http://127.0.0.1:8057 --scan-meta '{"selftest":"true"}' \
    || deny "zap normalizer failed"
"$python3" "$normalizer" --tool sqlmap --input "$fixtures/raw-sqlmap.log" \
    --output "$tmp/findings-sqlmap.json" --scan-kind active \
    --target http://127.0.0.1:8057 --scan-meta '{"selftest":"true"}' \
    || deny "sqlmap normalizer failed"

count_observations() {
    "$python3" - "$1" <<'PY'
import json, sys
document = json.load(open(sys.argv[1]))
print(len(document.get("observations", [])))
PY
}
[ "$(count_observations "$tmp/findings-nuclei.json")" -ge 2 ] \
    || deny "nuclei normalizer produced too few observations from the raw fixture"
[ "$(count_observations "$tmp/findings-zap.json")" -eq 3 ] \
    || deny "zap normalizer should see 3 alerts from the raw fixture"
[ "$(count_observations "$tmp/findings-sqlmap.json")" -eq 2 ] \
    || deny "sqlmap normalizer should see 2 injection blocks from the raw fixture"
for normalized in "$tmp/findings-nuclei.json" "$tmp/findings-zap.json" "$tmp/findings-sqlmap.json"; do
    "$python3" "$validator" --schema "$schema" "$normalized" \
        || deny "normalizer output does not conform: $normalized"
done
echo "   all three normalizers emitted schema-conformant files"

echo "== 4. the aggregate merges deterministically =="
mkdir -p "$tmp/aggregate"
cp "$tmp/findings-nuclei.json" "$tmp/findings-zap.json" "$tmp/findings-sqlmap.json" "$tmp/aggregate/"
cp "$fixtures/findings-synthetic-native.json" "$tmp/aggregate/findings-native.json"
"$python3" "$aggregator" --schema "$schema" --findings-dir "$tmp/aggregate" \
    --output "$tmp/findings-all.json" > "$tmp/summary.md" \
    || deny "aggregator failed"
"$python3" "$validator" --schema "$schema" "$tmp/findings-all.json" \
    || deny "aggregated file does not conform"
grep -q "MISSING" "$tmp/summary.md" && deny "the aggregate summary must not report missing tools here"
echo "   aggregate emitted + conforms ($(count_observations "$tmp/findings-all.json") observations)"

echo "== 5. baseline diff: fail on NEW high, pass at critical threshold =="
if "$python3" "$baseline_diff" --baseline "$fixtures/findings-synthetic-baseline.json" \
    --findings "$fixtures/findings-synthetic-zap.json" --min-severity high >/dev/null 2>&1; then
    deny "baseline_diff accepted a NEW high-risk observation — it must fail (exit 2)"
fi
"$python3" "$baseline_diff" --baseline "$fixtures/findings-synthetic-baseline.json" \
    --findings "$fixtures/findings-synthetic-zap.json" --min-severity critical >/dev/null 2>&1 \
    || deny "baseline_diff failed at the critical threshold where it must pass"
echo "   baseline_diff fails on new high (correct) and passes at critical (correct)"

echo "selftest: ALL SCANNING PIPELINE CHECKS GREEN"
exit 0
