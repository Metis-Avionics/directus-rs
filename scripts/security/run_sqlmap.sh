#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# run_sqlmap.sh — the sqlmap driver shared by CI (.github/workflows/
# security.yml SQLMAP job) and the local equivalent (scripts/security/
# run-scans.sh), so neither can drift.
#
# TARGET CONTRACT (loud, by construction):
#   the target is ALWAYS `cargo xtask scan-target` — a THROWAWAY fixture-seeded
#   sqlite on 127.0.0.1 that is created and destroyed per boot. sqlmap's write
#   probes (POST creates) hit only that disposable instance; NO shared state
#   is harmed: the :8055 program instance, the :8060 capture reference and any
#   postgres persistence belong to other rungs and are never in scope.
#
# BUDGET: one hard wall-clock budget for the WHOLE run (default 600s = the
#   documented 10-minute cap), enforced by re-execing under `timeout`. The
#   GET pass and every POST probe together must fit it.
#
# usage:
#   run_sqlmap.sh <base-url> <urls-file> <posts-tsv> <token> <output-dir> <log-file> [budget-secs]
#
# posts-tsv line: "<id>\t<url>\t<json-body>" (from scripts/security/sqlmap_targets.py)
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

deny_usage() { echo "run_sqlmap.sh: usage: run_sqlmap.sh <base-url> <urls-file> <posts-tsv> <token> <output-dir> <log-file> [budget-secs]" >&2; exit 2; }
[ $# -ge 6 ] || deny_usage

base_url="$1"; urls_file="$2"; posts_tsv="$3"; token="$4"
out_dir="$5"; log_file="$6"; budget="${7:-600}"

for req in "$urls_file" "$posts_tsv"; do
    [ -f "$req" ] || { echo "run_sqlmap.sh: missing $req (did sqlmap_targets.py run?)" >&2; exit 2; }
done

command -v sqlmap >/dev/null 2>&1 || {
    echo "run_sqlmap.sh: SKIPPED — sqlmap not installed (loud skip, no fake success; provision with: uv tool run --from sqlmap==1.10.12 sqlmap (uv from Astral; CI puts that behind a sqlmap shim on PATH))" >&2
    exit 2
}
command -v timeout >/dev/null 2>&1 || {
    echo "run_sqlmap.sh: SKIPPED — GNU timeout not available for the hard budget" >&2
    exit 2
}

# Single-budget re-exec: everything below runs under `timeout` exactly once.
if [ "${_RUN_SQLMAP_BUDGETED:-}" != "1" ]; then
    exec timeout "$budget" env _RUN_SQLMAP_BUDGETED=1 RUN_SQLMAP_BUDGET="$budget" "$0" \
        "$base_url" "$urls_file" "$posts_tsv" "$token" "$out_dir" "$log_file"
fi

mkdir -p "$out_dir"
log="$log_file"
echo "== sqlmap against $base_url — throwaway seeded sqlite, whole-run budget ${RUN_SQLMAP_BUDGET}s ==" >> "$log"
rc=0

# One multi-target pass over every GET fixture endpoint (filters, search,
# paths, server slices, sort/aggregate grammar).
sqlmap \
    --batch --level=2 --risk=2 --timeout=15 --threads=4 \
    --output-dir="$out_dir" -m "$urls_file" \
    --headers="Authorization: Bearer $token" \
    --flush-session 2>&1 | tee -a "$log" || rc=$?

# POST endpoints one at a time (create probes land on the throwaway DB).
while IFS=$'\t' read -r ident url body; do
    [ -n "$ident" ] || continue
    echo "== sqlmap POST probe: $ident $url ==" | tee -a "$log"
    sqlmap \
        --batch --level=2 --risk=2 --timeout=15 --threads=2 \
        --output-dir="$out_dir" -u "$url" --data="$body" \
        --headers="Authorization: Bearer $token" \
        --flush-session 2>&1 | tee -a "$log" || rc=$?
done < "$posts_tsv"

if [ "$rc" -ne 0 ]; then
    echo "run_sqlmap.sh: sqlmap exited nonzero (rc=$rc) — INVESTIGATE: budget kill or flagged findings; log: $log" >&2
else
    echo "run_sqlmap.sh: sqlmap pass complete (clean exit)" >> "$log"
fi
exit "$rc"
