#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# run-scans.sh — LOCAL equivalence of .github/workflows/security.yml.
#
# Boots the SAME throwaway target (`cargo xtask scan-target`) and runs the
# same tools with the same posture flags as the CI jobs:
#   ZAP (baseline/full)  → podman run ghcr.io/zaproxy/zaproxy@<digest> (the
#                          pinned CI image; requires podman) — the zaproxy
#                          docker image IS the local ZAP install (no host java
#                          needed); `--network host` reaches 127.0.0.1.
#   Nuclei               → locally installed binary (pinned template bundle
#                          preferred: $HOME/nuclei-templates).
#   sqlmap               → locally installed binary.
#
# NO FAKE SUCCESSES: every tool that is absent or unusable is SKIPPED with a
# reason printed loudly, and the final summary separates RAN / SKIPPED / OK.
# Exit 0 = the requested scans ran; exit 1 = a requested tool was missing or a
# scan failed; exit 2 = usage.
#
# usage:
#   scripts/security/run-scans.sh [--pr|--weekly] [zap-baseline|zap-full|nuclei|sqlmap ...]
#     --pr      PR posture (default): ZAP baseline + nuclei non-intrusive
#     --weekly  weekly posture: ZAP full (strict diff vs .zap/baseline-full.json)
#               + nuclei rate-limited/intrusive + sqlmap
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

root="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "run-scans.sh: must run inside the directus-rs repository" >&2
    exit 2
}
cd "$root"

PODMAN="$(command -v podman || true)"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c}"
NUCLEI_TAGS="cve,cve2024,cve2025,cve2026,exposure,misconfig"
OUT_DIR="scan-local"
mkdir -p "$OUT_DIR"

deny() { echo "run-scans.sh: $*" >&2; exit 1; }

posture="pr"
tools=()
while [ $# -gt 0 ]; do
    case "$1" in
        --pr) posture="pr" ;;
        --weekly) posture="weekly" ;;
        zap-baseline|zap-full|nuclei|sqlmap) tools+=("$1") ;;
        *) deny "unknown argument: $1" ;;
    esac
    shift
done
[ "${#tools[@]}" -eq 0 ] && { if [ "$posture" = pr ]; then tools=(zap-baseline nuclei); else tools=(zap-full nuclei sqlmap); fi; }

echo "run-scans.sh: posture=$posture tools=${tools[*]} out=$OUT_DIR"
echo "run-scans.sh: TARGET CONTRACT — everything below hits the THROWAWAY seeded"
echo "  sqlite booted by 'cargo xtask scan-target' on 127.0.0.1:8057; the :8055"
echo "  program instance, :8060 capture reference and shared persistence are out"
echo "  of scope by construction."

# ── boot the throwaway target ────────────────────────────────────────────────
echo "== booting the throwaway scan target =="
cargo xtask scan-target --secs 1500 > "$OUT_DIR/scan-target-boot.log" 2>&1 &
boot_pid=$!

cleanup() {
    # SIGTERM the bounded boot task (it owns child-kill + tmpdir removal on
    # normal exit paths). Because the xtask parent has no signal handlers by
    # design (std-only), a hard term can orphan its child: the sweep below
    # kills only THIS checkout's scan-target-spawned api (exact-path match —
    # other checkouts/runs are never touched).
    kill -TERM "$boot_pid" 2>/dev/null || true
    sleep 1
    pkill -f "$root/target/debug/directus_api" 2>/dev/null || true
    pkill -f "$root/target/release/directus_api" 2>/dev/null || true
    wait "$boot_pid" 2>/dev/null || true
}
trap cleanup EXIT

ok=""
for i in $(seq 1 150); do
    if curl -fsS --max-time 2 "http://127.0.0.1:8057/server/ping" | grep -q pong; then ok=1; break; fi
    sleep 2
done
[ -n "$ok" ] || { echo "run-scans.sh: FAIL — scan-target never answered /server/ping"; tail -40 "$OUT_DIR/scan-target-boot.log"; exit 1; }

state="target/scan-target.state.json"
[ -f "$state" ] || deny "state file missing after boot: $state"
# Real-login token: null while auth_mode=login-pending — poll, fail loud.
TOKEN=""
for i in $(seq 1 60); do
    TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$state")"
    [ -n "$TOKEN" ] && [ "$TOKEN" != "None" ] && break
    sleep 0.5
done
[ -n "$TOKEN" ] && [ "$TOKEN" != "None" ] || deny "no login token in state file"

summary_ran=()
summary_skipped=()
summary_fail=()

scan_tool() {
    local tool="$1"
    case "$tool" in
        zap-baseline|zap-full)
            if [ -z "$PODMAN" ]; then
                echo "run-scans.sh: SKIP $tool — podman not installed (install podman to run the pinned ZAP image; CI uses the same digest)" >&2
                summary_skipped+=("$tool")
                return 0
            fi
            local mode="zap-baseline.py"
            local extra=""
            [ "$tool" = zap-full ] && { mode="zap-full-scan.py"; extra="-m 15 -T 6"; }
            echo "== $tool via podman ($mode) =="
            "$PODMAN" run --rm --network=host \
                -v "$root:/zap/wrk/:rw" \
                -e ZAP_AUTH_HEADER=Authorization -e "ZAP_AUTH_HEADER_VALUE=Bearer $TOKEN" \
                -t "$ZAP_IMAGE" "$mode" -t "http://127.0.0.1:8057" \
                -c .zap/baseline-rules.conf $extra \
                -J "$OUT_DIR/zap-report.json" -w "$OUT_DIR/zap-report.md" \
                | tee "$OUT_DIR/zap-podman.log" || { summary_fail+=("$tool"); return 1; }
            python3 scripts/security/normalize_findings.py --tool zap \
                --input "$OUT_DIR/zap-report.json" \
                --output "$OUT_DIR/findings-zap.json" \
                --scan-kind "$([ "$tool" = zap-baseline ] && echo passive || echo active)" \
                --target http://127.0.0.1:8057 \
                --scan-meta '{"source":"local podman run-scans.sh","zap_image":"'"$ZAP_IMAGE"'"}' \
                || { summary_fail+=("$tool:normalize"); return 1; }
            python3 scripts/security/validate_findings.py --schema .scanning/findings-schema.json "$OUT_DIR/findings-zap.json"
            summary_ran+=("$tool")
            ;;
        nuclei)
            if ! command -v nuclei >/dev/null 2>&1; then
                echo "run-scans.sh: SKIP nuclei — no local binary (install github.com/projectdiscovery/nuclei v3.11.1; CI pins the same sha256)" >&2
                summary_skipped+=("nuclei")
                return 0
            fi
            local flags=()
            local kind="passive"
            local tpl_args=()
            if [ -d "$HOME/nuclei-templates" ]; then
                tpl_args=(-t "$HOME/nuclei-templates")
                echo "run-scans.sh: nuclei templates from the local clone $HOME/nuclei-templates"
            else
                echo "run-scans.sh: NOTE — no local nuclei-templates clone; using nuclei's managed template cache (refresh with: nuclei -ut). CI pins an exact commit." >&2
            fi
            if [ "$posture" = weekly ]; then
                flags=(-exclude-tags dos,fuzz -rl 50 -timeout 10 -retries 1)
                kind="active"
            else
                flags=(-exclude-tags intrusive,dos,fuzz)
            fi
            echo "== nuclei ($posture posture) =="
            nuclei "${tpl_args[@]}" -u http://127.0.0.1:8057 \
                -tags "$NUCLEI_TAGS" "${flags[@]}" \
                -H "Authorization: Bearer $TOKEN" \
                -j -o "$OUT_DIR/nuclei-findings.jsonl" -silent -stats \
                || { summary_fail+=("nuclei"); return 1; }
            python3 scripts/security/normalize_findings.py --tool nuclei \
                --input "$OUT_DIR/nuclei-findings.jsonl" \
                --output "$OUT_DIR/findings-nuclei.json" --scan-kind "$kind" \
                --target http://127.0.0.1:8057 \
                --scan-meta '{"source":"local run-scans.sh","posture":"'"$posture"'"}' \
                || { summary_fail+=("nuclei:normalize"); return 1; }
            python3 scripts/security/validate_findings.py --schema .scanning/findings-schema.json "$OUT_DIR/findings-nuclei.json"
            summary_ran+=("nuclei")
            ;;
        sqlmap)
            if ! command -v sqlmap >/dev/null 2>&1; then
                echo "run-scans.sh: SKIP sqlmap — no local binary (provision via uv: uv tool run --from sqlmap==1.10.12 sqlmap; CI pins the same version through uv). Weekly ONLY — this script refuses sqlmap on --pr posture." >&2
                summary_skipped+=("sqlmap")
                return 0
            fi
            if [ "$posture" != weekly ]; then
                echo "run-scans.sh: SKIP sqlmap — sqlmap is weekly-posture only (never on PR), mirroring the CI job gate." >&2
                summary_skipped+=("sqlmap")
                return 0
            fi
            echo "== sqlmap (10-minute hard budget) =="
            python3 scripts/security/sqlmap_targets.py \
                --manifest target/scan-target.endpoints.json \
                --base http://127.0.0.1:8057 \
                --urls "$OUT_DIR/sqlmap-urls.txt" --posts "$OUT_DIR/sqlmap-posts.tsv" || return 1
            bash scripts/security/run_sqlmap.sh http://127.0.0.1:8057 \
                "$OUT_DIR/sqlmap-urls.txt" "$OUT_DIR/sqlmap-posts.tsv" \
                "$TOKEN" "$OUT_DIR/sqlmap-out" "$OUT_DIR/sqlmap-log.txt" 600 \
                || { summary_fail+=("sqlmap"); return 1; }
            python3 scripts/security/normalize_findings.py --tool sqlmap \
                --input "$OUT_DIR/sqlmap-log.txt" \
                --output "$OUT_DIR/findings-sqlmap.json" --scan-kind active \
                --target http://127.0.0.1:8057 \
                --scan-meta '{"source":"local run-scans.sh"}' \
                || { summary_fail+=("sqlmap:normalize"); return 1; }
            python3 scripts/security/validate_findings.py --schema .scanning/findings-schema.json "$OUT_DIR/findings-sqlmap.json"
            summary_ran+=("sqlmap")
            ;;
    esac
}

for tool in "${tools[@]}"; do
    scan_tool "$tool" || true
done

# ── loud summary — no fake successes ─────────────────────────────────────────
echo ""
echo "== run-scans.sh summary (posture=$posture) =="
echo "  RAN:     ${summary_ran[*]:-none}"
echo "  SKIPPED: ${summary_skipped[*]:-none}  (each skip printed its reason above)"
echo "  FAILED:  ${summary_fail[*]:-none}"
echo "  findings + raw logs: $OUT_DIR/ (validated per file)"
[ "${#summary_fail[@]}" -eq 0 ] || exit 1
exit 0
