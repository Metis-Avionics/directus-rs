#!/usr/bin/env bash
# tests/web/provision-webkit-libs.sh — sudo-less WebKit provisioning for hosts
# where `playwright install-deps` cannot run (no root). Two steps, both loud:
#
#   1. extract the libavif16 dependency closure from the distro archive
#      (apt-get DOWNLOAD only — no root, no system mutation) into a
#      user-private dir, and record it as the driver's WEB_E2E_LD_EXTRA;
#   2. patch the playwright webkit bundle wrappers so the recorded dir
#      survives launch (the vendor wrapper overwrites LD_LIBRARY_PATH with
#      its bundle dirs; the patch appends the recorded dir when the env var
#      is present). Re-running `playwright install` restores the vendor
#      wrapper — run this script again after re-provisioning browsers.
#
# CI (ubuntu runners with sudo) does NOT use this file: the web-e2e workflow
# runs `playwright install --with-deps chromium webkit` and the recorded path
# file stays absent — launches then use the system's library posture.
#
# Never fakes success: every unverifiable step exits nonzero with the reason.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
deps_dir="$here/.webkit-deps"
mkdir -p "$deps_dir"/work "$deps_dir"/lib

dry="$(pnpm --dir "$here" exec playwright install webkit --dry-run 2>/dev/null || true)"
webkit_dir="$(printf '%s\n' "$dry" | sed -n 's/.*Install location:[[:space:]]*//p' | head -1)"
if [ -z "$webkit_dir" ] || [ ! -d "$webkit_dir" ]; then
  echo "FAIL: cannot resolve the webkit bundle dir — provision browsers first:" >&2
  echo "  pnpm --dir tests/web exec playwright install chromium webkit" >&2
  exit 1
fi

resolve_missing() { for soname in "$@"; do (ldconfig -p 2>/dev/null | grep -q "$soname") || echo "$soname"; done; }

declare -A packages=(
  ["libavif.so.16"]="libavif16"
  ["libgav1.so.1"]="libgav1-1"
  ["libsvtav1enc.so.1d1"]="libsvtav1enc1d1"
  ["libyuv.so.0"]="libyuv0"
)
missing="$(mktemp)"
resolve_missing "${!packages[@]}" >"$missing" || true
if [ ! -s "$missing" ]; then
  echo "webkit system libs fully resolvable via ldconfig — recording an empty extra-lib dir"
  printf '%s\n' "" >"$deps_dir/ld-extra.txt"
else
  while read -r soname; do
    package="${packages[$soname]}"
    echo "fetching $package (provides $soname) from the configured archive …"
    (cd "$deps_dir/work" && apt-get download "$package" 2>&1 | tail -1)
    for deb in "$deps_dir/work/$package"_*.deb; do
      dpkg-deb -x "$deb" "$deps_dir/work/root"
    done
  done <"$missing"
  cp -u "$deps_dir/work/root"/usr/lib/*/lib*.so.* "$deps_dir/lib/"
  printf '%s\n' "$deps_dir/lib" >"$deps_dir/ld-extra.txt"
fi

if [ ! -s "$deps_dir/ld-extra.txt" ]; then
  printf '%s\n' "" >"$deps_dir/ld-extra.txt"
fi

# Step 2 — the vendor wrapper patch (idempotent). WEB_E2E_LD_EXTRA is applied
# by the driver only when this provisioning exists; the wrapper must forward it.
extra_dir="$(cat "$deps_dir/ld-extra.txt")"
if [ -n "$extra_dir" ]; then
  for wrapper in "$webkit_dir/minibrowser-wpe/MiniBrowser" "$webkit_dir/minibrowser-gtk/MiniBrowser"; do
    [ -f "$wrapper" ] || { echo "FAIL: wrapper missing: $wrapper" >&2; exit 1; }
    if grep -q 'WEB_E2E_LD_EXTRA' "$wrapper"; then
      echo "already patched: $wrapper"
    else
      sed -i 's|export LD_LIBRARY_PATH="\${MYDIR}/lib:\${MYDIR}/sys/lib"|export LD_LIBRARY_PATH="${MYDIR}/lib:${MYDIR}/sys/lib${WEB_E2E_LD_EXTRA:+:$WEB_E2E_LD_EXTRA}"|' "$wrapper"
      grep -q 'WEB_E2E_LD_EXTRA' "$wrapper" || { echo "FAIL: wrapper patch did not apply: $wrapper" >&2; exit 1; }
      echo "patched: $wrapper (forwards WEB_E2E_LD_EXTRA)"
    fi
  done
fi

# Final verification: the headless MiniBrowser must fully resolve its libs.
found_bin="$(find "$webkit_dir/minibrowser-wpe" -name MiniBrowser -path '*bin*' | head -1)"
[ -n "$found_bin" ] || { echo "FAIL: MiniBrowser binary not found under $webkit_dir" >&2; exit 1; }
ld_path="$webkit_dir/minibrowser-wpe/lib:$webkit_dir/minibrowser-wpe/sys/lib"
[ -n "$extra_dir" ] && ld_path="$ld_path:$extra_dir"
unresolved="$(LD_LIBRARY_PATH="$ld_path" ldd "$found_bin" | grep 'not found' || true)"
if [ -n "$unresolved" ]; then
  echo "FAIL: unresolved libraries remain (run as root: playwright install-deps webkit):" >&2
  echo "$unresolved" >&2
  exit 1
fi
echo "OK: headless MiniBrowser fully resolves — WebKit launches may proceed"
echo "recorded: $deps_dir/ld-extra.txt (WEB_E2E_LD_EXTRA for the e2e driver)"
