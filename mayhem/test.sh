#!/usr/bin/env bash
#
# mayhem/test.sh — RUNS the known-answer selftest that mayhem/build.sh built (normal flags)
# and maps its PASS/FAIL lines to CTRF. Upstream's gtest suite needs the full liberizo
# (conan, libnice, FFmpeg, gmock), so these cases re-state its depacketizer / extension
# processor expectations plus RFC-derived parser and RTCP known answers.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

RUNNER="$SRC/build/mayhem/bin/erizo_selftest"
EXPECTED=31   # number of cases in mayhem/selftest/erizo_selftest.cc
if [ ! -x "$RUNNER" ]; then
  echo "test.sh: $RUNNER missing — mayhem/build.sh did not build the selftest" >&2
  emit_ctrf "erizo-selftest" 0 "$EXPECTED"
  exit 1
fi

out="$("$RUNNER" 2>&1)"; rc=$?
echo "$out"
passed=$(grep -c '^PASS ' <<<"$out")
failed=$(grep -c '^FAIL ' <<<"$out")
# Cases that never reported (crash, early exit, no-op binary) count as failed.
missing=$(( EXPECTED - passed - failed ))
[ "$missing" -gt 0 ] && failed=$(( failed + missing ))
grep -q "^SUMMARY $passed " <<<"$out" || { [ "$failed" -gt 0 ] || failed=1; }
[ "$rc" -eq 0 ] || { [ "$failed" -gt 0 ] || failed=1; }
emit_ctrf "erizo-selftest" "$passed" "$failed"
