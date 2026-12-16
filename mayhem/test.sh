#!/usr/bin/env bash
# mayhem/test.sh — run coffeecatch's own suites (tests, tests_cxx, tests_jni; built by build.sh in the
# default and USE_UNWIND configurations of upstream's CI).
# Each case asserts what the handler reported (caught, signal number, message, nesting depth,
# restored handlers, backtrace frames); a case counts only when the runner prints "PASS <name>"
# and the runner's own "all N tests passed" total matches.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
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

ORACLE="$SRC/mayhem/out/oracle"
passed=0; failed=0; skipped=0
for runner in default/tests default/tests_cxx unwind/tests unwind/tests_cxx; do
  echo "== $runner"
  if [ ! -x "$ORACLE/$runner" ]; then
    echo "missing $runner — build.sh did not build the suite" >&2
    failed=$((failed + 1)); continue
  fi
  out=$("$ORACLE/$runner" 2>&1); rc=$?
  printf '%s\n' "$out"
  p=$(grep -c '^  PASS  ' <<<"$out"); f=$(grep -c '^  FAIL  ' <<<"$out"); s=$(grep -c '^  SKIP  ' <<<"$out")
  expected=$(sed -n 's/^running \([0-9]*\) coffeecatch.*tests\.\.\.$/\1/p' <<<"$out")
  # runner exited early, printed no cases, or its total disagrees with the cases seen
  if [ "$rc" -ne 0 ] || [ -z "$expected" ] || [ "$p" -eq 0 ] || [ $((p + f + s)) -ne "$expected" ] \
     || ! grep -q "^all $expected tests passed$" <<<"$out"; then
    [ "$f" -gt 0 ] || f=1
  fi
  # the USE_UNWIND build must compile in and pass the backtrace case
  if [ "$runner" = unwind/tests ] && ! grep -q '^  PASS  backtrace frames$' <<<"$out"; then
    echo "unwind/tests: 'backtrace frames' did not pass" >&2; f=$((f + 1))
  fi
  passed=$((passed + p)); failed=$((failed + f)); skipped=$((skipped + s))
done

# check-jni: one case (3 caught crashes through COFFEE_TRY_JNI, Java stack trace built, no ref leak).
echo "== unwind/tests_jni"; out=""
if [ -x "$ORACLE/unwind/tests_jni" ] && out=$("$ORACLE/unwind/tests_jni" 2>&1) \
   && printf '%s\n' "$out" && grep -q '^jni: 0 local refs left$' <<<"$out"; then
  passed=$((passed + 1))
else
  printf '%s\n' "${out:-missing unwind/tests_jni}"; failed=$((failed + 1))
fi
emit_ctrf "coffeecatch-tests" "$passed" "$failed" "$skipped"
