#!/usr/bin/env bash
# Runs the Huginn seam gate once for real and once per control, and checks how each run classifies
# (scripts/classify-huginn-seam-gate.sh). The controls exist because the gate exits 0 when an
# input is missing: a missing-capture run classified PASS is a failure of this test, not a pass.
#
#   real            the synthetic capture and its expected lists           -> PASS
#   no-capture      HUGINN_SEAM_PCAP names a file that does not exist     -> BLOCKED (gate exit 0)
#   no-checkout     HUGINN_HOME names a directory that does not exist     -> BLOCKED (gate exit 0)
#   no-jar          HUGINN_JAR names a jar that does not exist            -> BLOCKED (gate exit 0)
#   no-expected     a real capture given without HUGINN_SEAM_EXPECTED     -> BLOCKED (gate exit 0)
#   empty-capture   a valid pcap header with zero packets                 -> PARSE-ONLY (gate exit 1)
#   list-tampered   one expected violation removed from the list          -> FAIL (gate exit 1)
#   count-tampered  the expected UNDECIDABLE count off by one              -> FAIL (gate exit 1)
#
# and feeds the classifier five forged logs (a PASS marker with processed=0, with a violation
# mismatch, with a non-zero exit, a SKIP with exit 0, and an empty log with exit 0), none of which
# may classify PASS, plus one well-formed PASS log that must. Each gate run must also fail for the
# stated reason: a control that ends BLOCKED or FAIL for some other cause does not count.
#
# Same prerequisites as the gate (a Huginn checkout or HUGINN_JAR, Java 17, Maven, Python 3). If
# the real run is BLOCKED the result is BLOCKED and the exit code 2, never 0: a seam that was not
# exercised has not passed.
#
#   bash scripts/test-huginn-seam-gate.sh
#   # expect: [HST] RESULT status=PASS cases=14  exit 0
set -uo pipefail
cd "$(dirname "$0")/.."

T="build/huginn-seam-selftest"
rm -rf "$T"
mkdir -p "$T"
PY=""
for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PY="$c"; break; }; done

failures=0
cases=0
real_class=""

# $1 = case, $2 = expected class, $3 = expected gate exit ("" = any), $4 = a line the log must
# contain, so a run that fails for the wrong reason does not count ("" = none); env in $5...
expect() {
  local name="$1" want="$2" want_rc="$3" reason="$4"
  shift 4
  local log="$T/$name.log" rc got
  env "$@" bash scripts/run-huginn-seam-gate.sh >"$log" 2>&1
  rc=$?
  got="$(bash scripts/classify-huginn-seam-gate.sh "$log" "$rc")"
  cases=$((cases + 1))
  [ "$name" = "real" ] && real_class="$got"
  if [ "$got" != "$want" ] || { [ -n "$want_rc" ] && [ "$rc" != "$want_rc" ]; } \
     || { [ -n "$reason" ] && ! grep -qF -- "$reason" "$log"; }; then
    failures=$((failures + 1))
    echo "[HST] FAIL $name: classified $got (gate exit $rc) - expected $want${want_rc:+ (gate exit $want_rc)}${reason:+ with '$reason'}"
    tail -5 "$log" | sed 's/^/        /'
  else
    echo "[HST] ok   $name: $got (gate exit $rc) | $(grep -E '^\[HS\] RESULT ' "$log" | tail -1)"
  fi
  if [ "$name" != "real" ] && [ "$got" = "PASS" ]; then
    echo "[HST] FAIL $name: a control classified PASS"
  fi
}

forged() {  # $1 = case, $2 = exit code, $3... = the log's lines (no pipe: counters must survive)
  local log="$T/forged-$1.log" rc="$2" got
  shift 2
  if [ $# -gt 0 ]; then printf '%s\n' "$@" > "$log"; else : > "$log"; fi
  got="$(bash scripts/classify-huginn-seam-gate.sh "$log" "$rc")"
  cases=$((cases + 1))
  if [ "$got" = "PASS" ]; then
    failures=$((failures + 1))
    echo "[HST] FAIL $(basename "$log" .log): classified PASS"
  else
    echo "[HST] ok   $(basename "$log" .log): $got"
  fi
}

# ---- real run first: everything below depends on its prerequisites ------------------------------
expect real PASS 0 "[HS] GATE PASS (H1-H11)"
if [ "$real_class" = "BLOCKED" ]; then
  echo "[HST] the real run is BLOCKED, so the controls would prove nothing:"
  grep -E '^\[HS\] (SKIP|RESULT)' "$T/real.log"
  echo "[HST] RESULT status=BLOCKED"
  exit 2
fi
PCAP="build/huginn-seam-capture/huginn-seam-s7.pcap"

expect no-capture  BLOCKED 0 "no capture at" HUGINN_SEAM_PCAP="$T/no-such-capture.pcap"
expect no-checkout BLOCKED 0 "no Huginn checkout" HUGINN_HOME="$T/no-such-huginn" HUGINN_JAR=
expect no-jar      BLOCKED 0 "no huginn.jar" HUGINN_JAR="$T/no-such-huginn.jar"
expect no-expected BLOCKED 0 "no expected counts" HUGINN_SEAM_PCAP="$PCAP" HUGINN_SEAM_EXPECTED=

if [ -n "$PY" ]; then
  "$PY" -X utf8 scripts/make-huginn-seam-capture.py --empty "$T/empty.pcap" >/dev/null
  expect empty-capture PARSE-ONLY 1 "[HS] H1 => PASS" HUGINN_SEAM_PCAP="$T/empty.pcap" \
         HUGINN_SEAM_EXPECTED=scripts/fixtures/huginn-seam
else
  failures=$((failures + 1)); cases=$((cases + 1))
  echo "[HST] FAIL empty-capture: python not found, the empty capture cannot be written"
fi

cp -r scripts/fixtures/huginn-seam "$T/list-tampered"
sed -i '/m10\.0/d' "$T/list-tampered/violations-projection.txt"
expect list-tampered FAIL 1 "FAIL: H11 the projection violation list differs" HUGINN_SEAM_PCAP="$PCAP" HUGINN_SEAM_EXPECTED="$T/list-tampered"

cp -r scripts/fixtures/huginn-seam "$T/count-tampered"
sed -i 's/^undecidable_observations=2$/undecidable_observations=3/' "$T/count-tampered/counts.txt"
grep -qx 'undecidable_observations=3' "$T/count-tampered/counts.txt" \
  || { echo "[HST] FAIL the count tamper did not apply"; failures=$((failures + 1)); }
expect count-tampered FAIL 1 "FAIL: H10 2 UNDECIDABLE observations - expected 3" HUGINN_SEAM_PCAP="$PCAP" HUGINN_SEAM_EXPECTED="$T/count-tampered"

# ---- the classifier on its own ------------------------------------------------------------------
PASS_LINE='[HS] RESULT status=PASS processed=24 undecidable=2 violations=MATCH projection=3 swapped=2 control=5 huginn=x'
forged processed-zero 0 '[HS] GATE PASS (H1-H11)' \
  '[HS] RESULT status=PASS processed=0 undecidable=2 violations=MATCH projection=3 swapped=2 control=5 huginn=x'
forged violations-mismatch 0 '[HS] GATE PASS (H1-H11)' \
  '[HS] RESULT status=PASS processed=24 undecidable=2 violations=MISMATCH projection=3 swapped=2 control=5 huginn=x'
forged nonzero-exit 1 '[HS] GATE PASS (H1-H11)' "$PASS_LINE"
forged skip-exit-zero 0 '[HS] SKIP: no capture' '[HS] RESULT status=BLOCKED reason="no capture"'
forged empty-log 0
# The positive control for the classifier itself: without it, a classifier that never says PASS
# would satisfy every forged case above.
log="$T/forged-genuine.log"
printf '%s\n' '[HS] GATE PASS (H1-H11)' "$PASS_LINE" > "$log"
cases=$((cases + 1))
if [ "$(bash scripts/classify-huginn-seam-gate.sh "$log" 0)" = "PASS" ]; then
  echo "[HST] ok   forged-genuine: PASS"
else
  failures=$((failures + 1)); echo "[HST] FAIL forged-genuine: a well-formed PASS log did not classify PASS"
fi

echo ""
if [ "$failures" -ne 0 ]; then
  echo "[HST] RESULT status=FAIL failures=$failures cases=$cases"
  exit 1
fi
echo "[HST] RESULT status=PASS cases=$cases"
exit 0
