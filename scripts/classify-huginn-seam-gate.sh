#!/usr/bin/env bash
# Classify one run of run-huginn-seam-gate.sh from its output and exit code.
#
# The gate exits 0 when a prerequisite is missing (no Huginn checkout, no jar, no capture), as it
# always has, so an exit code alone cannot say PASS. This reads the run the way a test record must:
#
#   BLOCKED     the run printed [HS] SKIP or "RESULT status=BLOCKED" - whatever the exit code
#   PARSE-ONLY  the capture held no packet; Huginn parsed the projection and nothing more was tested
#   PASS        exit 0 AND the "[HS] GATE PASS (H1-H11)" marker AND exactly one RESULT line saying
#               status=PASS with processed > 0 and violations=MATCH AND no [HS] FAIL line
#   FAIL        anything else, including exit 0 with none of the above
#
#   bash scripts/classify-huginn-seam-gate.sh <gate-output.log> <gate-exit-code>
#   # prints the class; exits 0 only for PASS
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: classify-huginn-seam-gate.sh <log> <exit-code>" >&2; exit 2; }
log="$1"
rc="$2"
[ -f "$log" ] || { echo "FAIL"; exit 1; }

clean="$(tr -d '\r' < "$log")"
results="$(printf '%s\n' "$clean" | grep -E '^\[HS\] RESULT ' || true)"
n_results="$(printf '%s\n' "$results" | grep -c . || true)"
last="$(printf '%s\n' "$results" | tail -1)"

if printf '%s\n' "$clean" | grep -q '^\[HS\] SKIP:' || [[ "$last" == *"status=BLOCKED"* ]]; then
  echo "BLOCKED"; exit 1
fi
if [[ "$last" == *"status=PARSE-ONLY"* ]]; then
  echo "PARSE-ONLY"; exit 1
fi
if [ "$rc" = "0" ] && [ "$n_results" -eq 1 ] \
   && printf '%s\n' "$clean" | grep -qx '\[HS\] GATE PASS (H1-H11)' \
   && ! printf '%s\n' "$clean" | grep -q '^\[HS\] FAIL' \
   && [[ "$last" =~ ^\[HS\]\ RESULT\ status=PASS\ processed=([0-9]+)\ undecidable=([0-9]+)\ violations=MATCH\  ]] \
   && [ "${BASH_REMATCH[1]}" -gt 0 ]; then
  echo "PASS"; exit 0
fi
echo "FAIL"; exit 1
