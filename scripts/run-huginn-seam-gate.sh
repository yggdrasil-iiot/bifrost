#!/usr/bin/env bash
# HUGINN SEAM GATE (R7 acceptance): is the governed edge the only write path?
#
# ADOPTION.md calls this "the Huginn <-> Bifrost seam, including the surface mismatch" and
# hard-blocks phase 4 on it. The mismatch is deeper than vocabulary: Huginn decodes Modbus/S7comm
# and identifies by IP; Bifrost speaks MQTT then OPC-UA and identifies by principal. The two
# surfaces do not overlap on protocol AT ALL, so any design that maps the vocabularies is a lie --
# there is no shared observation to map.
#
# What the seam can honestly answer needs no overlap, and in fact the reverse: a Modbus or S7 write
# landing on governed equipment, over a protocol the edge does not even speak, IS the bypass.
# ENTERPRISE.md already says that blind spot is Huginn's reason to exist.
#
# The one irreducible input is DECLARED, not discovered: which governed equipment is which peer.
# No byte on the wire says 10.10.10.10 is Line1-Mixer.
#
#   H1  conduit-project emits a document and HUGINN PARSES IT. A contract error exits 2, so this is
#       the seam's minimum claim -- the projection satisfies an existing contract, unmodified
#   H2  the bypass is visible at all: 10.10.10.30 is reported writing to 10.10.10.10 over S7COMM.
#       NECESSARY BUT NOT SUFFICIENT -- Huginn is deny-by-default over the whole capture, so a
#       violation here appears under any policy. H3, H5 and H8 attribute it to the projection
#   H3  THE DECLARATION IS HONOURED: 10.10.10.20, the declared edge, is NOT reported. Without this,
#       H2 is satisfied by deny-by-default flagging everything, which proves nothing
#   H4  Huginn exits 1 (violations), not 2 (contract error) -- easy to confuse from non-zero alone
#   H5  swapping the binding moves the violation. The projection drives the verdict; the capture is
#       constant, so the finding cannot be an artifact of the pcap
#   H6  a ref not in the governed registry is refused and NO output file is written
#   H7  the emitted document names the registry and says the binding is declared
#   H8  against a CONTROL policy that says nothing about the PLC, both hosts are violations; under
#       the projection exactly one stops being reported. That difference IS the contribution --
#       the projection exempts the declared edge, and nothing else
#
# INJECTION COVERAGE, stated because it is not 8 of 8 and pretending otherwise would be the exact
# failure this discipline exists to catch. Five rows have an isolating injection -- a defect that
# flips that row and no earlier one: H1, H3, H5, H6, H7. Three cannot have one, structurally:
#
#   H2  cannot be flipped by ANY defect in Bifrost's code. Huginn is deny-by-default over the whole
#       capture, so the bypass stops being reported only if the policy ALLOWS it -- and the writer
#       only ever emits rules FROM the edge. Making 10.10.10.30 allowed means declaring it the edge,
#       which is H5's legitimate behaviour, not a defect. H2 is a precondition, and labelled as one.
#   H4  its unique claim over H1 is "exit 1, not 0". Exit 0 needs every observed conversation to be
#       allowed, which two peers and four rules cannot cover. Any contract error trips H1 first.
#   H8  tests the SAME code property as H3 -- that the declared edge is exempted -- and adds the
#       control that makes the property attributable rather than a second behaviour. Every defect
#       that breaks it breaks H3, which runs earlier on the same report.
#
# THREE ROWS PIN THE RUN TO EXACT NUMBERS, so a report that merely looks plausible cannot pass:
#
#   H9   the projection carries the bound equipment at the address the operator gave, and no other
#        peer. Nothing is inferred from a name (the edge's own peer id is not an address)
#   H10  every report processed exactly the packets the synthetic capture holds (> 0) and counts
#        exactly the expected UNDECIDABLE observations. An empty capture stops here: it proved H1,
#        a parse, and nothing else (status=PARSE-ONLY, exit 1)
#   H11  the violation lists under the projection, the swapped projection and the control equal
#        scripts/fixtures/huginn-seam/violations-*.txt line for line, in order
#
# THE CAPTURE is synthetic: scripts/make-huginn-seam-capture.py builds it from constants (no
# recorded traffic, no personal data, RFC 1918 addresses), so it is redistributable and
# byte-identical on every run; its SHA-256 is pinned in scripts/fixtures/huginn-seam/SHA256SUMS.
# The expected counts and lists beside it were derived from the generator, not from a Huginn run.
# HUGINN_SEAM_PCAP replaces it (controls only); a replacement without HUGINN_SEAM_EXPECTED, a
# directory laid out like scripts/fixtures/huginn-seam, can at most end BLOCKED.
#
# Needs a Huginn checkout (beside Bifrost, or $HUGINN_HOME; $HUGINN_JAR names a prebuilt jar and
# turns off the build), Java 17, Maven and Python 3. No broker, no Docker.
#
# EXIT 0 DOES NOT MEAN PASS. A missing checkout, jar, capture or generator prints [HS] SKIP and
# "[HS] RESULT status=BLOCKED" and still exits 0, as it always has. Read the last line, or let
# scripts/classify-huginn-seam-gate.sh read it: PASS needs exit 0, the GATE PASS marker, a
# processed count above zero and violations=MATCH together. scripts/test-huginn-seam-gate.sh runs
# the gate and its missing-input controls and fails if a control is ever classified PASS.
#
#   bash scripts/run-huginn-seam-gate.sh
#   # expect: [HS] GATE PASS (H1-H11), then [HS] RESULT status=PASS ...  exit 0
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cygpath >/dev/null 2>&1 || cygpath() { printf '%s\n' "${@: -1}"; }

WORK="build/huginn-seam-gate"
PLC="10.10.10.10"          # the S7 device both hosts write to in the capture
EDGE_HOST="10.10.10.20"    # declared as the governed edge in the main run
OTHER_HOST="10.10.10.30"   # the bypass: writes to the PLC without being the edge

FIXTURES="scripts/fixtures/huginn-seam"

fail() {
  echo "[HS] FAIL: $*"
  echo "[HS] RESULT status=FAIL"
  exit 1
}

# A missing prerequisite is not a pass and not a failure of the seam. Exit 0 is kept so existing
# callers do not change, and the RESULT line says what the run actually was.
blocked() {
  echo "[HS] SKIP: $*"
  echo "[HS] The seam cannot be proved without running the tool that reads the projection."
  echo "[HS] RESULT status=BLOCKED reason=\"$*\""
  exit 0
}

# ---------------------------------------------------------------------------
HUGINN_HOME="${HUGINN_HOME:-$(pwd)/../huginn}"
[ -d "$HUGINN_HOME" ] || blocked "no Huginn checkout at $HUGINN_HOME (set HUGINN_HOME to point at one)"
if [ -n "${HUGINN_JAR:-}" ]; then
  [ -f "$HUGINN_JAR" ] || blocked "no huginn.jar at $HUGINN_JAR (HUGINN_JAR is set, so nothing is built)"
else
  HUGINN_JAR="$HUGINN_HOME/cli/target/huginn.jar"
  if [ ! -f "$HUGINN_JAR" ]; then
    echo "[HS] building Huginn at $HUGINN_HOME"
    ( cd "$HUGINN_HOME" && mvn -q install -DskipTests ) || fail "could not build Huginn"
  fi
  [ -f "$HUGINN_JAR" ] || blocked "no huginn.jar at $HUGINN_JAR"
fi
HUGINN_COMMIT="$(git -C "$HUGINN_HOME" rev-parse HEAD 2>/dev/null || echo unknown)"
echo "[HS] huginn commit=$HUGINN_COMMIT jar-sha256=$(sha256sum "$HUGINN_JAR" | cut -d' ' -f1)"

# The capture: the synthetic one by default, regenerated and checked against its pinned hash.
if [ -n "${HUGINN_SEAM_PCAP:-}" ]; then
  PCAP="$HUGINN_SEAM_PCAP"
  EXPECTED="${HUGINN_SEAM_EXPECTED:-}"
  [ -f "$PCAP" ] || blocked "no capture at $PCAP (HUGINN_SEAM_PCAP)"
else
  PY=""
  for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PY="$c"; break; }; done
  [ -n "$PY" ] || blocked "python not found on PATH, so the synthetic capture cannot be generated"
  CAPTURE_DIR="build/huginn-seam-capture"
  mkdir -p "$CAPTURE_DIR"
  PCAP="$CAPTURE_DIR/huginn-seam-s7.pcap"
  rm -f "$PCAP"
  "$PY" -X utf8 scripts/make-huginn-seam-capture.py "$PCAP" >/dev/null \
    || blocked "the synthetic capture generator failed"
  [ -f "$PCAP" ] || blocked "the synthetic capture generator wrote nothing at $PCAP"
  want="$(awk '$2 == "huginn-seam-s7.pcap" { print $1 }' "$FIXTURES/SHA256SUMS")"
  got="$(sha256sum "$PCAP" | cut -d' ' -f1)"
  [ -n "$want" ] && [ "$got" = "$want" ] \
    || fail "the synthetic capture hashes to $got, $FIXTURES/SHA256SUMS pins '$want' - the generator is no longer deterministic or was changed without re-pinning"
  EXPECTED="$FIXTURES"
fi
echo "[HS] capture=$PCAP sha256=$(sha256sum "$PCAP" | cut -d' ' -f1)"

echo "[HS] step 0: build the gates jar"
mvn -q -pl core,gates -am install -DskipTests
[ -f gates/target/bifrost-gates.jar ] || fail "gates/target/bifrost-gates.jar missing after build"
GATES_JAR_WIN="$(cygpath -m "$(pwd)/gates/target/bifrost-gates.jar")"
HUGINN_JAR_WIN="$(cygpath -m "$HUGINN_JAR")"
PCAP_WIN="$(cygpath -m "$PCAP")"
gates() { java -jar "$GATES_JAR_WIN" "$@"; }

# Huginn's report is in Korean. Match ONLY the ASCII parts -- addresses, S7COMM, WRITE, [HIGH] --
# so this gate never couples a Bifrost assertion to another repository's prose.
# stderr goes to $2.err so a JVM notice can never shift the report lines counts_of reads by position.
huginn() {  # $1 = policy file (bash path); writes $2 and $2.err; sets $hrc
  set +e
  java -jar "$HUGINN_JAR_WIN" "$PCAP_WIN" "$(cygpath -m "$(pwd)/$1")" >"$2" 2>"$2.err"
  hrc=$?
  set -e
}
violates() {  # $1 = report, $2 = source host -> is that host reported writing to the PLC?
  grep -E "^ +\[HIGH\] $2:[0-9]+ .* $PLC:102 +S7COMM +WRITE" "$1" >/dev/null 2>&1
}

# The coverage block is read BY POSITION, not by label, for the same reason: the labels are Korean
# prose. Line 1 is the title, lines 2-7 are the six counts in Report.render() order (processed
# packets, skipped packets, decoded conversations, skipped conversations, UNDECIDABLE
# conversations, UNDECIDABLE observations). The per-protocol table row is ASCII and is read by
# name as a cross-check, so a layout change fails here instead of passing on the wrong number.
count_line() {  # $1 = report, $2 = line number -> the trailing integer, commas removed
  sed -n "${2}p" "$1" | tr -d '\r' | grep -oE '[0-9][0-9,]*$' | tr -d ','
}
counts_of() {  # $1 = report; sets c_processed c_undec_conv c_undec_obs c_s7_obs c_s7_undec
  head -1 "$1" | grep -q '^Huginn' || { head -3 "$1"; fail "$1 does not start with the Huginn report title"; }
  c_processed="$(count_line "$1" 2)"
  c_undec_conv="$(count_line "$1" 6)"
  c_undec_obs="$(count_line "$1" 7)"
  local row
  row="$(tr -d '\r' < "$1" | grep -E '^  S7COMM +[0-9]' | head -1)"
  c_s7_obs="$(echo "$row" | awk '{ gsub(",", ""); print $4 }')"
  c_s7_undec="$(echo "$row" | awk '{ gsub(",", ""); print $5 }')"
  for v in "$c_processed" "$c_undec_conv" "$c_undec_obs" "$c_s7_obs" "$c_s7_undec"; do
    [[ "$v" =~ ^[0-9]+$ ]] || { head -12 "$1"; fail "could not read the coverage counts from $1"; }
  done
}
expected_count() {  # $1 = key in $EXPECTED/counts.txt
  local v
  v="$(tr -d '\r' < "$EXPECTED/counts.txt" | sed -n "s/^$1=\([0-9][0-9]*\)$/\1/p")"
  [ -n "$v" ] || fail "$EXPECTED/counts.txt has no $1"
  echo "$v"
}
# Every finding as "SEVERITY src dst PROTOCOL ACCESS objectRef", ASCII fields only, report order.
findings_of() {  # $1 = report
  tr -d '\r' < "$1" | sed -nE \
    's/^  \[([A-Z]+)\] ([0-9.]+:[0-9]+) .* ([0-9.]+:[0-9]+)  ([A-Z0-9_]+) ([A-Z]+)  (.*)$/\1 \2 \3 \4 \5 \6/p'
}
check_list() {  # $1 = report, $2 = expected file, $3 = label
  local got want all
  got="$(findings_of "$1")"
  want="$(tr -d '\r' < "$2" | grep -v '^#' | grep -v '^$')"
  all="$(tr -d '\r' < "$1" | grep -cE '^  \[[A-Z]+\] ' || true)"
  [ -n "$want" ] || fail "H11 $2 lists no violation - an empty expectation proves nothing"
  [ "$all" -eq "$(printf '%s\n' "$got" | grep -c .)" ] \
    || { tr -d '\r' < "$1" | grep -E '^  \[[A-Z]+\] '; fail "H11 $3: $all finding lines, but only some could be read field by field"; }
  if [ "$got" != "$want" ]; then
    echo "[HS] H11 $3 expected:"; printf '%s\n' "$want" | sed 's/^/    /'
    echo "[HS] H11 $3 got:";      printf '%s\n' "$got"  | sed 's/^/    /'
    fail "H11 the $3 violation list differs from $2"
  fi
  echo "[HS]    $3: $(printf '%s\n' "$want" | grep -c .) violation(s), exactly as listed in $2"
}

# ---------------------------------------------------------------------------
echo "[HS] step 1: stage a registry governing Line1-Mixer and an unrelated second equipment"
rm -rf "$WORK"
REG="$WORK/registry"
for ref in Line1-Mixer Line2-Welder; do
  mkdir -p "$REG/udt/$ref"
  cat > "$REG/udt/$ref/1.0.0.json" <<JSON
{"templateRef":"$ref","version":"1.0.0","members":[
  {"name":"Rpm","type":"Double","semanticId":null,"range":{"low":0.0,"high":3000.0}}
],"params":[],"conformsTo":null}
JSON
done
REG_WIN="$(cygpath -m "$(pwd)/$REG")"

# ---------------------------------------------------------------------------
echo "[HS] ===== H1: the projection is emitted and Huginn parses it ====="
POLICY="$WORK/conduits.yaml"
set +e
gates conduit-project "$REG_WIN" --edge "$EDGE_HOST" --bind "Line1-Mixer=$PLC" \
      --out "$(cygpath -m "$(pwd)/$POLICY")" >"$WORK/h1-project.txt" 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { cat "$WORK/h1-project.txt"; fail "H1 conduit-project returned $rc - expected 0"; }
[ -f "$POLICY" ] || fail "H1 no policy was written"

huginn "$POLICY" "$WORK/h1-report.txt"
[ "$hrc" -ne 2 ] || { tail -20 "$WORK/h1-report.txt" "$WORK/h1-report.txt.err"; fail "H1 Huginn rejected the projected policy (exit 2 = contract error)"; }
echo "[HS] H1 => PASS (Huginn read a policy Bifrost wrote, with no Huginn changes)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H9: the bound equipment is at the address the operator gave, and nothing else is ====="
# The registry records no address and the edge is known to Bifrost by name. The only address the
# equipment may carry is the one passed in --bind; equipment governed but not bound (Line2-Welder)
# must not appear at all.
peers="$(tr -d '\r' < "$POLICY" | sed -n 's/^    address: //p' | tr '\n' ' ')"
[ "$peers" = "$EDGE_HOST $PLC " ] \
  || { cat "$POLICY"; fail "H9 the projection declares peer addresses [$peers] - expected exactly [$EDGE_HOST $PLC ]"; }
tr -d '\r' < "$POLICY" | grep -A1 -x "  - id: 'Line1-Mixer'" | grep -qx "    address: $PLC" \
  || { cat "$POLICY"; fail "H9 Line1-Mixer is not declared at $PLC"; }
! grep -q "Line2-Welder" "$POLICY" \
  || { cat "$POLICY"; fail "H9 Line2-Welder is governed but was never bound, and still appears"; }
echo "[HS] H9 => PASS (Line1-Mixer at $PLC as bound; the edge at $EDGE_HOST; no unbound equipment)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H10: the capture was really processed, and its UNDECIDABLE count is exact ====="
counts_of "$WORK/h1-report.txt"
echo "[HS]    processed=$c_processed undecidable_observations=$c_undec_obs undecidable_conversations=$c_undec_conv s7comm_observations=$c_s7_obs"
if [ "$c_processed" -eq 0 ]; then
  echo "[HS] H10 => the capture holds no packet. H1 proved Huginn PARSES the projection; nothing"
  echo "[HS]        about what crossed the wire was tested, so this run is not a gate pass."
  echo "[HS] RESULT status=PARSE-ONLY processed=0"
  exit 1
fi
if [ -z "$EXPECTED" ]; then
  blocked "capture $PCAP has $c_processed packets but no expected counts or lists (set HUGINN_SEAM_EXPECTED)"
fi
[ "$c_processed" -eq "$(expected_count processed)" ] \
  || fail "H10 Huginn processed $c_processed packets - the capture holds $(expected_count processed)"
[ "$c_undec_obs" -eq "$(expected_count undecidable_observations)" ] \
  || fail "H10 $c_undec_obs UNDECIDABLE observations - expected $(expected_count undecidable_observations)"
[ "$c_undec_conv" -eq "$(expected_count undecidable_conversations)" ] \
  || fail "H10 $c_undec_conv UNDECIDABLE conversations - expected $(expected_count undecidable_conversations)"
[ "$c_s7_obs" -eq "$(expected_count s7comm_observations)" ] && [ "$c_s7_undec" -eq "$c_undec_obs" ] \
  || fail "H10 the S7COMM row says $c_s7_obs observations / $c_s7_undec UNDECIDABLE - expected $(expected_count s7comm_observations) / $c_undec_obs"
echo "[HS] H10 => PASS ($c_processed packets processed, $c_undec_obs UNDECIDABLE counted and not listed)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H2/H3/H4: the bypass is found, the declared edge is not ====="
violates "$WORK/h1-report.txt" "$OTHER_HOST" \
  || { grep -c "HIGH" "$WORK/h1-report.txt"; fail "H2 $OTHER_HOST was not reported writing to $PLC"; }
echo "[HS] H2 => PASS ($OTHER_HOST writes governed equipment without being the edge)"
echo "[HS]    (necessary, not sufficient: a violation here appears under any policy. H3/H5/H8"
echo "[HS]     are what attribute it to the projection.)"

violates "$WORK/h1-report.txt" "$EDGE_HOST" \
  && { grep -E "\[HIGH\] $EDGE_HOST" "$WORK/h1-report.txt" | head -3; \
       fail "H3 the DECLARED EDGE $EDGE_HOST was reported as a violation - the projection was not honoured"; }
echo "[HS] H3 => PASS (the declared edge is not flagged, so H2 is not deny-by-default noise)"

[ "$hrc" -eq 1 ] || { tail -5 "$WORK/h1-report.txt"; fail "H4 Huginn exited $hrc - expected 1 (violations found)"; }
echo "[HS] H4 => PASS (exit 1 = violations, not 2 = contract error)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H5: swapping the binding moves the violation ====="
# The capture never changes. Only the declaration does, so whatever moves is the projection's doing.
POLICY_SWAP="$WORK/conduits-swapped.yaml"
gates conduit-project "$REG_WIN" --edge "$OTHER_HOST" --bind "Line1-Mixer=$PLC" \
      --out "$(cygpath -m "$(pwd)/$POLICY_SWAP")" >"$WORK/h5-project.txt" 2>&1 \
  || { cat "$WORK/h5-project.txt"; fail "H5 conduit-project failed"; }
huginn "$POLICY_SWAP" "$WORK/h5-report.txt"

violates "$WORK/h5-report.txt" "$EDGE_HOST" \
  || fail "H5 after swapping, $EDGE_HOST should now be the bypass and was not reported"
violates "$WORK/h5-report.txt" "$OTHER_HOST" \
  && fail "H5 after swapping, $OTHER_HOST is the declared edge and must not be reported"
echo "[HS] H5 => PASS (same capture, swapped declaration, the finding follows the declaration)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H6: equipment nobody governs is refused, and writes nothing ====="
GHOST="$WORK/ghost.yaml"
set +e
gates conduit-project "$REG_WIN" --edge "$EDGE_HOST" --bind "NoSuchEquipment=$PLC" \
      --out "$(cygpath -m "$(pwd)/$GHOST")" >"$WORK/h6.txt" 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || { cat "$WORK/h6.txt"; fail "H6 returned $rc - expected 2 (refused)"; }
grep -q "conduit.equipment.ungoverned" "$WORK/h6.txt" \
  || { cat "$WORK/h6.txt"; fail "H6 missing conduit.equipment.ungoverned"; }
[ ! -f "$GHOST" ] || fail "H6 a refused projection wrote a file"
! grep -q "^version:" "$WORK/h6.txt" || { cat "$WORK/h6.txt"; fail "H6 a refused projection printed a policy"; }
echo "[HS] H6 => PASS (the registry check is what separates this from a YAML template)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H7: the document says where it came from ====="
grep -q "DECLARED, NOT DISCOVERED" "$POLICY" \
  || { head -12 "$POLICY"; fail "H7 the document does not say the binding was declared"; }
grep -q "FRAGMENT" "$POLICY" \
  || { head -12 "$POLICY"; fail "H7 the document does not say it is a fragment"; }
# Match the directory NAME, not the path: the header carries whatever absolute form the JVM
# normalized to, which is backslash-separated on Windows and would never equal the bash path here.
grep -qF "huginn-seam-gate" "$POLICY" \
  || { head -12 "$POLICY"; fail "H7 the document does not name the registry it came from"; }
echo "[HS] H7 => PASS (provenance and scope are in the artifact, not only in a README)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H8: what the projection actually contributes, measured against a control ====="
# H2 on its own proves NOTHING about the projection. Huginn is deny-by-default over the WHOLE
# capture -- a policy says what is allowed, it does not narrow what is examined -- so a violation
# against the PLC appears under any policy, including one that mentions neither host. The first
# draft of this row asserted the opposite and failed, correctly.
#
# The projection's entire contribution is that it EXEMPTS THE DECLARED EDGE. So the honest
# attribution is a control: run the same capture under a policy that says nothing about the PLC,
# and show the finding set differs by exactly the declared edge's writes.
CONTROL="$WORK/control.yaml"
cat > "$CONTROL" <<'YAML'
# Control for H8. Declares an unrelated pair, nothing about the PLC, so both hosts writing to it
# are violations. Hand-written on purpose: conduit-project refuses to emit a policy governing
# nothing, which is the right refusal and makes it the wrong tool for a control.
version: 1
peers:
  - id: unrelated-a
    address: 10.10.10.98
  - id: unrelated-b
    address: 10.10.10.99
allowed:
  - from: unrelated-a
    to: unrelated-b
    protocol: MODBUS_TCP
    access: [READ]
YAML
huginn "$CONTROL" "$WORK/h8-control.txt"

violates "$WORK/h8-control.txt" "$EDGE_HOST"   || fail "H8 control: $EDGE_HOST should be a violation when nothing exempts it"
violates "$WORK/h8-control.txt" "$OTHER_HOST"   || fail "H8 control: $OTHER_HOST should be a violation when nothing exempts it"

# ...and under the projection exactly one of the two stops being reported.
violates "$WORK/h1-report.txt" "$EDGE_HOST"   && fail "H8 the projection did not exempt the declared edge"
violates "$WORK/h1-report.txt" "$OTHER_HOST"   || fail "H8 the projection exempted more than the declared edge"
echo "[HS] H8 => PASS (control flags both hosts; the projection exempts the declared edge and only it)"

# ---------------------------------------------------------------------------
echo "[HS] ===== H11: each violation list is exactly the expected one ====="
# H2-H8 ask whether a host appears. This asks for the whole list: an extra finding (a READ the
# projection should have allowed, an UNDECIDABLE listed as a violation) or a missing one fails here.
for r in h5-report.txt h8-control.txt; do
  counts_of "$WORK/$r"
  [ "$c_processed" -eq "$(expected_count processed)" ] && [ "$c_undec_obs" -eq "$(expected_count undecidable_observations)" ] \
    || fail "H11 $r processed=$c_processed undecidable=$c_undec_obs - the policy must not change what is observed"
done
[ "$hrc" -eq 1 ] || fail "H11 Huginn exited $hrc on the control - expected 1"
check_list "$WORK/h1-report.txt"  "$EXPECTED/violations-projection.txt" projection
check_list "$WORK/h5-report.txt"  "$EXPECTED/violations-swapped.txt"    swapped
check_list "$WORK/h8-control.txt" "$EXPECTED/violations-control.txt"    control
echo "[HS] H11 => PASS (the declared edge's traffic is the only difference between control and projection)"

n_proj="$(findings_of "$WORK/h1-report.txt" | grep -c .)"
n_swap="$(findings_of "$WORK/h5-report.txt" | grep -c .)"
n_ctrl="$(findings_of "$WORK/h8-control.txt" | grep -c .)"
echo ""
echo "[HS] GATE PASS (H1-H11)"
echo "[HS] RESULT status=PASS processed=$c_processed undecidable=$c_undec_obs violations=MATCH projection=$n_proj swapped=$n_swap control=$n_ctrl huginn=$HUGINN_COMMIT"
exit 0
