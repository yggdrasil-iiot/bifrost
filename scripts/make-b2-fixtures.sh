#!/usr/bin/env bash
# B2 SIGNED TEST MATERIAL: publishes one signed recipe the way a site would (identity keygen, then
# provenance publish --by --by-key) and derives the variants that consumers (Muninn, Hermod, the
# twin) need for their own trust checks. Nothing here is committed: every output goes under OUT
# (default build/b2), and the private keys are deleted on exit unless KEEP_KEYS=1.
#
#   OUT/positive/registry    signed recipe mix-recipe@1.0.0, trust anchor and a policy that
#                            grants b2-publisher PUBLISH on it
#   OUT/tamper-body          positive with one digit of a setpoint value in recipe-setpoints.yaml
#                            changed
#   OUT/tamper-manifest      positive with one character of a manifest.json value changed
#   OUT/tamper-attestation   positive with one character of the DSSE signature changed
#   OUT/revoked              positive with the PUBLISH grant removed; the published files are
#                            byte-identical to positive (B2-03 re-checks the policy, no re-signing)
#
# Muninn material (Muninn births a UDT and locates it in a signed equipment hierarchy; mix-recipe is
# a setpoint spec, not a UDT). Every registry below holds the positive trust anchor plus proposer and
# approver, and a policy that also grants b2-publisher PUBLISH on Line1-Mixer, proposer PUBLISH and
# approver APPROVE on the hierarchy-line mapping stream:
#   OUT/muninn/positive/registry   positive plus the UDT Line1-Mixer@1.0.0 (scripts/fixtures/activation/
#                                  udt-Line1-Mixer.json, default kind recipe-setpoints) signed by
#                                  b2-publisher, and release 1.0.0 of hierarchy-line (bundle
#                                  core/src/test/resources/mapping-fixtures/equipment-hierarchy,
#                                  record record-line-a) approved and head-signed by proposer and
#                                  approver, head version 1
#   OUT/muninn/head-v2             muninn positive with its head renewed to version 2 (same head bytes)
#   OUT/muninn/other-head          release 1.0.1 instead of 1.0.0, renewed to head version 2: a validly
#                                  signed version 2 whose head bytes differ from head-v2 (head floor)
#   OUT/muninn/tamper-udt-body     one digit of a member range bound in the UDT changed (still a UDT)
#   OUT/muninn/revoked-udt         the Line1-Mixer PUBLISH grant removed; published files unchanged
#   OUT/muninn/tamper-hierarchy    one character of the record-line-a label in the release's
#                                  payload/hierarchy/0.json changed
#   OUT/muninn/tamper-head-attestation  one character of a head attestation DSSE signature changed
#   OUT/muninn/revoked-hierarchy   the approver's APPROVE grant removed; mappings unchanged
# Checks: provenance verify-attestation (UDT), mapping verify-head and verify-attestation
# (hierarchy), and gates schema plus Muninn's UDT shape rule (the UDT passes, mix-recipe does not).
# Head attestations expire 90 days after the run (MappingRegistry.DEFAULT_HEAD_LIFETIME).
#
#   OUT/SHA256SUMS           hashes of every file above
#   OUT/b2-summary.json      bifrost commit, principals, the Muninn refs and registries, and for
#                            each case the check that ran, the expected and observed exit codes and
#                            the refusal reason
#
# The generator also proves the refusals at publish time: b2-no-grant (registered, no grant) and
# b2-unregistered (key not in the trust anchor) cannot publish. It refuses to build a trust anchor
# that contains any public key committed to this repository (core/src/test/resources/*/*.pub), so
# a key whose private half is public can never sign B2 material.
#
# Each variant is the only change against positive (a muninn variant: against muninn positive),
# keeps its file parseable, and is checked here with the Bifrost verifier named above, so a consumer
# test that loads it measures its own verifier. The generator prints one [B2] line per case, then
# '[B2] PASS muninn material' and '[B2] PASS make-b2-fixtures.sh' with the total case count.
#
# Run from anywhere (Java 17+, Maven, Python 3, git):
#   bash scripts/make-b2-fixtures.sh [OUT]
#   # expect: [B2] PASS ... exit 0
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cygpath >/dev/null 2>&1 || cygpath() { printf '%s\n' "${@: -1}"; }
PY=""
for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PY="$c"; break; }; done
[ -n "$PY" ] || { echo "[B2] FAIL: python not found on PATH"; exit 1; }
. scripts/_publish-recipe.sh

OUT="${1:-build/b2}"
REF="mix-recipe"; VER="1.0.0"; KIND="recipe-setpoints"
SPEC="scripts/fixtures/activation/spec-mix-recipe-$VER.json"
PUBLISHER="b2-publisher"; NOGRANT="b2-no-grant"; UNREG="b2-unregistered"

fail() { echo "[B2] FAIL: $*"; exit 1; }
[ -f "$SPEC" ] || fail "fixture $SPEC missing"

GATES_JAR="gates/target/bifrost-gates.jar"
if [ ! -f "$GATES_JAR" ]; then
  echo "[B2] building the gates jar (core+gates)"
  mvn -q -pl core,gates -am install -DskipTests
fi
GATES_WIN="$(cygpath -m "$(pwd)/$GATES_JAR")"
gates() { java -jar "$GATES_WIN" "$@"; }

rm -rf "$OUT"
mkdir -p "$OUT"
KEYS="$OUT/.keys"; mkdir -p "$KEYS"
KEYS_WIN="$(cygpath -m "$(pwd)/$KEYS")"
cleanup() { [ "${KEEP_KEYS:-0}" = 1 ] || rm -rf "$KEYS" "$OUT/.src" "$OUT/.scratch"; }
trap cleanup EXIT

# --- principals and trust anchor ---------------------------------------------------------------
AKF="$OUT/.scratch/authorized-keys.jsonl"
mkdir -p "$OUT/.scratch"
gates identity keygen "$PUBLISHER" --out "$KEYS_WIN" 2>/dev/null >>"$AKF"
gates identity keygen "$NOGRANT"   --out "$KEYS_WIN" 2>/dev/null >>"$AKF"
gates identity keygen "$UNREG"     --out "$KEYS_WIN" >/dev/null 2>&1
[ "$(grep -c '"principal"' "$AKF")" -eq 2 ] || fail "trust anchor does not hold exactly $PUBLISHER and $NOGRANT"
[ -f "$KEYS/$UNREG.key" ] || fail "$UNREG keypair not generated"

refuse_committed_keys() {  # $1 = authorized-keys.jsonl
  local pub k
  while IFS= read -r pub; do
    k="$(tr -d '\r\n' <"$pub")"
    [ -n "$k" ] || continue
    if grep -qF "$k" "$1"; then fail "trust anchor contains the committed key $pub"; fi
  done < <(git ls-files -- '*.pub')
}
refuse_committed_keys "$AKF"

GRANT='{"version":"1","default":"deny","rules":[
 {"id":"b2-publish","principal":"'"$PUBLISHER"'","action":"publish","target":"recipe-publication","kind":"'"$KIND"'","ref":"'"$REF"'"}]}'
NOGRANT_POLICY='{"version":"1","default":"deny","rules":[]}'

stage_reg() {  # $1 = registry dir, $2 = policy JSON
  mkdir -p "$1/identity"
  cp "$AKF" "$1/identity/authorized-keys.jsonl"
  printf '%s\n' "$2" >"$1/identity/activation-policy.json"
}

CASES="$OUT/.scratch/cases.tsv"; : >"$CASES"
record() {  # id, path, check, expected, observed, reason
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >>"$CASES"
  [ "$4" = "$5" ] || fail "case $1: $3 exited $5, expected $4 ($6)"
  echo "[B2] $1: $3 exit=$5 ${6:+($6)}"
}
reason_of() { tr -d '\r' <"$1" | grep -o -E '=> (OK|REFUSED [^ ]+)' | head -1 | sed -e 's/^=> REFUSED //' -e 's/^=> //' || true; }

# --- positive ----------------------------------------------------------------------------------
POS="$OUT/positive/registry"
stage_reg "$POS" "$GRANT"
POS_WIN="$(cygpath -m "$(pwd)/$POS")"
PUBLISH_SRC_ROOT="$OUT/.src" publish_recipe "$GATES_WIN" "$POS_WIN" "$SPEC" "$REF" "$VER" \
  --by "$PUBLISHER" --by-key "$KEYS_WIN/$PUBLISHER.key" >"$OUT/.scratch/publish.log" 2>&1 \
  || { cat "$OUT/.scratch/publish.log"; fail "signed publish of $REF@$VER failed"; }
RDIR="recipe/$REF/$VER"
for f in recipe-setpoints.yaml manifest.json manifest.dsse.json; do
  [ -f "$POS/$RDIR/$f" ] || fail "positive publish wrote no $RDIR/$f"
done

verify_case() {  # id, registry dir, expected exit
  local log="$OUT/.scratch/$1.log" rc=0
  gates provenance verify-attestation "$(cygpath -m "$(pwd)/$2")" "$REF" "$VER" >"$log" 2>&1 || rc=$?
  record "$1" "${2#"$OUT"/}" "provenance verify-attestation" "$3" "$rc" "$(reason_of "$log")"
}
verify_case positive "$POS" 0

# --- refusals at publish time ------------------------------------------------------------------
SRC_WIN="$(cygpath -m "$(pwd)/$OUT/.src/$REF-$VER")"
publish_refused() {  # id, principal, policy JSON
  local reg="$OUT/.scratch/$1/registry" log="$OUT/.scratch/$1.log" rc=0
  stage_reg "$reg" "$3"
  gates provenance publish "$(cygpath -m "$(pwd)/$reg")" "$SRC_WIN" "$REF.json" "$REF" "$VER" \
    --by "$2" --by-key "$KEYS_WIN/$2.key" >"$log" 2>&1 || rc=$?
  [ ! -e "$reg/$RDIR/recipe-setpoints.yaml" ] || fail "case $1: a refused publish still wrote $RDIR"
  record "$1" "-" "provenance publish --by $2" 1 "$rc" "$(tr -d '\r' <"$log" | grep -o -E '(recipe|identity)\.[a-z0-9.-]+' | head -1)"
}
publish_refused publish-no-grant     "$NOGRANT" "$GRANT"
publish_refused publish-unregistered "$UNREG"   "$GRANT"

# --- one change at a time ----------------------------------------------------------------------
variant() {  # id; copies positive and echoes the new registry dir
  rm -rf "$OUT/$1"; mkdir -p "$OUT/$1"; cp -R "$POS" "$OUT/$1/registry"; printf '%s' "$OUT/$1/registry"
}
mutate() {  # file, mode
  "$PY" - "$1" "$2" <<'PY'
import re, sys
p, mode = sys.argv[1], sys.argv[2]
b = open(p, 'rb').read().decode('utf-8')
def flip(c):
    if c.isdigit(): return '1' if c != '1' else '2'
    return 'B' if c != 'B' else 'C'
if mode == 'body':      # first digit of the first setpoint value: still parses, the value changes
    m = re.search(r'"value"\s*:\s*-?(\d)', b); i = m.start(1)
elif mode == 'manifest':  # last character inside the first string value of a 64-hex digest
    m = re.search(r'"([0-9a-f]{64})"', b); i = m.end(1) - 1
    out = b[:i] + ('0' if b[i] != '0' else '1') + b[i+1:]
    open(p, 'wb').write(out.encode('utf-8')); sys.exit(0)
elif mode == 'sig':     # one base64 character in the middle of the DSSE signature
    m = re.search(r'"sig"\s*:\s*"([A-Za-z0-9+/=]{16,})"', b); i = m.start(1) + 8
elif mode == 'udt':     # first non-zero digit of a member range bound: still a UDT, a bound changes
    m = re.search(r'"(?:low|high)"\s*:\s*-?[0-9.]*?([1-9])', b); i = m.start(1)
elif mode == 'hier':    # first character of the record-line-a label in the equipment hierarchy
    m = re.search(r'"equipmentInstanceId"\s*:\s*"record-line-a"\s*,\s*"label"\s*:\s*"(.)', b); i = m.start(1)
else:
    sys.exit('unknown mode ' + mode)
out = b[:i] + flip(b[i]) + b[i+1:]
assert out != b
open(p, 'wb').write(out.encode('utf-8'))
PY
}
for spec in "tamper-body recipe-setpoints.yaml body" "tamper-manifest manifest.json manifest" \
            "tamper-attestation manifest.dsse.json sig"; do
  set -- $spec
  reg="$(variant "$1")"
  mutate "$reg/$RDIR/$2" "$3" || fail "case $1: could not change $2"
  cmp -s "$POS/$RDIR/$2" "$reg/$RDIR/$2" && fail "case $1: $2 is unchanged"
  verify_case "$1" "$reg" 1
done

reg="$(variant revoked)"
printf '%s\n' "$NOGRANT_POLICY" >"$reg/identity/activation-policy.json"
for f in recipe-setpoints.yaml manifest.json manifest.dsse.json; do
  cmp -s "$POS/$RDIR/$f" "$reg/$RDIR/$f" || fail "case revoked: $f differs from positive"
done
verify_case revoked "$reg" 1
B2_CASES="$(wc -l <"$CASES" | tr -d ' ')"

# --- Muninn material ---------------------------------------------------------------------------
# Muninn births a UDT definition and locates it in a signed equipment hierarchy; mix-recipe is a
# setpoint spec, not a UDT. muninn/positive/registry is positive plus, published with Bifrost's own
# CLIs: the UDT Line1-Mixer@1.0.0 signed by b2-publisher, and release 1.0.0 of the hierarchy-line
# stream signed by proposer and approver (head version 1). The bundle's submission names 'proposer',
# so the principals keep the names the bundle and Muninn's checks use.
M="$OUT/muninn"
UREF="Line1-Mixer"; UVER="1.0.0"; UDT_SRC="scripts/fixtures/activation/udt-Line1-Mixer.json"
STREAM="hierarchy-line"; RECORD="record-line-a"; RELEASE="release"; APPROVAL="approval-1"
HIER_SRC="core/src/test/resources/mapping-fixtures/equipment-hierarchy"
PROPOSER="proposer"; APPROVER="approver"
UDIR="recipe/$UREF/$UVER"; HEAD="mappings/heads/$STREAM.json"; HEAD_ATT="mappings/head-attestations/$STREAM.dsse.json"
[ -f "$UDT_SRC" ] || fail "fixture $UDT_SRC missing"
[ -f "$HIER_SRC/submission.json" ] || fail "hierarchy bundle $HIER_SRC missing"

MAKF="$OUT/.scratch/muninn-authorized-keys.jsonl"
cp "$AKF" "$MAKF"
gates identity keygen "$PROPOSER" --out "$KEYS_WIN" 2>/dev/null | head -1 >>"$MAKF"
gates identity keygen "$APPROVER" --out "$KEYS_WIN" 2>/dev/null | head -1 >>"$MAKF"
[ "$(grep -c '"principal"' "$MAKF")" -eq 4 ] || fail "Muninn trust anchor does not hold exactly four principals"
grep -qF "\"$UNREG\"" "$MAKF" && fail "Muninn trust anchor contains $UNREG"
refuse_committed_keys "$MAKF"

MUNINN_GRANT='{"version":"1","default":"deny","rules":[
 {"id":"b2-publish","principal":"'"$PUBLISHER"'","action":"publish","target":"recipe-publication","kind":"'"$KIND"'","ref":"'"$REF"'"},
 {"id":"b2-publish-udt","principal":"'"$PUBLISHER"'","action":"publish","target":"recipe-publication","kind":"'"$KIND"'","ref":"'"$UREF"'"},
 {"id":"b2-publish-hierarchy","principal":"'"$PROPOSER"'","action":"publish","target":"mapping-publication","kind":"mapping-release","ref":"'"$STREAM"'"},
 {"id":"b2-approve-hierarchy","principal":"'"$APPROVER"'","action":"approve","target":"mapping-publication","kind":"mapping-release","ref":"'"$STREAM"'"}]}'
without_rule() {  # $1 = rule id; prints MUNINN_GRANT without that rule
  "$PY" -c 'import json,sys; d=json.loads(sys.argv[1]); d["rules"]=[r for r in d["rules"] if r["id"]!=sys.argv[2]]; print(json.dumps(d, separators=(",", ":")))' \
    "$MUNINN_GRANT" "$1"
}

MPOS="$M/positive/registry"; MBASE="$OUT/.scratch/muninn-base/registry"
mkdir -p "$(dirname "$MBASE")"
cp -R "$POS" "$MBASE"
cp "$MAKF" "$MBASE/identity/authorized-keys.jsonl"
printf '%s\n' "$MUNINN_GRANT" >"$MBASE/identity/activation-policy.json"
PUBLISH_SRC_ROOT="$OUT/.src" publish_recipe "$GATES_WIN" "$(cygpath -m "$(pwd)/$MBASE")" "$UDT_SRC" "$UREF" "$UVER" \
  --by "$PUBLISHER" --by-key "$KEYS_WIN/$PUBLISHER.key" >"$OUT/.scratch/udt-publish.log" 2>&1 \
  || { cat "$OUT/.scratch/udt-publish.log"; fail "signed publish of $UREF@$UVER failed"; }
cmp -s "$MBASE/$UDIR/recipe-setpoints.yaml" "$UDT_SRC" || fail "published $UDIR/recipe-setpoints.yaml differs from $UDT_SRC"
cmp -s "$MBASE/$RDIR/recipe-setpoints.yaml" "$POS/$RDIR/recipe-setpoints.yaml" || fail "the copy changed $RDIR"

cp -R "$HIER_SRC" "$OUT/.scratch/hier-bundle"
BUNDLE_WIN="$(cygpath -m "$(pwd)/$OUT/.scratch/hier-bundle")"
SIGNERS=(--by "$PROPOSER" --by-key "$KEYS_WIN/$PROPOSER.key" --approved-by "$APPROVER" --approved-by-key "$KEYS_WIN/$APPROVER.key")
publish_hierarchy() {  # registry dir, release version
  local w; w="$(cygpath -m "$(pwd)/$1")"
  gates mapping approve "$w" "$BUNDLE_WIN" "$APPROVAL" "${SIGNERS[@]}" >"$OUT/.scratch/approve-$2.log" 2>&1 \
    || { cat "$OUT/.scratch/approve-$2.log"; fail "mapping approve for release $2 failed"; }
  gates mapping publish "$w" "$BUNDLE_WIN" "$RELEASE" "$2" --approval "$APPROVAL" "${SIGNERS[@]}" \
    >"$OUT/.scratch/release-$2.log" 2>&1 || { cat "$OUT/.scratch/release-$2.log"; fail "mapping publish of release $2 failed"; }
  [ -f "$1/$HEAD_ATT" ] || fail "mapping publish of release $2 wrote no $HEAD_ATT"
}
mkdir -p "$M/positive"
cp -R "$MBASE" "$MPOS"
publish_hierarchy "$MPOS" 1.0.0

mapping_reason() {  # gates mapping output -> OK headVersion=.. / the refusal rule
  "$PY" - "$1" <<'PY'
import json, sys
for line in open(sys.argv[1], encoding='utf-8', errors='replace'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        d = json.loads(line)
    except ValueError:
        continue
    if d.get('kind') == 'mapping-refusal':
        print(d.get('error') or ''); break
    if d.get('kind') == 'mapping-head-verification':
        print('OK headVersion=%s by %s and %s' % (d.get('headVersion'), d.get('publishedBy'), d.get('approvedBy'))); break
    if 'predicate' in d:
        print('OK approval %s by %s and %s' % (d['predicate'].get('approvalId'), d['predicate'].get('proposedBy'),
                                               d['predicate'].get('approvedBy'))); break
PY
}
udt_case() {  # id, registry dir, expected exit
  local log="$OUT/.scratch/$1.log" rc=0
  gates provenance verify-attestation "$(cygpath -m "$(pwd)/$2")" "$UREF" "$UVER" >"$log" 2>&1 || rc=$?
  record "$1" "${2#"$OUT"/}" "provenance verify-attestation $UREF $UVER" "$3" "$rc" "$(reason_of "$log")"
}
head_case() {  # id, registry dir, expected exit, expected head version (when expected exit is 0)
  local log="$OUT/.scratch/$1.log" rc=0 reason
  gates mapping verify-head "$(cygpath -m "$(pwd)/$2")" "$STREAM" >"$log" 2>&1 || rc=$?
  reason="$(mapping_reason "$log" | tr -d '\r')"
  if [ "$3" = 0 ] && [ "$rc" = 0 ]; then
    case "$reason" in "OK headVersion=$4 by $PROPOSER and $APPROVER") ;; *) fail "case $1: verify-head reported '$reason'";; esac
  fi
  record "$1" "${2#"$OUT"/}" "mapping verify-head $STREAM" "$3" "$rc" "$reason"
}
udt_shape() {  # canonical file, ref, version; prints why it is not a UDT (Muninn's rule), or nothing
  "$PY" - "$1" "$2" "$3" <<'PY'
import json, sys
p, ref, ver = sys.argv[1:]
def why():
    try:
        d = json.loads(open(p, 'rb').read().decode('utf-8'))
    except ValueError:
        return 'not JSON'
    if not isinstance(d, dict): return 'not a JSON object'
    if 'kind' in d: return 'has a kind field'
    t = d.get('templateRef')
    if not isinstance(t, str) or not t.strip(): return 'no templateRef'
    if t != ref: return 'templateRef %s is not %s' % (t, ref)
    if d.get('version') != ver: return 'version is not %s' % ver
    m = d.get('members')
    if not isinstance(m, list): return 'no members array'
    for x in m:
        if not isinstance(x, dict) or not all(isinstance(x.get(k), str) and x.get(k).strip() for k in ('name', 'type')):
            return 'a member without name or type'
    if d.get('params') is not None and not isinstance(d.get('params'), list): return 'params is not an array'
    return ''
print(why())
PY
}
SCHEMA_REG="$OUT/.scratch/schema-registry"
mkdir -p "$SCHEMA_REG"; printf '%s\n' '{"mode":"BACKWARD"}' >"$SCHEMA_REG/policy.json"
schema_case() {  # id, registry dir, ref, version, expected exit
  local log="$OUT/.scratch/$1.log" rc=0 file="$2/recipe/$3/$4/recipe-setpoints.yaml" shape
  gates schema "$(cygpath -m "$(pwd)/$SCHEMA_REG")" "$(cygpath -m "$(pwd)/$file")" >"$log" 2>&1 || rc=$?
  shape="$(udt_shape "$file" "$3" "$4" | tr -d '\r')"
  if [ "$5" = 0 ]; then [ -z "$shape" ] || fail "case $1: $file is not a UDT for Muninn: $shape"
  else [ -n "$shape" ] || fail "case $1: $file passes Muninn's UDT rule"; fi
  record "$1" "${2#"$OUT"/}" "schema $3/$4 (UdtDefinition) and Muninn UDT shape" "$5" "$rc" "${shape:-UDT $3@$4}"
}

udt_case     muninn-udt        "$MPOS" 0
schema_case  muninn-udt-schema "$MPOS" "$UREF" "$UVER" 0
schema_case  muninn-not-udt    "$POS"  "$REF"  "$VER"  2
head_case    muninn-hierarchy  "$MPOS" 0 1
log="$OUT/.scratch/muninn-hierarchy-release.log"; rc=0
gates mapping verify-attestation "$(cygpath -m "$(pwd)/$MPOS")" "$RELEASE" 1.0.0 \
  "$(sha256sum "$MPOS/mappings/releases/$RELEASE/1.0.0/release.json" | cut -c1-64)" >"$log" 2>&1 || rc=$?
record muninn-hierarchy-release "${MPOS#"$OUT"/}" "mapping verify-attestation $RELEASE 1.0.0" 0 "$rc" "$(mapping_reason "$log" | tr -d '\r')"

# Head material for a head floor: head-v2 renews positive's head (same head bytes, version 2);
# other-head publishes release 1.0.1 on the pre-hierarchy copy and renews it to version 2, so its
# validly signed version 2 names other head bytes than head-v2.
mvariant() {  # id, source registry; echoes the new registry dir
  rm -rf "$M/$1"; mkdir -p "$M/$1"; cp -R "$2" "$M/$1/registry"; printf '%s' "$M/$1/registry"
}
reg="$(mvariant head-v2 "$MPOS")"
gates mapping sign-head "$(cygpath -m "$(pwd)/$reg")" "$STREAM" "${SIGNERS[@]}" >"$OUT/.scratch/sign-head-v2.log" 2>&1 \
  || { cat "$OUT/.scratch/sign-head-v2.log"; fail "mapping sign-head (head-v2) failed"; }
cmp -s "$MPOS/$HEAD" "$reg/$HEAD" || fail "case muninn-head-v2: the renewed head bytes changed"
cmp -s "$MPOS/$HEAD_ATT" "$reg/$HEAD_ATT" && fail "case muninn-head-v2: the head attestation did not change"
head_case muninn-head-v2 "$reg" 0 2

reg="$(mvariant other-head "$MBASE")"
publish_hierarchy "$reg" 1.0.1
gates mapping sign-head "$(cygpath -m "$(pwd)/$reg")" "$STREAM" "${SIGNERS[@]}" >"$OUT/.scratch/sign-head-other.log" 2>&1 \
  || { cat "$OUT/.scratch/sign-head-other.log"; fail "mapping sign-head (other-head) failed"; }
cmp -s "$MPOS/$HEAD" "$reg/$HEAD" && fail "case muninn-other-head: the head bytes equal positive's"
head_case muninn-other-head "$reg" 0 2

reg="$(mvariant tamper-udt-body "$MPOS")"
mutate "$reg/$UDIR/recipe-setpoints.yaml" udt || fail "case muninn-tamper-udt-body: could not change the UDT"
cmp -s "$MPOS/$UDIR/recipe-setpoints.yaml" "$reg/$UDIR/recipe-setpoints.yaml" && fail "case muninn-tamper-udt-body: UDT unchanged"
[ -z "$(udt_shape "$reg/$UDIR/recipe-setpoints.yaml" "$UREF" "$UVER" | tr -d '\r')" ] \
  || fail "case muninn-tamper-udt-body: the changed body is no longer a UDT"
udt_case muninn-tamper-udt-body "$reg" 1

reg="$(mvariant revoked-udt "$MPOS")"
printf '%s\n' "$(without_rule b2-publish-udt | tr -d '\r')" >"$reg/identity/activation-policy.json"
for f in recipe-setpoints.yaml manifest.json manifest.dsse.json; do
  cmp -s "$MPOS/$UDIR/$f" "$reg/$UDIR/$f" || fail "case muninn-revoked-udt: $f differs from muninn positive"
done
udt_case muninn-revoked-udt "$reg" 1

reg="$(mvariant tamper-hierarchy "$MPOS")"
hfile="mappings/releases/$RELEASE/1.0.0/payload/hierarchy/0.json"
mutate "$reg/$hfile" hier || fail "case muninn-tamper-hierarchy: could not change $hfile"
cmp -s "$MPOS/$hfile" "$reg/$hfile" && fail "case muninn-tamper-hierarchy: $hfile unchanged"
head_case muninn-tamper-hierarchy "$reg" 1

reg="$(mvariant tamper-head-attestation "$MPOS")"
mutate "$reg/$HEAD_ATT" sig || fail "case muninn-tamper-head-attestation: could not change $HEAD_ATT"
cmp -s "$MPOS/$HEAD_ATT" "$reg/$HEAD_ATT" && fail "case muninn-tamper-head-attestation: $HEAD_ATT unchanged"
head_case muninn-tamper-head-attestation "$reg" 1

reg="$(mvariant revoked-hierarchy "$MPOS")"
printf '%s\n' "$(without_rule b2-approve-hierarchy | tr -d '\r')" >"$reg/identity/activation-policy.json"
diff -r "$MPOS/mappings" "$reg/mappings" >/dev/null || fail "case muninn-revoked-hierarchy: mappings differ from muninn positive"
head_case muninn-revoked-hierarchy "$reg" 1

echo "[B2] PASS muninn material -> $M ($(( $(wc -l <"$CASES" | tr -d ' ') - B2_CASES )) cases)"

# --- hashes and summary ------------------------------------------------------------------------
( cd "$OUT" && find positive tamper-body tamper-manifest tamper-attestation revoked muninn -type f | LC_ALL=C sort \
    | while IFS= read -r f; do sha256sum "$f"; done ) >"$OUT/SHA256SUMS"

"$PY" - "$CASES" "$OUT/b2-summary.json" "$(git rev-parse HEAD)" "$(git status --porcelain | wc -l | tr -d ' ')" \
  "$REF" "$VER" "$KIND" "$PUBLISHER" "$NOGRANT" "$UNREG" "${KEEP_KEYS:-0}" \
  "$UREF" "$UVER" "$STREAM" "$RELEASE" "$RECORD" "$APPROVAL" "$PROPOSER" "$APPROVER" <<'PY'
import json, sys
(cases_tsv, out, commit, dirty, ref, ver, kind, pub, nogrant, unreg, keep,
 uref, uver, stream, release, record, approval, proposer, approver) = sys.argv[1:]
cases = []
for line in open(cases_tsv, encoding='utf-8'):
    cid, path, check, exp, obs, reason = line.rstrip('\n').split('\t')
    cases.append({"id": cid, "path": None if path == '-' else path, "check": check,
                  "expectedExit": int(exp), "observedExit": int(obs), "reason": reason or None})
json.dump({"kind": "b2-signed-fixtures", "bifrostCommit": commit, "worktreeDirtyFiles": int(dirty),
           "recipe": {"ref": ref, "version": ver, "kind": kind},
           "principals": {"publisher": pub, "registeredWithoutGrant": nogrant, "unregistered": unreg},
           "muninn": {"udt": {"ref": uref, "version": uver, "kind": kind, "publisher": pub},
                      "hierarchy": {"stream": stream, "release": release, "version": "1.0.0",
                                    "approval": approval, "record": record,
                                    "proposer": proposer, "approver": approver, "headVersion": 1},
                      "registries": {"positive": "muninn/positive/registry",
                                     "headV2": "muninn/head-v2/registry",
                                     "otherHead": "muninn/other-head/registry"}},
           "privateKeysKept": keep == '1', "cases": cases},
          open(out, 'w', encoding='utf-8'), indent=2)
PY

echo "[B2] PASS make-b2-fixtures.sh -> $OUT ($(wc -l <"$CASES" | tr -d ' ') cases, $(wc -l <"$OUT/SHA256SUMS" | tr -d ' ') files hashed)"
