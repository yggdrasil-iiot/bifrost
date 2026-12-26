#!/usr/bin/env bash
# DEFINITION REVISION TEST MATERIAL: two consecutive signed releases of mapping stream line2 between
# which exactly one equipment's semantic definition changes. A consumer that recorded release 1.0.0
# as its authoring basis can compare it with the current head and must name that equipment only.
# Nothing here is committed: every output goes under OUT (default build/definition-revision), and
# the private keys are deleted on exit unless KEEP_KEYS=1.
#
#   OUT/base/registry         release 1.0.0 of the bundle core/src/test/resources/mapping-fixtures/
#                             attribution-plc-stamped plus the approved prim table of scene
#                             line2-cell (scene-binding 2.30.0); head version 1
#   OUT/revised/registry      base plus release 1.1.0: tool-model 1.1.0 (torque range high 100 -> 80)
#                             and the nutrunner2 target and mapping that pin it; head version 2
#   OUT/republished/registry  base plus release 1.0.1: only the label of the impact rule changes, no
#                             definition does; head version 2 (control: a new head is not a mismatch)
#   OUT/rebound/registry      base plus release 1.2.0: the prims of station2 and station3 change places
#                             in the approved table, no definition does; head version 2
#   OUT/SHA256SUMS            hashes of every file above
#   OUT/summary.json          bifrost commit, releases with their release.json hashes, and the
#                             equipment whose definitions differ from base, as computed here
#
# The equipment comparison below reads only published files (head, release.json, payload), the way
# a consumer without Bifrost code does. Head attestations expire 90 days after the run
# (MappingRegistry.DEFAULT_HEAD_LIFETIME).
#
# Run from anywhere (Java 17+, Maven, Python 3, git):
#   bash scripts/make-definition-revision-fixtures.sh [OUT]
#   # expect: [DEFREV] PASS ... exit 0
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cygpath >/dev/null 2>&1 || cygpath() { printf '%s\n' "${@: -1}"; }
fail() { echo "[DEFREV] FAIL: $*"; exit 1; }
PY=""
for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PY="$c"; break; }; done
[ -n "$PY" ] || fail "python not found on PATH"

OUT="${1:-build/definition-revision}"
SRC="core/src/test/resources/mapping-fixtures/attribution-plc-stamped"
STREAM="line2"; RELEASE="line2-release"; PROPOSER="proposer"; APPROVER="approver"
[ -f "$SRC/submission.json" ] || fail "bundle $SRC missing"

GATES_JAR="gates/target/bifrost-gates.jar"
if [ ! -f "$GATES_JAR" ]; then
  echo "[DEFREV] building the gates jar (core+gates)"
  mvn -q -pl core,gates -am install -DskipTests
fi
GATES_WIN="$(cygpath -m "$(pwd)/$GATES_JAR")"
gates() { java -jar "$GATES_WIN" "$@"; }

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
rm -rf "$OUT/base" "$OUT/revised" "$OUT/republished" "$OUT/rebound" "$OUT/.keys" "$OUT/.scratch" "$OUT/SHA256SUMS" "$OUT/summary.json"
KEYS="$OUT/.keys"; SCRATCH="$OUT/.scratch"
mkdir -p "$KEYS" "$SCRATCH"
cleanup() { rm -rf "$SCRATCH"; [ "${KEEP_KEYS:-0}" = 1 ] || rm -rf "$KEYS"; }
trap cleanup EXIT
KEYS_WIN="$(cygpath -m "$KEYS")"

# --- principals, trust anchor, policy ------------------------------------------------------------
BASE="$OUT/base/registry"
mkdir -p "$BASE/identity"
AKF="$BASE/identity/authorized-keys.jsonl"
for who in "$PROPOSER" "$APPROVER"; do
  gates identity keygen "$who" --out "$KEYS_WIN" 2>/dev/null >>"$AKF"
done
[ "$(grep -c '"principal"' "$AKF")" -eq 2 ] || fail "trust anchor does not hold exactly two principals"
printf '%s\n' '{"version":"1","default":"deny","rules":[
 {"id":"publish-line2","principal":"'"$PROPOSER"'","action":"publish","target":"mapping-publication","kind":"mapping-release","ref":"'"$STREAM"'"},
 {"id":"approve-line2","principal":"'"$APPROVER"'","action":"approve","target":"mapping-publication","kind":"mapping-release","ref":"'"$STREAM"'"}]}' \
  >"$BASE/identity/activation-policy.json"

SIGNERS=(--by "$PROPOSER" --by-key "$KEYS_WIN/$PROPOSER.key" --approved-by "$APPROVER" --approved-by-key "$KEYS_WIN/$APPROVER.key")
release() {  # registry dir, bundle dir, version
  local reg bundle
  reg="$(cygpath -m "$1")"; bundle="$(cygpath -m "$2")"
  gates mapping approve "$reg" "$bundle" "approval-$3" "${SIGNERS[@]}" >"$SCRATCH/approve-$3.log" 2>&1 \
    || { cat "$SCRATCH/approve-$3.log"; fail "mapping approve for release $3 failed"; }
  gates mapping publish "$reg" "$bundle" "$RELEASE" "$3" --approval "approval-$3" "${SIGNERS[@]}" \
    >"$SCRATCH/publish-$3.log" 2>&1 || { cat "$SCRATCH/publish-$3.log"; fail "mapping publish of release $3 failed"; }
}

# derive <case> <head file> <version>: copies the source bundle and applies one case's change on top
# of the published base release, re-pinning every hash the change moves.
derive() {
  cp -R "$SCRATCH/source" "$SCRATCH/$1"
  "$PY" - "$(cygpath -m "$SCRATCH/$1")" "$1" "$(cygpath -m "$2")" "$3" <<'PY'
import hashlib, json, os, sys
root, case, head, version = sys.argv[1:]
path = lambda p: os.path.join(root, *p.split('/'))
def load(p):
    with open(p, encoding='utf-8') as f: return json.load(f)
def save(p, doc):
    with open(path(p), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(doc, f, indent=2, ensure_ascii=False); f.write('\n')
sha = lambda p: hashlib.sha256(open(path(p), 'rb').read()).hexdigest()
changed = []
def edit(p, new_version, change):
    doc = load(path(p)); before = json.dumps(doc)
    change(doc); assert json.dumps(doc) != before, p
    doc['version'] = new_version; save(p, doc); changed.append(p)

if case == 'revised':
    def torque(d):
        m, = [m for m in d['members'] if m['memberId'] == 'torque']
        assert m['range']['high'] == '100'; m['range']['high'] = '80'
    edit('semantics/tool.json', '1.1.0', torque)
    edit('targets/nutrunner2.json', '1.1.0', lambda d: d['semanticDefinitionRef'].update(version='1.1.0'))
    edit('mappings/nutrunner2.json', '1.1.0', lambda d: d['targetInstanceRef'].update(version='1.1.0'))
elif case == 'republished':
    edit('rules/impact-line2.json', '1.0.1', lambda d: d.update(label=d['label'] + ' (relabelled)'))
elif case == 'rebound':
    def swap(d):
        rows = {r['equipmentInstanceId']: r for r in d['prims']}
        a, b = rows['station2'], rows['station3']
        a['primPath'], b['primPath'] = b['primPath'], a['primPath']
    edit('scene-bindings/line2-cell.json', '1.1.0', swap)
else:
    sys.exit('unknown case ' + case)

base = load(head)
proposal = load(path('proposal.json')); proposal['baseRelease'] = base
for entry in proposal['files']:
    if entry['path'] in changed:
        entry['version'] = load(path(entry['path']))['version']; entry['sha256'] = sha(entry['path'])
save('proposal.json', proposal)
submission = load(path('submission.json'))
submission.update(version=version, baseRelease=base, proposalSha256=sha('proposal.json'), workspaceSha256=sha('proposal.json'))
save('submission.json', submission)
PY
}

# The bundle every release starts from: the fixture plus the prim table of one scene.
cp -R "$SRC" "$SCRATCH/source"
"$PY" - "$(cygpath -m "$SCRATCH/source")" <<'PY'
import hashlib, json, os, sys
root = sys.argv[1]
path = lambda p: os.path.join(root, *p.split('/'))
sha = lambda p: hashlib.sha256(open(path(p), 'rb').read()).hexdigest()
def save(p, doc):
    os.makedirs(os.path.dirname(path(p)), exist_ok=True)
    with open(path(p), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(doc, f, indent=2, ensure_ascii=False); f.write('\n')
load = lambda p: json.load(open(path(p), encoding='utf-8'))
prims = {'nutrunner1': '/World/Line2/Tools/Nutrunner1', 'nutrunner2': '/World/Line2/Tools/Nutrunner2',
         'station1': '/World/Line2/Station1', 'station2': '/World/Line2/Station2', 'station3': '/World/Line2/Station3'}
table = 'scene-bindings/line2-cell.json'
save(table, {'kind': 'scene-binding', 'schemaVersion': '2.30.0', 'id': 'line2-cell', 'version': '1.0.0',
             'equipmentRef': {'id': 'line2-plant', 'version': '1.0.0'}, 'scopeRoot': 'line2',
             'prims': [{'primPath': p, 'equipmentInstanceId': e} for e, p in prims.items()],
             'evidenceRefs': [{'artifactId': 'hierarchy-plant-register', 'locator': {'kind': 'text-line', 'line': n}} for n in range(4, 9)]})
proposal = load('proposal.json'); proposal['schemaVersion'] = '2.30.0'
proposal['files'].append({'path': table, 'kind': 'scene-binding', 'id': 'line2-cell', 'version': '1.0.0', 'sha256': sha(table)})
save('proposal.json', proposal)
submission = load('submission.json'); submission.update(proposalSha256=sha('proposal.json'), workspaceSha256=sha('proposal.json'))
save('submission.json', submission)
PY

HEAD="mappings/heads/$STREAM.json"
release "$BASE" "$SCRATCH/source" 1.0.0
next_release() {  # case, version
  mkdir -p "$OUT/$1"; cp -R "$BASE" "$OUT/$1/registry"
  derive "$1" "$BASE/$HEAD" "$2"
  release "$OUT/$1/registry" "$SCRATCH/$1" "$2"
  diff -r "$BASE/mappings/releases/$RELEASE/1.0.0" "$OUT/$1/registry/mappings/releases/$RELEASE/1.0.0" >/dev/null \
    || fail "case $1: release 1.0.0 is no longer byte-identical to base"
}
next_release revised 1.1.0 & revised_pid=$!
next_release republished 1.0.1 & republished_pid=$!
next_release rebound 1.2.0 & rebound_pid=$!
rc=0; wait "$revised_pid" || rc=1; wait "$republished_pid" || rc=1; wait "$rebound_pid" || rc=1
[ "$rc" = 0 ] || fail "a follow-up release failed (see above)"

# A bundle that names a base release is refused where that release is not the head.
rc=0
gates mapping approve "$(cygpath -m "$OUT/republished/registry")" "$(cygpath -m "$SCRATCH/revised")" stale \
  "${SIGNERS[@]}" >"$SCRATCH/stale.log" 2>&1 || rc=$?
{ [ "$rc" = 1 ] && grep -q 'mapping.base-conflict' "$SCRATCH/stale.log"; } \
  || { cat "$SCRATCH/stale.log"; fail "a stale base release was not refused with mapping.base-conflict (exit $rc)"; }

for spec in "base 1" "revised 2" "republished 2" "rebound 2"; do
  set -- $spec
  gates mapping verify-head "$(cygpath -m "$OUT/$1/registry")" "$STREAM" >"$SCRATCH/head-$1.log" 2>&1 \
    || { cat "$SCRATCH/head-$1.log"; fail "case $1: verify-head refused"; }
  "$PY" -c 'import json,sys; sys.exit(json.load(open(sys.argv[1], encoding="utf-8"))["headVersion"] != int(sys.argv[2]))' \
    "$(cygpath -m "$SCRATCH/head-$1.log")" "$2" || fail "case $1: head version is not $2"
  echo "[DEFREV] $1: verify-head OK, head version $2"
done

# --- the comparison a consumer makes, from published files only ----------------------------------
"$PY" - "$(cygpath -m "$OUT")" "$STREAM" "$(git rev-parse HEAD)" <<'PY'
import hashlib, json, os, sys
out, stream, commit = sys.argv[1:]
def definitions(case):
    """equipmentInstanceId -> set of (definition id, version, raw SHA-256) at the head of a registry"""
    maps = os.path.join(out, case, 'registry', 'mappings')
    head = json.load(open(os.path.join(maps, 'heads', stream + '.json'), encoding='utf-8'))
    folder = os.path.join(maps, 'releases', head['id'], head['version'])
    raw = open(os.path.join(folder, 'release.json'), 'rb').read()
    assert hashlib.sha256(raw).hexdigest() == head['sha256'], case + ': release.json is not the head'
    targets, semantic = [], {}
    for f in json.loads(raw)['files']:
        body = open(os.path.join(folder, *f['path'].split('/')), 'rb').read()
        assert hashlib.sha256(body).hexdigest() == f['sha256'], case + ': ' + f['path']
        doc = json.loads(body) if f['path'].endswith('.json') else {}
        if doc.get('kind') == 'target-instance': targets.append(doc)
        if doc.get('kind') == 'semantic-definition': semantic[doc['id'], doc['version']] = f['sha256']
    result = {}
    for t in targets:
        ref = t['semanticDefinitionRef']['id'], t['semanticDefinitionRef']['version']
        result.setdefault(t['equipmentInstanceId'], set()).add(ref + (semantic[ref],))
    return head, result
cases = {}
_, base = definitions('base')
assert sorted(base) == ['nutrunner1', 'nutrunner2', 'station1', 'station2', 'station3'], sorted(base)
for case, expected in (('base', []), ('revised', ['nutrunner2']), ('republished', []), ('rebound', [])):
    head, now = definitions(case)
    differs = sorted(e for e in base.keys() | now.keys() if base.get(e) != now.get(e))
    assert differs == expected, '%s: %s differ, expected %s' % (case, differs, expected)
    cases[case] = {'head': head, 'equipmentWithChangedDefinition': differs}
    print('[DEFREV] %s: %d equipment, changed definition: %s' % (case, len(now), ', '.join(differs) or 'none'))
with open(os.path.join(out, 'summary.json'), 'w', encoding='utf-8', newline='\n') as f:
    json.dump({'kind': 'definition-revision-fixtures', 'bifrostCommit': commit, 'streamId': stream, 'cases': cases}, f, indent=2)
    f.write('\n')
PY

( cd "$OUT" && find base revised republished rebound -type f ! -name .lock | LC_ALL=C sort \
    | while IFS= read -r f; do sha256sum "$f"; done ) >"$OUT/SHA256SUMS"
echo "[DEFREV] PASS make-definition-revision-fixtures.sh -> $OUT ($(wc -l <"$OUT/SHA256SUMS" | tr -d ' ') files hashed)"
