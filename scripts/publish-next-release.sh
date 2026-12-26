#!/usr/bin/env bash
# NEXT RELEASE TEST MATERIAL: publishes one exported bundle as the next release of a stream, on a copy of a signed
# registry whose private keys are gone. Consumers keep the earlier releases byte for byte, so a scene that was authored
# against one of them can still be judged.
#
#   bash scripts/publish-next-release.sh <registry> <bundle> <version> <out>
#
#   <registry>  a registry written by make-definition-revision-fixtures.sh, or by this script; it is not changed
#   <bundle>    a bundle as Tyr exports it: proposal.json, submission.json and the files they list; it is not changed
#   <version>   the version of the new release; the release id and the stream are those of the registry's one head
#   <out>       must not exist; receives registry/, SHA256SUMS and summary.json
#
# Both principals get a successor key (`gates identity rotate-key`): the keys they signed the earlier releases with
# stay registered, retired, and go on verifying those. The new private keys are deleted on exit unless KEEP_KEYS=1.
# In the bundle only the base release, the submission version and the two hashes that follow from them are set.
set -euo pipefail
command -v cygpath >/dev/null 2>&1 || cygpath() { printf '%s\n' "${@: -1}"; }
fail() { echo "[NEXTREL] FAIL: $*"; exit 1; }
[ $# = 4 ] || fail "usage: publish-next-release.sh <registry> <bundle> <version> <out>"
[ -d "$1/mappings/heads" ] || fail "$1 is not a registry"
[ -f "$2/proposal.json" ] || fail "$2 is not a bundle"
[ ! -e "$4" ] || fail "$4 exists"
FROM="$(cd "$1" && pwd)"; BUNDLE="$(cd "$2" && pwd)"; VERSION="$3"
mkdir -p "$4"; OUT="$(cd "$4" && pwd)"
cd "$(dirname "$0")/.."
PY=""
for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PY="$c"; break; }; done
[ -n "$PY" ] || fail "python not found on PATH"
GATES_JAR="gates/target/bifrost-gates.jar"
[ -f "$GATES_JAR" ] || mvn -q -pl core,gates -am install -DskipTests
GATES_WIN="$(cygpath -m "$(pwd)/$GATES_JAR")"
gates() { java -jar "$GATES_WIN" "$@"; }

PROPOSER="proposer"; APPROVER="approver"
REG="$OUT/registry"; KEYS="$OUT/.keys"; SCRATCH="$OUT/.scratch"
mkdir -p "$KEYS" "$SCRATCH"
cleanup() { rm -rf "$SCRATCH"; [ "${KEEP_KEYS:-0}" = 1 ] || rm -rf "$KEYS"; }
trap cleanup EXIT
cp -R "$FROM" "$REG"; cp -R "$BUNDLE" "$SCRATCH/bundle"
REG_WIN="$(cygpath -m "$REG")"; KEYS_WIN="$(cygpath -m "$KEYS")"; BUNDLE_WIN="$(cygpath -m "$SCRATCH/bundle")"
heads=("$REG"/mappings/heads/*.json)
[ "${#heads[@]}" = 1 ] || fail "the registry has ${#heads[@]} heads, expected one"
STREAM="$(basename "${heads[0]}" .json)"

AKF="$REG/identity/authorized-keys.jsonl"
for who in "$PROPOSER" "$APPROVER"; do
  gates identity rotate-key "$REG_WIN" "$who" --out "$KEYS_WIN" >"$SCRATCH/rotated" 2>"$SCRATCH/rotate.log" \
    || { cat "$SCRATCH/rotate.log"; fail "rotating the key of $who failed"; }
  { grep -v "\"principal\":\"$who\"" "$AKF" || true; grep '^{"principal"' "$SCRATCH/rotated"; } >"$SCRATCH/keys"
  tr -d '\r' <"$SCRATCH/keys" >"$AKF"
done

RELEASE="$("$PY" - "$BUNDLE_WIN" "$(cygpath -m "${heads[0]}")" "$VERSION" "$STREAM" <<'PY' | tr -d '\r'
import hashlib, json, os, sys
root, head, version, stream = sys.argv[1:]
def load(p):
    with open(p, encoding='utf-8') as f: return json.load(f)
def save(name, doc):
    with open(os.path.join(root, name), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(doc, f, indent=2, ensure_ascii=False); f.write('\n')
base = load(head)
proposal = load(os.path.join(root, 'proposal.json')); proposal['baseRelease'] = base; save('proposal.json', proposal)
sha = hashlib.sha256(open(os.path.join(root, 'proposal.json'), 'rb').read()).hexdigest()
submission = load(os.path.join(root, 'submission.json'))
if submission['streamId'] != stream: sys.exit('the bundle is for stream ' + submission['streamId'])
submission.update(version=version, baseRelease=base, proposalSha256=sha, workspaceSha256=sha); save('submission.json', submission)
print(base['id'])
PY
)" || fail "the bundle does not fit the registry"

SIGNERS=(--by "$PROPOSER" --by-key "$KEYS_WIN/$PROPOSER.key" --approved-by "$APPROVER" --approved-by-key "$KEYS_WIN/$APPROVER.key")
gates mapping approve "$REG_WIN" "$BUNDLE_WIN" "approval-$VERSION" "${SIGNERS[@]}" >"$SCRATCH/approve.log" 2>&1 \
  || { cat "$SCRATCH/approve.log"; fail "mapping approve failed"; }
gates mapping publish "$REG_WIN" "$BUNDLE_WIN" "$RELEASE" "$VERSION" --approval "approval-$VERSION" "${SIGNERS[@]}" \
  >"$SCRATCH/publish.log" 2>&1 || { cat "$SCRATCH/publish.log"; fail "mapping publish failed"; }
gates mapping verify-head "$REG_WIN" "$STREAM" >"$SCRATCH/head.json" 2>"$SCRATCH/head.log" \
  || { cat "$SCRATCH/head.json" "$SCRATCH/head.log"; fail "verify-head refused"; }
for old in "$FROM"/mappings/releases/*/*; do
  diff -r "$old" "$REG/mappings/releases/${old#"$FROM"/mappings/releases/}" >/dev/null || fail "release $old is no longer byte-identical"
done
find "$REG" -name .lock -delete

"$PY" - "$(cygpath -m "$OUT")" "$(cygpath -m "$SCRATCH/head.json")" "$(git rev-parse HEAD)" <<'PY'
import json, sys
out, head, commit = sys.argv[1:]
h = json.load(open(head, encoding='utf-8'))
with open(out + '/summary.json', 'w', encoding='utf-8', newline='\n') as f:
    json.dump({'kind': 'next-release-fixture', 'bifrostCommit': commit, 'streamId': h['streamId'], 'headVersion': h['headVersion'],
               'expires': h['expires'], 'head': h['head']}, f, indent=2); f.write('\n')
print('[NEXTREL] head version %d is %s %s, signed until %s' % (h['headVersion'], h['head']['id'], h['head']['version'], h['expires']))
PY
( cd "$OUT" && find registry -type f | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done ) >"$OUT/SHA256SUMS"
echo "[NEXTREL] PASS publish-next-release.sh -> $OUT ($(wc -l <"$OUT/SHA256SUMS" | tr -d ' ') files hashed)"
