#!/usr/bin/env bash
# WORK-ORDER GATE: a tool selects a joining process only for the unit the execution system ordered it for,
# while that unit stands there.
#
# Live: HiveMQ CE, the OPC-UA sim (Line2/Station1/Nutrunner1 with the OPC 40450-1 SelectJoiningProcess Method,
# callable by the edge's certificate only), a running Heimdall with a command ledger, and a line 2 release whose
# command binding (contract 2.32.0) says the Method needs a work order and which two nodes it changes. The line controller signs a
# command-proposal/v3 with `gates command propose-work-order`; the execution system co-signs. The permit is written
# here in the published form, so the gate needs no other repository.
#
#   W1 ordered         : a permit, co-signed by its issuer -> the tool selects TP-17, once, the ledger says so, with
#                        the selected process and the selection count before and after
#   W2 no work order   : the controller and a person both sign, with valid keys -> command.workorder.required
#   W3 replay          : W1's envelope again -> command.replay
#   W4 other process   : the command names TP-10, the permit TP-17 -> command.workorder.mismatch
#   W5 other co-signer : a valid permit co-signed by a person -> command.workorder.issuer
#   W6 long window     : valid for 60 s where the release allows 30 -> command.window
#   W7 not in policy   : TP-27, ordered and co-signed, but not in the edge's list -> command.policy.denied
#   W8 next unit       : another unit stands at the tool -> command.workorder.visit
#   W9 unit left       : the visit ended -> command.workorder.visit
#   After W2..W9 the tool has selected exactly once, and the sim still runs.
#
#   --negative-control : W2 expects the command without a work order to be applied; the gate exits non-zero.
#
# Run from the bifrost repo root (needs Docker + host ports 1883, 48400 free):
#   timeout 600 bash scripts/run-command-work-order-gate.sh
#   # expect: [GATE] PASS run-command-work-order-gate.sh ... exit 0
set -euo pipefail
cd "$(dirname "$0")/.."
NC=false
[ "${1:-}" = "--negative-control" ] && NC=true
command -v cygpath >/dev/null 2>&1 || cygpath() { printf '%s\n' "${@: -1}"; }
command -v docker >/dev/null 2>&1 || { echo "[GATE] FAIL: docker not found on PATH"; exit 1; }

ROOT="$(cygpath -m "$(pwd)")"
WORK="$ROOT/build/gate/wo"
COMPOSE="$ROOT/docker-compose.yml"
SIM_LOG="$WORK/sim.log"; EDGE_LOG="$WORK/edge.log"; CLI_LOG="$WORK/cli.log"
GROUP="Bifrost:Line2"; EDGE="joining-edge-cmd"
DEVICE="synthetic-site:line2:station1:nutrunner1"
MEMBER="Line2/Station1/Nutrunner1"
METHOD="nsu=urn:bifrost:opcua:sim;s=$MEMBER/JoiningProcessManagement.SelectJoiningProcess"
UNIT="UNIT0000000000001"; NEXT_UNIT="UNIT0000000000002"; VISIT="visit-7"

fail() {
  echo "[GATE] FAIL: $*"
  for f in "$SIM_LOG" "$EDGE_LOG" "$CLI_LOG"; do
    [ -s "$f" ] && { echo "--- $(basename "$f") tail ---"; tail -25 "$f"; } || true
  done
  exit 1
}
PIDS=()
cleanup() {
  for p in ${PIDS[@]+"${PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done
  docker compose -f "$COMPOSE" stop hivemq-ce >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[GATE] step 0: build jars if missing"
if [ ! -f heimdall/target/bifrost-heimdall.jar ] || [ ! -f sim/target/bifrost-sim.jar ] || [ ! -f gates/target/bifrost-gates.jar ]; then
  mvn -q -pl core,heimdall,sim,gates install -DskipTests
fi
H="$ROOT/heimdall/target/bifrost-heimdall.jar"; S="$ROOT/sim/target/bifrost-sim.jar"; G="$ROOT/gates/target/bifrost-gates.jar"
gates() { java -jar "$G" "$@" >>"$CLI_LOG" 2>&1; }

rm -rf "$WORK"; mkdir -p "$WORK/reg/identity" "$WORK/pki"
: > "$CLI_LOG"; : > "$EDGE_LOG"

echo "[GATE] step 1: keys and grants"
for who in proposer approver line-controller operator sindri; do
  java -cp "$G" yggdrasil.bifrost.gates.IdentityGate keygen "$who" --out "$WORK/pki" 2>/dev/null | head -1 > "$WORK/pki/$who.line" &
done
wait
cat "$WORK"/pki/*.line > "$WORK/reg/identity/authorized-keys.jsonl"
[ "$(wc -l < "$WORK/reg/identity/authorized-keys.jsonl" | tr -d ' ')" = "5" ] || fail "expected five registered keys"
# The operator may approve ordinary commands of the line. That grant does not stand in for a work order.
cat > "$WORK/reg/identity/activation-policy.json" <<'JSON'
{"version":"1.0.0","default":"deny","rules":[
 {"id":"publish-line2","principal":"proposer","action":"publish","target":"mapping-publication","kind":"mapping-release","ref":"line2"},
 {"id":"approve-line2","principal":"approver","action":"approve","target":"mapping-publication","kind":"mapping-release","ref":"line2"},
 {"id":"controller-proposes","principal":"line-controller","action":"propose_command","target":"command","kind":"method","ref":"line2"},
 {"id":"operator-approves","principal":"operator","action":"approve_command","target":"command","kind":"method","ref":"line2"},
 {"id":"sindri-attests","principal":"sindri","action":"attest_work_order","target":"work-order","kind":"urn:sindri:line2","ref":"line2"}]}
JSON
wait_line() { for _ in $(seq 1 "$3"); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 1; done; return 1; }

echo "[GATE] step 2: broker, the sim, and a release that names the sim's certificate"
MQTT_URL="tcp://localhost:1883"
THUMB="$(java -cp "$H" yggdrasil.bifrost.heimdall.EdgeIdentity --print-thumbprint "$WORK/identity" \
    "urn:bifrost:heimdall:Bifrost-Line2:$EDGE" 2>/dev/null | tr -d '\r')"
[ -n "$THUMB" ] || fail "could not mint the edge identity"
broker_boots() { docker compose -f "$COMPOSE" logs hivemq-ce 2>/dev/null | grep -c "Started HiveMQ in" || true; }
B0="$(broker_boots)"
docker compose -f "$COMPOSE" up -d hivemq-ce >/dev/null 2>&1 || fail "failed to start hivemq-ce"
SIM_REQUIRE_IDENTITY=on SIM_GOVERNED_THUMBPRINT="$THUMB" SIM_SERVER_CERT_OUT="$WORK/sim-server.der" java -jar "$S" >"$SIM_LOG" 2>&1 &
SIM_PID=$!; PIDS+=("$SIM_PID")
wait_line "$SIM_LOG" "OPC-UA sim listening" 60 || fail "the sim did not start"
[ -s "$WORK/sim-server.der" ] || fail "the sim did not export its server certificate"
python scripts/line2-joining-bundle.py "$WORK/bundle" "$WORK/sim-server.der" || fail "could not write the bundle"
SIGNERS=(--by proposer --by-key "$WORK/pki/proposer.key" --approved-by approver --approved-by-key "$WORK/pki/approver.key")
gates mapping approve "$WORK/reg" "$WORK/bundle" approval-line2-joining "${SIGNERS[@]}" || fail "mapping approve failed"
gates mapping publish "$WORK/reg" "$WORK/bundle" line2-joining 1.0.0 --approval approval-line2-joining "${SIGNERS[@]}" || fail "mapping publish failed"
for _ in $(seq 1 90); do [ "$(broker_boots)" -gt "$B0" ] && break; sleep 1; done
[ "$(broker_boots)" -gt "$B0" ] || fail "HiveMQ CE never reported 'Started HiveMQ'"

echo "[GATE] step 3: the edge is installed from the kit its release yields"
KIT="$WORK/kit"
gates edge-kit build "$WORK/reg" --stream line2 --group "$GROUP" --edge "$EDGE" --out "$KIT" --broker "$MQTT_URL" --server "opc.tcp://localhost:48400" \
  || fail "could not build the kit"
gates edge-kit check "$KIT" && fail "a kit nobody filled in passed its check"
mv "$WORK/identity" "$KIT/identity"
java -cp "$H" yggdrasil.bifrost.heimdall.EdgeLedger seal "$KIT/identity" "$KIT/ledger" "$GROUP" "$EDGE" >"$WORK/reg/identity/edge-keys.jsonl" 2>>"$CLI_LOG" \
  || fail "could not seal the command ledger"
CAND=("$KIT"/trust/candidates/*.der)
[ "${#CAND[@]}" = 1 ] && cmp -s "${CAND[0]}" "$WORK/sim-server.der" || fail "the candidate is not the certificate the sim shows"
mv "${CAND[0]}" "$KIT/trust/trusted/certs/"
# The person's part: who may command the tool, and which joining processes.
sed -i 's/,,$/,line-controller,TP-10;TP-17/' "$KIT/policy/grants.csv"
gates edge-kit policy "$KIT" || fail "could not write the policy"
gates policy "$KIT/policy/policy.json" || fail "the policy does not pass the policy gate"
gates edge-kit check "$KIT" || fail "the filled kit does not pass its check"
(cd "$KIT" && set -a && . ./edge.env && set +a && HEALTH_PORT=0 exec java -jar "$H") >>"$EDGE_LOG" 2>&1 &
PIDS+=("$!")
wait_line "$EDGE_LOG" "\[BRIDGE\] ready" 60 || fail "Heimdall did not start"

stand() { java -cp "$H" yggdrasil.bifrost.heimdall.SimVisitWriter "$MEMBER" "$1" "$2" "$3" >>"$CLI_LOG" 2>&1 || fail "could not set the visit"; sleep 2; }
# permit <name> <process>: the form Bifrost publishes, as the execution system writes it
permit() {
  python - "$WORK/$1.permit" "$2" "$UNIT" "$DEVICE" <<'PY'
import json, sys
path, process, unit, device = sys.argv[1:]
event = {"specversion": "1.0", "id": "00000004-1", "source": "urn:sindri:line2", "type": "sindri.work-permit.recorded",
         "time": "2026-11-09T00:10:02.000Z", "dataschema": "urn:bifrost:schema:work-permit:1.0.0", "datacontenttype": "application/json",
         "data": {"orderId": "WO-001", "unitId": unit, "equipment": device, "joiningProcessId": process, "arrivalEventId": "mes-line2-00000001"}}
open(path, "wb").write(json.dumps(event, sort_keys=True, separators=(",", ":")).encode())
PY
}
# send <name> <process> <permit file or none> <co-signer> <seconds>: propose, co-sign, publish; sets CMD
send() {
  gates command propose-work-order "$WORK/reg" --stream line2 --method "$METHOD" --process "$2" --visit "$VISIT" --permit "$3" \
    --by line-controller --by-key "$WORK/pki/line-controller.key" --approved-by "$4" --valid-for "$5" --out "$WORK/$1.json" || fail "$1 no proposal"
  CMD="$(tail -1 "$CLI_LOG" | python -c 'import json,sys; print(json.loads(sys.stdin.read())["cmdId"])' | tr -d '\r')"
  java -cp "$G" yggdrasil.bifrost.gates.ProposalFixture cosign "$WORK/$1.json" "$WORK/$1.signed.json" --by "$4" --by-key "$WORK/pki/$4.key" \
    2>>"$CLI_LOG" || fail "$1 co-sign failed"
  gates command publish "$WORK/$1.signed.json" --broker "$MQTT_URL" || fail "$1 publish failed"
}
selections() { grep -cF "[SIM] select $MEMBER/JoiningProcessManagement" "$SIM_LOG" 2>/dev/null || true; }
refused() {
  wait_line "$EDGE_LOG" "DENY cmd=bifrost/command/v1 cmdId=$CMD reason=$2" 20 || fail "$1 was not refused $2"
  sleep 1
  [ "$(selections)" = "1" ] || fail "$1 the tool was touched"
  echo "[GATE] $1 OK: $(grep -F "cmdId=$CMD reason=" "$EDGE_LOG" | sed 's/.*reason=//' | cut -c1-200)"
}

permit ordered TP-17; permit unlisted TP-27
stand "$UNIT" "$VISIT" true

echo "[GATE] ===== W1: ordered and co-signed by the execution system ====="
T0="$(date +%s)"
send w1 TP-17 "$WORK/ordered.permit" sindri 30
wait_line "$EDGE_LOG" "METHOD cmdId=$CMD .*\(TP-17\) ok=true" 20 || fail "W1 the Method was not applied"
echo "[GATE] W1 propose to applied: at most $(( $(date +%s) - T0 + 1 )) s, of the 30 s the release allows"
[ "$(selections)" = "1" ] && grep -qF "[SIM] select $MEMBER/JoiningProcessManagement = TP-17" "$SIM_LOG" || fail "W1 the tool did not select TP-17 once"
SEG="$(ls "$KIT/ledger/commands/Bifrost-Line2/$EDGE"/*.jsonl | head -1)"
grep "\"cmdId\":\"$CMD\"" "$SEG" | grep -q '"outcome":"reserved"' || fail "W1 no reservation in the ledger"
grep "\"cmdId\":\"$CMD\"" "$SEG" | grep -q '"outcome":"applied"' || fail "W1 no applied outcome in the ledger"
java -cp "$G" yggdrasil.bifrost.gates.CommandLogGate audit "$(dirname "$SEG")" --keys "$WORK/reg" >/dev/null || fail "W1 the ledger is not whole"
python - "$SEG" "$CMD" <<'PY' || fail "W1 the ledger does not hold what the Method changed"
import json, sys
def find(node, key):
    if isinstance(node, dict):
        if key in node and node[key] is not None: yield node
        for v in node.values(): yield from find(v, key)
events = [e for line in open(sys.argv[1], encoding="utf-8") for e in find(json.loads(line), "cmdId") if e["cmdId"] == sys.argv[2]]
seen = [{o["node"].rsplit(".", 1)[1]: (o["value"], o["statusCode"]) for o in e.get("observed") or []} for e in events]
assert len(seen) == 2, seen
before, after = seen
assert before["SelectionCount"] == ("0", 0) and after["SelectionCount"] == ("1", 0), seen
assert before["SelectedJoiningProcessId"][0] != "TP-17" and after["SelectedJoiningProcessId"] == ("TP-17", 0), seen
print("[GATE] W1 recorded:", before, "->", after)
PY
echo "[GATE] W1 OK: the tool selected TP-17 once, reserved and recorded"
W1="$CMD"

echo "[GATE] ===== W2: two valid signatures, no work order ====="
send w2 TP-10 none operator 30
if [ "$NC" = true ]; then
  wait_line "$EDGE_LOG" "METHOD cmdId=$CMD .* ok=true" 15 || fail "NC the command without a work order was not applied, as W2 asserts"
  echo "[GATE] NC: the command without a work order was applied"; exit 0
fi
refused W2 command.workorder.required

echo "[GATE] ===== W3..W7: one thing wrong each ====="
CMD="$W1"; gates command publish "$WORK/w1.signed.json" --broker "$MQTT_URL"; refused W3 command.replay
send w4 TP-10 "$WORK/ordered.permit" sindri 30;   refused W4 command.workorder.mismatch
send w5 TP-17 "$WORK/ordered.permit" operator 30; refused W5 command.workorder.issuer
send w6 TP-17 "$WORK/ordered.permit" sindri 60;   refused W6 command.window
send w7 TP-27 "$WORK/unlisted.permit" sindri 30;  refused W7 command.policy.denied

echo "[GATE] ===== W8, W9: the unit is no longer there ====="
stand "$NEXT_UNIT" "visit-8" true
send w8 TP-17 "$WORK/ordered.permit" sindri 30;   refused W8 command.workorder.visit
stand "$UNIT" "$VISIT" false
send w9 TP-17 "$WORK/ordered.permit" sindri 30;   refused W9 command.workorder.visit

kill -0 "$SIM_PID" 2>/dev/null || fail "the sim stopped"
echo "[GATE] PASS run-command-work-order-gate.sh: one ordered selection, eight refusals, the tool touched once"
