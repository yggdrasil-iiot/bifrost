# Decision table for command_method.rego: one valid input, then one fact changed per row; each row must produce
# exactly the violations it names. Run with `opa test core/src/main/resources/opa core/src/test/opa` (scripts/build-opa-wasm.sh does).
package command.method_test

import data.command.method

base := {
	"proposer": {"principal": "agent", "grants": ["propose_command"]},
	"approver": {"principal": "operator", "grants": ["approve_command"]},
	"distinctKeys": true,
	"window": {"notBefore": 1000, "notAfter": 1900},
	"now": 1000,
	"headMatch": true,
	"evidence": {"usable": true},
	"target": {"group": "Bifrost:Line1", "edge": "recipe-edge", "device": "synthetic-site:line1:mixer1"},
	"method": "nsu=urn:bifrost:opcua:sim;s=Line1/Mixer1.SetTemperature",
	"inputs": [{"name": "targetTemperature", "type": "Double", "value": 42.0}],
	"methods": {"nsu=urn:bifrost:opcua:sim;s=Line1/Mixer1.SetTemperature": entry},
}

# What Heimdall builds from the resolved command binding and the admitting command-policy rule.
entry := {"input": "targetTemperature", "type": "Double", "min": 0, "max": 100}

# base with input.methods replaced, not merged
with_methods(t) := object.union(object.remove(base, ["methods"]), {"methods": t})

arg(v) := [{"name": "targetTemperature", "type": "Double", "value": v}]

rows := [
	{"name": "valid", "patch": {}, "want": set()},
	{"name": "lower bound", "patch": {"inputs": arg(0)}, "want": set()},
	{"name": "upper bound", "patch": {"inputs": arg(100)}, "want": set()},
	{"name": "last second of the window", "patch": {"now": 1899}, "want": set()},
	{"name": "both grants among others", "patch": {"proposer": {"grants": ["activate", "propose_command"]}, "approver": {"grants": ["approve", "approve_command"]}}, "want": set()},
	{"name": "same principal", "patch": {"approver": {"principal": "agent"}}, "want": {"principal"}},
	{"name": "empty principal", "patch": {"proposer": {"principal": ""}}, "want": {"principal"}},
	{"name": "principal not a string", "patch": {"approver": {"principal": 7}}, "want": {"principal"}},
	{"name": "proposer lacks propose_command", "patch": {"proposer": {"grants": ["activate"]}}, "want": {"grant.propose"}},
	{"name": "approver holds approve, not approve_command", "patch": {"approver": {"grants": ["approve"]}}, "want": {"grant.approve"}},
	{"name": "grants swapped", "patch": {"proposer": {"grants": ["approve_command"]}, "approver": {"grants": ["propose_command"]}}, "want": {"grant.propose", "grant.approve"}},
	{"name": "one key", "patch": {"distinctKeys": false}, "want": {"distinct-keys"}},
	{"name": "distinctKeys not a boolean", "patch": {"distinctKeys": "true"}, "want": {"distinct-keys"}},
	{"name": "before notBefore", "patch": {"now": 999}, "want": {"window"}},
	{"name": "at notAfter", "patch": {"now": 1900}, "want": {"window"}},
	{"name": "span 901 seconds", "patch": {"window": {"notAfter": 1901}}, "want": {"window"}},
	{"name": "time as a string", "patch": {"now": "1000"}, "want": {"window"}},
	{"name": "head moved", "patch": {"headMatch": false}, "want": {"head"}},
	{"name": "evidence unusable", "patch": {"evidence": {"usable": false}}, "want": {"evidence"}},
	{"name": "unknown method", "patch": {"method": "nsu=urn:bifrost:opcua:sim;s=Line1/Mixer1.Vent"}, "want": {"method", "argument"}},
	{"name": "namespace index instead of URI", "patch": {"method": "ns=2;s=Line1/Mixer1.SetTemperature"}, "want": {"method", "argument"}},
	{"name": "below min", "patch": {"inputs": arg(-0.5)}, "want": {"argument"}},
	{"name": "above max", "patch": {"inputs": arg(100.000001)}, "want": {"argument"}},
	{"name": "value as a string", "patch": {"inputs": arg("42")}, "want": {"argument"}},
	{"name": "wrong input name", "patch": {"inputs": [{"name": "rpm", "type": "Double", "value": 42}]}, "want": {"argument"}},
	{"name": "wrong input type", "patch": {"inputs": [{"name": "targetTemperature", "type": "Float", "value": 42}]}, "want": {"argument"}},
	{"name": "two inputs", "patch": {"inputs": [{"name": "targetTemperature", "type": "Double", "value": 42}, {"name": "targetTemperature", "type": "Double", "value": 43}]}, "want": {"argument"}},
]

test_rows if {
	every row in rows {
		got := method.violations with input as object.union(base, row.patch)
		got == row.want
	}
}

# A Method that needs a work order: the co-signer attests the order, and the one input is a string from a closed list.
select := "nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1/JoiningProcessManagement.SelectJoiningProcess"

select_entry := {"input": "joiningProcessId", "type": "String", "allowed": ["TP-10", "TP-17"], "workOrder": true}

process(v) := [{"name": "joiningProcessId", "type": "String", "value": v}]

ordered := object.union(object.remove(base, ["methods", "inputs"]), {
	"method": select,
	"methods": {select: select_entry},
	"inputs": process("TP-10"),
	"approver": {"principal": "sindri", "grants": ["attest_work_order"]},
})

ordered_rows := [
	{"name": "valid", "patch": {}, "want": set()},
	{"name": "a person's approval is not an attestation", "patch": {"approver": {"grants": ["approve_command"]}}, "want": {"grant.approve"}},
	{"name": "process not allowed", "patch": {"inputs": process("TP-99")}, "want": {"argument"}},
	{"name": "process as a number", "patch": {"inputs": process(10)}, "want": {"argument"}},
	{"name": "two processes", "patch": {"inputs": array.concat(process("TP-10"), process("TP-17"))}, "want": {"argument"}},
	{"name": "a number where a process belongs", "patch": {"inputs": arg(42)}, "want": {"argument"}},
	{"name": "allowed not a list", "patch": {"methods": {select: {"allowed": "TP-10"}}}, "want": {"argument"}},
	{"name": "entry not marked", "patch": {"methods": {select: {"workOrder": false}}}, "want": {"grant.approve", "argument"}},
	{"name": "mark not a boolean", "patch": {"methods": {select: {"workOrder": "true"}}}, "want": {"grant.approve", "argument"}},
]

test_ordered_rows if {
	every row in ordered_rows {
		got := method.violations with input as object.union(ordered, row.patch)
		got == row.want
	}
}

# A setpoint entry marked as needing a work order admits no setpoint, and an attestation approves none.
test_a_setpoint_is_never_attested if {
	method.violations == {"grant.approve", "argument"} with input as with_methods({base.method: object.union(entry, {"workOrder": true})})
	method.violations == {"grant.approve"} with input as object.union(base, {"approver": {"grants": ["attest_work_order"]}})
}

test_allow_only_without_violations if {
	method.decision.allow with input as base
	not method.decision.allow with input as object.union(base, {"headMatch": false})
}

# The table is the input's: none, another Method's only, or an entry of the wrong shape admits nothing.
test_method_table_is_input if {
	table_violations(object.remove(base, ["methods"])) == {"method", "argument"}
	table_violations(with_methods({})) == {"method", "argument"}
	table_violations(with_methods({"nsu=urn:bifrost:opcua:sim;s=Line1/Mixer2.SetTemperature": entry})) == {"method", "argument"}
	table_violations(with_methods([entry])) == {"method", "argument"}
	table_violations(with_methods({base.method: object.union(entry, {"min": "0"})})) == {"argument"}
	table_violations(with_methods({base.method: object.remove(entry, ["max"])})) == {"argument"}
	table_violations(with_methods({base.method: object.union(entry, {"input": 7})})) == {"argument"}
	table_violations(with_methods({base.method: object.union(entry, {"max": 40})})) == {"argument"}
}

# The violations for one input. `v with input as x == y` would make `x == y` the input, so the result is bound first.
table_violations(x) := got if {
	got := method.violations with input as x
}

# Every check fails closed on an empty input.
test_empty_input if {
	table_violations({}) == {"principal", "grant.propose", "grant.approve", "distinct-keys", "window", "head", "evidence", "method", "argument"}
	not method.decision.allow with input as {}
}
