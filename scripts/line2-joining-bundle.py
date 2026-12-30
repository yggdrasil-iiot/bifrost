"""Write the line 2 bundle whose release allows nutrunner 1 to select a joining process for a work order only.

It is the attribution-plc-stamped fixture raised to proposal 2.32.0 with one command binding: SelectJoiningProcess of
Line2/Station1/Nutrunner1, its work-order issuer, the three nodes that say which unit stands at the tool, and the two
nodes the Method changes, which the bundle adds to the tool's own definition and mapping set. It adds the count of the
tool's runs there too, OperationCycleCounter of OPC 40001-1, which no command changes. The sim mints a server certificate at every start, so the bundle is written after the sim is up and names that certificate.

    python scripts/line2-joining-bundle.py <out> <server-cert.der>
"""
import hashlib
import json
import shutil
import sys
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent.parent / "core/src/test/resources/mapping-fixtures/attribution-plc-stamped"
NUTRUNNER = "nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1"
TOOL = NUTRUNNER + "/JoiningProcessManagement"
CERT = "server-certificate-sim"
# What SelectJoiningProcess changes: member, node, its type, the member's type, description, the object that has the node.
EFFECTS = [("selected-process", "SelectedJoiningProcessId", "String", "String", "Joining process the tool will run next", TOOL),
           ("selection-count", "SelectionCount", "UInt32", "Int32", "Selections since the controller started", TOOL)]
COUNTED = [("operation-cycles", "OperationCycleCounter", "UInt32", "Int32", "Times the tool began to run", NUTRUNNER + "/OperationCounters")]


def main(out, cert):
    out = Path(out)
    der = Path(cert).read_bytes()
    shutil.copytree(FIXTURE, out)
    load = lambda rel: json.loads((out / rel).read_bytes())
    sha = lambda rel: hashlib.sha256((out / rel).read_bytes()).hexdigest()

    def dump(rel, doc):
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / rel).write_bytes((json.dumps(doc, indent=2) + "\n").encode())

    proposal = load("proposal.json")

    def add(rel, doc):
        dump(rel, doc)
        proposal["files"].append({"path": rel, "kind": doc["kind"], "id": doc["id"], "version": doc["version"], "sha256": ""})

    manual = (out / "data/manual-line2.txt").read_text(encoding="utf-8").splitlines()
    semantics, mappings = load("semantics/tool-stamped.json"), load("mappings/nutrunner1.json")
    template = next(m for m in mappings["mappings"] if m["mappingId"] == "nutrunner1-unit")
    for member, node, kind, value, description, holder in EFFECTS + COUNTED:
        manual.append(f"Nutrunner1 {description.lower()}: {holder}.{node}, {kind}")
        evidence = [{"artifactId": "manual-line2", "locator": {"kind": "text-line", "line": len(manual)}}]
        semantics["members"].append({
            "memberId": member, "name": node, "semanticId": "urn:bifrost:sem:Tool/" + node, "description": description,
            "valueType": value, "unit": {"status": "not-applicable"}, "role": "status", "range": None})
        source = load("sources/nutrunner1-unit.json")
        source.update(id="nutrunner1-" + member, rawAddressText=holder + "." + node, evidenceRefs=evidence)
        source["access"]["identifier"] = (holder + "." + node).split(";s=")[1]
        source["rawRepresentation"]["valueType"] = kind
        add("sources/nutrunner1-" + member + ".json", source)
        mappings["mappings"].append({
            **template, "transform": [] if value == kind else [{"op": "cast", "to": value, "rounding": "exact", "overflow": "error"}],
            "mappingId": source["id"], "evidenceRefs": evidence, "memberPath": [{"kind": "member", "memberId": member}],
            "valueRef": {"kind": "source", "sourceRef": {"id": source["id"], "version": "1.0.0"}}})
    (out / "data/manual-line2.txt").write_bytes(("\n".join(manual) + "\n").encode())
    listing = load("evidence/manual-line2.json")
    listing["file"]["sha256"] = sha("data/manual-line2.txt")
    dump("evidence/manual-line2.json", listing)
    dump("semantics/tool-stamped.json", semantics)
    dump("mappings/nutrunner1.json", mappings)

    (out / "data" / (CERT + ".der")).write_bytes(der)
    add("evidence/" + CERT + ".json", {
        "kind": "evidence-artifact", "schemaVersion": "1.1.0", "id": CERT, "version": "1.0.0", "origin": "synthetic",
        "file": {"path": "data/" + CERT + ".der", "sha256": hashlib.sha256(der).hexdigest(), "mediaType": "application/pkix-cert"},
        "capturedAt": "2026-11-05T00:00:00Z", "product": None, "scope": ["nutrunner1"]})
    add("command-bindings/nutrunner1-select.json", {
        "kind": "command-binding", "schemaVersion": "2.32.0", "id": "nutrunner1-select", "version": "1.0.0",
        "equipmentRef": {"id": "line2-plant", "version": "1.0.0", "equipmentInstanceId": "nutrunner1"},
        "command": {"group": "Bifrost:Line2", "edge": "joining-edge-cmd"},
        "method": {"objectNodeId": TOOL, "methodNodeId": TOOL + ".SelectJoiningProcess", "callForm": "opc-40450-1-select-joining-process"},
        "endpointRef": {"applicationUri": "urn:bifrost:opcua:sim-server", "certificates": [
            {"thumbprintSha1": hashlib.sha1(der).hexdigest(), "certificateRef": {"id": CERT, "version": "1.0.0"}}]},
        "workOrder": {"issuer": "urn:sindri:line2"},
        "visit": {"mappingSetRef": {"id": "nutrunner1-mapping", "version": "1.0.0"}, "unitMappingId": "nutrunner1-unit",
                  "visitMappingId": "nutrunner1-visit", "presentMappingId": "nutrunner1-present"},
        "effects": {"mappingSetRef": {"id": "nutrunner1-mapping", "version": "1.0.0"},
                    "mappingIds": ["nutrunner1-" + member for member, *_ in EFFECTS]},
        "maxValiditySeconds": 30,
        "evidenceRefs": [{"artifactId": "manual-line2", "locator": {"kind": "text-line", "line": 3}}]})
    proposal["schemaVersion"] = "2.32.0"
    for entry in proposal["files"]:
        entry["sha256"] = sha(entry["path"])
    dump("proposal.json", proposal)
    submission = load("submission.json")
    submission["id"] = "line2-joining"
    submission["proposalSha256"] = submission["workspaceSha256"] = sha("proposal.json")
    dump("submission.json", submission)


if __name__ == "__main__":
    main(*sys.argv[1:])
