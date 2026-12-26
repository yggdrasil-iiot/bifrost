"""Write the line 2 bundle whose release allows nutrunner 1 to select a joining process for a work order only.

It is the attribution-plc-stamped fixture raised to proposal 2.31.0 with one command binding: SelectJoiningProcess of
Line2/Station1/Nutrunner1, its work-order issuer, and the three nodes that say which unit stands at the tool. The sim
mints a server certificate at every start, so the bundle is written after the sim is up and names that certificate.

    python scripts/line2-joining-bundle.py <out> <server-cert.der>
"""
import hashlib
import json
import shutil
import sys
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent.parent / "core/src/test/resources/mapping-fixtures/attribution-plc-stamped"
TOOL = "nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1/JoiningProcessManagement"
CERT = "server-certificate-sim"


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

    (out / "data" / (CERT + ".der")).write_bytes(der)
    add("evidence/" + CERT + ".json", {
        "kind": "evidence-artifact", "schemaVersion": "1.1.0", "id": CERT, "version": "1.0.0", "origin": "synthetic",
        "file": {"path": "data/" + CERT + ".der", "sha256": hashlib.sha256(der).hexdigest(), "mediaType": "application/pkix-cert"},
        "capturedAt": "2026-11-05T00:00:00Z", "product": None, "scope": ["nutrunner1"]})
    add("command-bindings/nutrunner1-select.json", {
        "kind": "command-binding", "schemaVersion": "2.31.0", "id": "nutrunner1-select", "version": "1.0.0",
        "equipmentRef": {"id": "line2-plant", "version": "1.0.0", "equipmentInstanceId": "nutrunner1"},
        "command": {"group": "Bifrost:Line2", "edge": "joining-edge-cmd"},
        "method": {"objectNodeId": TOOL, "methodNodeId": TOOL + ".SelectJoiningProcess", "callForm": "opc-40450-1-select-joining-process"},
        "endpointRef": {"applicationUri": "urn:bifrost:opcua:sim-server", "certificates": [
            {"thumbprintSha1": hashlib.sha1(der).hexdigest(), "certificateRef": {"id": CERT, "version": "1.0.0"}}]},
        "workOrder": {"issuer": "urn:sindri:line2"},
        "visit": {"mappingSetRef": {"id": "nutrunner1-mapping", "version": "1.0.0"}, "unitMappingId": "nutrunner1-unit",
                  "visitMappingId": "nutrunner1-visit", "presentMappingId": "nutrunner1-present"},
        "maxValiditySeconds": 30,
        "evidenceRefs": [{"artifactId": "manual-line2", "locator": {"kind": "text-line", "line": 3}}]})
    proposal["schemaVersion"] = "2.31.0"
    for entry in proposal["files"]:
        entry["sha256"] = sha(entry["path"])
    dump("proposal.json", proposal)
    submission = load("submission.json")
    submission["id"] = "line2-joining"
    submission["proposalSha256"] = submission["workspaceSha256"] = sha("proposal.json")
    dump("submission.json", submission)


if __name__ == "__main__":
    main(*sys.argv[1:])
