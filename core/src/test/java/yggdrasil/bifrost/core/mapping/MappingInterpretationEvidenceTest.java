package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import yggdrasil.bifrost.core.identity.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

/** P4-F D0, proposal 2.28.0: the interpretation-evidence manifest links one Mimir snapshot endpoint (Line1/Counter) to
 *  the wire documents of the same proposal. The bundle is built from data-only copies of Tyr's p4f-d0 and Mimir's MI-02
 *  fixtures. Every negative re-seals all JCS digests, raw file hashes and proposal hashes it can, so only the semantic
 *  check is left to catch it. */
class MappingInterpretationEvidenceTest {
    static final String SNAPSHOT = "data/interp/mimir/interpretation-snapshot.json";
    @TempDir Path tmp;
    InterpretationBundle b;
    Path registry, proposerKey, approverKey;
    MappingRegistry service;
    static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-18T00:00:00Z"), ZoneOffset.UTC);

    @BeforeEach void setup() throws Exception {
        b = InterpretationBundle.create(tmp.resolve("bundle"), "2.28.0");
        registry = tmp.resolve("registry");
        Files.createDirectories(registry.resolve("identity"));
        var a = Ed25519Keys.generate();
        var c = Ed25519Keys.generate();
        proposerKey = tmp.resolve("proposer.key");
        approverKey = tmp.resolve("approver.key");
        Files.writeString(proposerKey, Ed25519Keys.privateKeyB64(a.getPrivate()));
        Files.writeString(approverKey, Ed25519Keys.privateKeyB64(c.getPrivate()));
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"), JSON.writeValueAsString(new AuthorizedKey("proposer", Ed25519Keys.publicKeyB64(a.getPublic()))) + "\n"
            + JSON.writeValueAsString(new AuthorizedKey("approver", Ed25519Keys.publicKeyB64(c.getPublic()))) + "\n");
        Files.writeString(registry.resolve("identity/activation-policy.json"), "{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":[{\"id\":\"publish-map\",\"principal\":\"proposer\",\"action\":\"publish\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line1\"},{\"id\":\"approve-map\",\"principal\":\"approver\",\"action\":\"approve\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line1\"}]}");
        service = new MappingRegistry(registry, CLOCK, () -> {});
    }

    List<String> codes() {return codes(b.root);}
    static List<String> codes(Path bundle) {return new MappingBundle().validate(bundle).report().path("findings").findValuesAsText("ruleCode");}
    void refused(String code) {assertEquals(List.of(code), codes());}
    static ObjectNode body(ObjectNode d) {return (ObjectNode) d.path("body");}

    // ---- accepted -------------------------------------------------------------------------------------------------

    @Test void acceptsTheD0Bundle() {
        var c = new MappingBundle().validate(b.root);
        assertTrue(c.accepted(), c.report().toPrettyString());
        assertEquals("2.28.0", text(c.proposal(), "schemaVersion"));
        assertEquals(1, c.documents().values().stream().filter(d -> text(d, "kind").equals("interpretation-evidence")).count());
    }

    @Test void theCarriedFilesAreTheFixtureBytes() throws Exception {
        // The manifest's raw pins are those of Tyr's and Mimir's fixture files, unchanged by the bundle builder.
        JsonNode m = b.json(InterpretationBundle.MANIFEST);
        assertEquals(sha(InterpretationBundle.fixture("mimir/interpretation-snapshot.json")), text(m.path("mimir").path("snapshot"), "sha256"));
        assertEquals(sha(InterpretationBundle.fixture("mimir/input-manifest.json")), text(m.path("inputManifest"), "sha256"));
        assertEquals(sha(InterpretationBundle.fixture("wire/source-definition.json")), text(m.path("targets").path("sourceDefinition"), "sha256"));
    }

    @Test void approveAndPublishReRunTheStageAndReleaseTheEvidence() throws Exception {
        service.approve(b.root, "approval-1", "proposer", proposerKey, "approver", approverKey);
        assertEquals("mapping-release", text(service.publish(b.root, "release", "1.0.0", "approval-1"), "kind"));
        Path dir = registry.resolve("mappings/releases/release/1.0.0");
        JsonNode release = read(dir.resolve("release.json"));
        JsonNode statement = service.verifyAttestation("release", "1.0.0", sha(dir.resolve("release.json")));
        Set<String> subjects = new HashSet<>();
        for (JsonNode s : statement.path("subject")) subjects.add(text(s.path("digest"), "sha256"));
        Map<String, String> files = new HashMap<>();
        for (JsonNode f : release.path("files")) files.put(text(f, "path"), text(f, "sha256"));
        for (String p : List.of(InterpretationBundle.MANIFEST, SNAPSHOT, "data/interp/mimir/source-bundle.json", "data/interp/mimir/interpretation-profile.json",
                "data/interp/mimir/input-manifest.json", "data/interp/editor/plan.json", "data/interp/oracle/result.json")) {
            String h = files.entrySet().stream().filter(e -> e.getKey().endsWith(p)).map(Map.Entry::getValue).findFirst().orElse(null);
            assertEquals(sha(b.root.resolve(p)), h, p);
            assertTrue(subjects.contains(h), p);
        }
    }

    @Test void the227DocumentsAndKindsTravelIn228ButTheManifestIsRequired() throws Exception {
        // A 2.27.0 bundle (rules and a 2.27.0 source) re-labelled 2.28.0 passes every envelope rule and then needs its manifest.
        Path bundle = tmp.resolve("attribution");
        MappingBroadcastTest.copy(Path.of(getClass().getResource("/mapping-fixtures/attribution-impact").toURI()), bundle);
        assertEquals(List.of(), codes(bundle));
        ObjectNode p = (ObjectNode) read(bundle.resolve("proposal.json"));
        assertEquals("2.27.0", text(p, "schemaVersion"));
        p.put("schemaVersion", "2.28.0");
        Files.write(bundle.resolve("proposal.json"), bytes(p));
        ObjectNode s = (ObjectNode) read(bundle.resolve("submission.json"));
        s.put("proposalSha256", sha(bundle.resolve("proposal.json")));
        Files.write(bundle.resolve("submission.json"), bytes(s));
        assertEquals(List.of("interpretation.manifest-cardinality"), codes(bundle));
    }

    // ---- refused, every hash re-sealed ----------------------------------------------------------------------------

    @Test void aTamperedSnapshotDigestIsRefused() throws Exception {
        // Every pin agrees on the forged digest; only recomputing the JCS digest shows it is not the document's.
        String old = text(b.json(SNAPSHOT), "digest"), forged = sha("forged".getBytes());
        b.replaceEverywhere(old, forged);
        b.resealRawOnly();
        refused("interpretation.document-digest");
    }

    @Test void aTamperedSnapshotBodyWithItsDigestKeptIsRefused() throws Exception {
        b.edit(SNAPSHOT, d -> {for (JsonNode c : body(d).path("claims")) if (text(c, "claimId").equals("c.10")) ((ObjectNode) c).put("value", false);});
        b.resealRawOnly();
        refused("interpretation.document-digest");
    }

    @Test void counterSwappedForModeIsRefused() throws Exception {
        // Line1/Mode is an Int4 memory tag too; only the binding to the snapshot endpoint's nativeId tells them apart.
        b.change("sources/0.json", d -> {((ObjectNode) d.path("access")).put("tagPath", "Line1/Mode"); d.put("rawAddressText", "solution-tag:Line1/Mode");});
        refused("interpretation.tag-path");
    }

    @Test void withoutTheStageTheCounterToModeSwapPasses() throws Exception {
        // Negative control: the base receiver accepts the swapped bundle, so the 2.28.0 stage is what refuses it.
        b.change("sources/0.json", d -> {((ObjectNode) d.path("access")).put("tagPath", "Line1/Mode"); d.put("rawAddressText", "solution-tag:Line1/Mode");});
        var c = new MappingBundle(false).validate(b.root);
        assertTrue(c.accepted(), c.report().toPrettyString());
    }

    @Test void aShrunkExclusionListIsRefused() throws Exception {
        for (String rel : List.of(InterpretationBundle.MANIFEST, "data/interp/editor/generation-contract.json")) b.edit(rel, d -> {
            JsonNode list = rel.equals(InterpretationBundle.MANIFEST) ? d.path("exclusions") : body(d).path("exclusions");
            for (Iterator<JsonNode> it = list.iterator(); it.hasNext(); ) if (text(it.next(), "unresolvedId").equals("u.3")) it.remove();
        });
        b.reseal();
        refused("interpretation.exclusions-mismatch");
    }

    @Test void theEndpointsOwnScriptCannotBeCalledOutsideTheClosure() throws Exception {
        for (String rel : List.of(InterpretationBundle.MANIFEST, "data/interp/editor/generation-contract.json")) b.edit(rel, d -> {
            JsonNode list = rel.equals(InterpretationBundle.MANIFEST) ? d.path("exclusions") : body(d).path("exclusions");
            for (JsonNode x : list) if (text(x, "unresolvedId").equals("u.1")) ((ObjectNode) x).put("relation", "outside-closure");
        });
        b.reseal();
        refused("interpretation.exclusions-mismatch");
    }

    @Test void anUnresolvedItemTouchingTheEndpointIsRefused() throws Exception {
        b.change(SNAPSHOT, d -> {for (JsonNode u : body(d).path("unresolved")) if (text(u, "issueId").equals("u.3")) ((ArrayNode) u.path("affectedNodeIds")).add("n.4");});
        refused("interpretation.closure-touched");
    }

    @Test void theEquivalenceDecisionCannotStandInForMeaning() throws Exception {
        b.change("data/interp/editor/plan.json", d -> body(d).set("meaningDecisionRef", body(d).path("equivalenceDecisionRef").deepCopy()));
        refused("interpretation.meaning-not-confirmed");
    }

    @Test void anAssessmentOfAnotherEndpointIsRefused() throws Exception {
        b.change("data/interp/editor/assessment.json", d -> {
            ((ObjectNode) body(d).path("endpoint")).put("nodeId", "n.23");
            ((ArrayNode) body(d).path("closure").path("nodeIds")).removeAll().add("n.23");
        });
        refused("interpretation.endpoint-mismatch");
    }

    @Test void anUnsupportedProfileIsRefusedFirst() throws Exception {
        b.change("data/interp/mimir/interpretation-profile.json", d -> ((ArrayNode) body(d).path("supports").get(0).path("versions")).add("8.3.11"));
        refused("capability.interpretation-profile");
    }

    @Test void aPlanWithALossIsRefused() throws Exception {
        b.change("data/interp/editor/plan.json", d -> ((ArrayNode) body(d).path("losses")).addObject().put("nodeId", "n.4").put("kind", "precision").put("description", "synthetic loss"));
        refused("interpretation.plan-losses");
    }

    @Test void aManifestInA227ProposalIsRefusedBySchema() throws Exception {
        InterpretationBundle old = InterpretationBundle.create(tmp.resolve("old"), "2.27.0");
        assertEquals(List.of("mapping.schema:2.27.0/mapping-proposal"), codes(old.root));
    }

    @Test void anUnknownManifestFieldIsRefused() throws Exception {
        b.edit(InterpretationBundle.MANIFEST, d -> d.put("note", "not in the contract"));
        b.reseal();
        refused("mapping.schema:2.28.0/interpretation-evidence");
    }

    @Test void aManifestTransplantedIntoAnotherSubmissionIsRefused() throws Exception {
        // The same documents submitted from another workspace (the command-binding fixture's workspace hash).
        ObjectNode s = b.json("submission.json");
        s.put("workspaceSha256", "19ae86ec9d09117690e8e5994ca11c5d71d2e2e26f24e87527f2c55c695ce6ea");
        Files.write(b.root.resolve("submission.json"), bytes(s));
        b.repin();
        refused("interpretation.workspace");
    }

    @Test void aManifestTransplantedIntoTheCommandBindingBundleIsRefused() throws Exception {
        Path bundle = tmp.resolve("command-binding");
        MappingBroadcastTest.copy(Path.of(getClass().getResource("/mapping-fixtures/command-binding").toURI()), bundle);
        ObjectNode p = (ObjectNode) read(bundle.resolve("proposal.json"));
        p.put("schemaVersion", "2.28.0");
        ArrayNode files = (ArrayNode) p.path("files");
        List<String> rels = new ArrayList<>(List.of(InterpretationBundle.MANIFEST));
        for (var c : InterpretationBundle.CARRIED.entrySet()) {
            rels.add("evidence/" + c.getValue().get(0) + ".json");
            Path data = bundle.resolve("data/interp/" + c.getKey());
            Files.createDirectories(data.getParent());
            Files.copy(b.root.resolve("data/interp/" + c.getKey()), data);
        }
        for (String rel : rels) {
            Files.createDirectories(bundle.resolve(rel).getParent());
            Files.copy(b.root.resolve(rel), bundle.resolve(rel));
            JsonNode d = read(bundle.resolve(rel));
            files.addObject().put("path", rel).put("kind", text(d, "kind")).put("id", text(d, "id")).put("version", text(d, "version")).put("sha256", sha(bundle.resolve(rel)));
        }
        Files.write(bundle.resolve("proposal.json"), bytes(p));
        ObjectNode s = (ObjectNode) read(bundle.resolve("submission.json"));
        s.put("proposalSha256", sha(bundle.resolve("proposal.json")));
        Files.write(bundle.resolve("submission.json"), bytes(s));
        assertEquals(List.of("interpretation.target-missing"), codes(bundle));
    }

    @Test void aCarriedDocumentOutsideItsBundledSchemaIsRefused() throws Exception {
        b.change("data/interp/editor/decision-2.json", d -> body(d).put("extra", "not in editor 2.0.0"));
        refused("interpretation.document-schema");
    }

    @Test void aCarriedFileUnderAnotherMediaTypeIsRefused() throws Exception {
        b.edit("evidence/interp-oracle-result.json", d -> ((ObjectNode) d.path("file")).put("mediaType", "application/json"));
        b.repin();
        refused("interpretation.evidence-media-type");
    }

    @Test void anExternalInputManifestForOtherBytesIsRefused() throws Exception {
        String other = sha("other export".getBytes());
        b.change("data/interp/mimir/input-manifest.json", d -> d.put("sha256", other));
        refused("interpretation.input-manifest");
    }

    @Test void anOracleCaseThatDiffersFromItsExpectationIsRefused() throws Exception {
        b.change("data/interp/oracle/result.json", d -> ((ObjectNode) d.path("cases").get(0).path("observed")).put("value", 1));
        refused("interpretation.equivalence-not-passed");
    }

    @Test void anUnlistedInterpretationArtifactIsRefused() throws Exception {
        b.write("data/interp/extra.json", "{}".getBytes());
        b.write("evidence/interp-extra.json", read(b.root.resolve("evidence/interp-oracle-result.json")).toString()
            .replace("interp-oracle-result", "interp-extra").replace("data/interp/oracle/result.json", "data/interp/extra.json")
            .replace(sha(b.root.resolve("data/interp/oracle/result.json")), sha("{}".getBytes())).getBytes());
        ObjectNode p = b.json("proposal.json");
        ((ArrayNode) p.path("files")).addObject().put("path", "evidence/interp-extra.json").put("kind", "evidence-artifact").put("id", "interp-extra").put("version", "1.0.0").put("sha256", "");
        Files.write(b.root.resolve("proposal.json"), bytes(p));
        b.repin();
        refused("interpretation.evidence-unlisted");
    }

    @Test void aFileSwappedAfterApprovalMakesTheApprovalStale() throws Exception {
        service.approve(b.root, "approval-1", "proposer", proposerKey, "approver", approverKey);
        // An equally valid decision text: the bundle still validates, but it is not the approved bundle.
        b.change("data/interp/editor/decision-1.json", d -> body(d).put("reason", body(d).path("reason").asText() + " (edited after approval)"));
        assertTrue(new MappingBundle().validate(b.root).accepted());
        Exception e = assertThrows(Exception.class, () -> service.publish(b.root, "release", "1.0.0", "approval-1"));
        assertEquals("mapping.approval-stale", e.getMessage());
        assertFalse(Files.exists(registry.resolve("mappings/releases/release/1.0.0")));
    }
}
