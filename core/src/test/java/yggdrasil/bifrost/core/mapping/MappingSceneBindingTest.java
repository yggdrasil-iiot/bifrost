package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import yggdrasil.bifrost.core.identity.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.function.Consumer;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

/** 2.30 scene binding: Tyr's exported bundle (mapping-fixtures/scene-binding, data only), Bifrost's own checks, real keys. */
class MappingSceneBindingTest {
    static final String TABLE="scene-bindings/0.json";
    @TempDir Path tmp;
    Path bundle;
    @BeforeEach void setup() throws Exception {bundle=copy("scene-binding");}
    Path copy(String fixture) throws Exception {
        Path to=tmp.resolve(fixture);MappingBroadcastTest.copy(Path.of(getClass().getResource("/mapping-fixtures/"+fixture).toURI()),to);return to;
    }
    static List<String> codes(Path b){return new MappingBundle().validate(b).report().path("findings").findValuesAsText("ruleCode");}
    static ObjectNode object(Path p) throws Exception {return (ObjectNode)read(p);}
    static void reseal(Path b,Consumer<ObjectNode> proposal) throws Exception {
        ObjectNode p=object(b.resolve("proposal.json"));proposal.accept(p);Files.write(b.resolve("proposal.json"),bytes(p));
        ObjectNode s=object(b.resolve("submission.json"));s.put("proposalSha256",sha(b.resolve("proposal.json")));Files.write(b.resolve("submission.json"),bytes(s));
    }
    /** Changes one listed file and re-pins it, so only the rule under test can fail. */
    static void change(Path b,String path,Consumer<ObjectNode> mutation) throws Exception {
        ObjectNode d=object(b.resolve(path));mutation.accept(d);Files.write(b.resolve(path),bytes(d));String sha=sha(b.resolve(path));
        reseal(b,p->{for(JsonNode e:p.path("files"))if(text(e,"path").equals(path))((ObjectNode)e).put("sha256",sha);});
    }
    void refused(String code,Consumer<ObjectNode> mutation) throws Exception {change(bundle,TABLE,mutation);assertEquals(List.of(code),codes(bundle));}
    static ArrayNode prims(ObjectNode d){return (ArrayNode)d.path("prims");}
    static ObjectNode row(ObjectNode d,int i){return (ObjectNode)prims(d).get(i);}
    static void add(ObjectNode d,String path,String equipment){prims(d).addObject().put("primPath",path).put("equipmentInstanceId",equipment);}

    @Test void acceptsTyrBundle(){assertEquals(List.of(),codes(bundle));}
    @Test void theHierarchyMustResolveByIdAndVersion() throws Exception {refused("scene-binding.unresolved",d->((ObjectNode)d.path("equipmentRef")).put("version","9.0.0"));}
    @Test void theScopeRootMustBeANode() throws Exception {refused("scene-binding.unresolved",d->d.put("scopeRoot","line9"));}
    @Test void everyRowMustNameANode() throws Exception {refused("scene-binding.unresolved",d->row(d,0).put("equipmentInstanceId","press9"));}
    @Test void onePrimStandsForOneMachine() throws Exception {refused("scene-binding.duplicate-prim",d->row(d,0).put("primPath",text(row(d,4),"primPath")));}
    @Test void oneMachineHasOnePrim() throws Exception {refused("scene-binding.duplicate-equipment",d->add(d,"/World/Copy","station3"));}
    @Test void rowsStayInScope() throws Exception {refused("scene-binding.outside-scope",d->add(d,"/World","synthetic-site"));}
    @Test void aMachineWithADefinitionCannotBeLeftOut() throws Exception {refused("scene-binding.incomplete",d->prims(d).remove(1));}
    @Test void evidenceMustCoverEveryRow() throws Exception {refused("scene-binding.evidence-scope",d->((ArrayNode)d.path("evidenceRefs")).remove(1));}
    @Test void theSchemaRefusesARelativePrimPath() throws Exception {refused("mapping.schema:2.30.0/scene-binding",d->row(d,0).put("primPath","World/Cell"));}
    /** A regular expression's $ also matches before a final line break. */
    @Test void theSchemaRefusesATrailingLineBreak() throws Exception {refused("mapping.schema:2.30.0/scene-binding",d->row(d,0).put("primPath",text(row(d,0),"primPath")+"\n"));}
    @Test void theSchemaRefusesASceneDigest() throws Exception {refused("mapping.schema:2.30.0/scene-binding",d->d.put("sceneSha256","0".repeat(64)));}
    /** A table for part of the plant is complete for its own scope. */
    @Test void aSmallerScopeIsATableOfItsOwn() throws Exception {
        change(bundle,TABLE,d->{d.put("scopeRoot","station1");for(int i=prims(d).size()-1;i>=0;i--)if(Set.of("station2","station3").contains(text(row(d,i),"equipmentInstanceId")))prims(d).remove(i);});
        assertEquals(List.of(),codes(bundle));
    }
    /** Two approved versions of one scene would leave the checker to choose. */
    @Test void oneTablePerScene() throws Exception {
        ObjectNode second=object(bundle.resolve(TABLE)).put("version","1.1.0");Path file=bundle.resolve("scene-bindings/1.json");Files.write(file,bytes(second));String sha=sha(file);
        reseal(bundle,p->((ArrayNode)p.path("files")).addObject().put("path","scene-bindings/1.json").put("kind","scene-binding").put("id",text(second,"id")).put("version","1.1.0").put("sha256",sha));
        assertEquals(List.of("scene-binding.duplicate-scene"),codes(bundle));
    }
    @Test void anOlderProposalCannotListATable() throws Exception {
        reseal(bundle,p->p.put("schemaVersion","2.29.0"));assertEquals(List.of("mapping.schema:2.29.0/mapping-proposal"),codes(bundle));
    }
    /** Older documents ride unchanged; an interpretation manifest does not, because no stage would judge it there. */
    @Test void olderDocumentsRideInA230Proposal() throws Exception {
        for(String fixture:List.of("attribution-plc-stamped","vor-read","broadcast","mixed-objects")){Path b=copy(fixture);reseal(b,p->p.put("schemaVersion","2.30.0"));assertEquals(List.of(),codes(b),fixture);}
        Path b=tmp.resolve("evidence229");Evidence229Bundle.create(b,"g23-temp");reseal(b,p->p.put("schemaVersion","2.30.0"));assertEquals(List.of("interpretation.envelope"),codes(b));
    }
    @Test void theTableIsPublishedUnderTwoSignaturesAndAChangeAfterApprovalIsRefused() throws Exception {
        Path registry=tmp.resolve("registry");Files.createDirectories(registry.resolve("identity"));StringBuilder keys=new StringBuilder();
        for(String who:List.of("proposer","approver")){
            var k=Ed25519Keys.generate();Files.writeString(tmp.resolve(who+".key"),Ed25519Keys.privateKeyB64(k.getPrivate()));
            keys.append(JSON.writeValueAsString(new AuthorizedKey(who,Ed25519Keys.publicKeyB64(k.getPublic())))).append("\n");
        }
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"),keys);
        String stream=text(read(bundle.resolve("submission.json")),"streamId"),rule="{\"id\":\"%s\",\"principal\":\"%s\",\"action\":\"%s\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"%s\"}";
        Files.writeString(registry.resolve("identity/activation-policy.json"),"{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":["+rule.formatted("p","proposer","publish",stream)+","+rule.formatted("a","approver","approve",stream)+"]}");
        MappingRegistry service=new MappingRegistry(registry,Clock.fixed(Instant.parse("2026-12-26T00:00:00Z"),ZoneOffset.UTC),()->{});
        service.approve(bundle,"approval-1","proposer",tmp.resolve("proposer.key"),"approver",tmp.resolve("approver.key"));
        byte[] approved=Files.readAllBytes(bundle.resolve(TABLE)),proposal=Files.readAllBytes(bundle.resolve("proposal.json")),submission=Files.readAllBytes(bundle.resolve("submission.json"));
        change(bundle,TABLE,d->{row(d,3).put("equipmentInstanceId","station3");row(d,4).put("equipmentInstanceId","station2");});
        assertEquals(List.of(),codes(bundle));
        assertThrows(IllegalArgumentException.class,()->service.publish(bundle,"release","1.0.0","approval-1"));
        Files.write(bundle.resolve(TABLE),approved);Files.write(bundle.resolve("proposal.json"),proposal);Files.write(bundle.resolve("submission.json"),submission);
        service.publish(bundle,"release","1.0.0","approval-1");
        Path dir=registry.resolve("mappings/releases/release/1.0.0");
        assertTrue(read(dir.resolve("release.json")).path("files").findValuesAsText("path").contains("payload/"+TABLE));
        assertArrayEquals(approved,Files.readAllBytes(dir.resolve("payload/"+TABLE)));
        assertTrue(service.verifyAttestation("release","1.0.0",sha(dir.resolve("release.json"))).path("subject").findValuesAsText("name").stream().anyMatch(n->n.endsWith(TABLE)));
    }
}
