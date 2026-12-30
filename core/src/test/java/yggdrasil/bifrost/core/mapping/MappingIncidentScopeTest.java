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

/** One stream judges the incidents of one piece of equipment: approval and publication refuse a second one. */
class MappingIncidentScopeTest {
    static final String ONE="synthetic-site:line2:station1:nutrunner1",TWO="synthetic-site:line2:station1:nutrunner2",STATION="synthetic-site:line2:station1";
    static final Clock CLOCK=Clock.fixed(Instant.parse("2026-12-30T00:00:00Z"),ZoneOffset.UTC);
    @TempDir Path tmp;
    Path registry,proposerKey,approverKey;
    MappingRegistry service;
    int count;
    @BeforeEach void setup() throws Exception {
        registry=tmp.resolve("registry");Files.createDirectories(registry.resolve("identity"));
        var a=Ed25519Keys.generate();var b=Ed25519Keys.generate();proposerKey=tmp.resolve("proposer.key");approverKey=tmp.resolve("approver.key");
        Files.writeString(proposerKey,Ed25519Keys.privateKeyB64(a.getPrivate()));Files.writeString(approverKey,Ed25519Keys.privateKeyB64(b.getPrivate()));
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"),JSON.writeValueAsString(new AuthorizedKey("proposer",Ed25519Keys.publicKeyB64(a.getPublic())))+"\n"+JSON.writeValueAsString(new AuthorizedKey("approver",Ed25519Keys.publicKeyB64(b.getPublic())))+"\n");
        ObjectNode policy=object().put("version","1.0.0").put("default","deny");ArrayNode rules=policy.putArray("rules");
        for(String stream:List.of("zone-a","zone-b"))for(String action:List.of("publish","approve"))rules.add(object().put("id",action+"-"+stream)
            .put("principal",action.equals("publish")?"proposer":"approver").put("action",action).put("target","mapping-publication").put("kind","mapping-release").put("ref",stream));
        Files.write(registry.resolve("identity/activation-policy.json"),bytes(policy));
        service=new MappingRegistry(registry,CLOCK,()->{});
    }
    /** The attribution-impact bundle on a stream of its own, on top of that stream's head, judging the given equipment. */
    Path bundle(MappingRegistry on,Path root,String stream,String... scope) throws Exception {
        Path bundle=tmp.resolve("bundle-"+ ++count);MappingBroadcastTest.copy(Path.of(getClass().getResource("/mapping-fixtures/attribution-impact").toURI()),bundle);
        change(bundle,"rules/impact-line2.json",r->{ArrayNode s=r.putArray("incidentScope");for(String e:scope)s.add(e);});
        Path head=root.resolve("mappings/heads/"+stream+".json");JsonNode base=Files.exists(head)?read(head):JSON.nullNode();
        ObjectNode p=(ObjectNode)read(bundle.resolve("proposal.json"));p.set("baseRelease",base);Files.write(bundle.resolve("proposal.json"),bytes(p));
        ObjectNode s=(ObjectNode)read(bundle.resolve("submission.json"));s.put("streamId",stream).put("proposalSha256",sha(bundle.resolve("proposal.json")));s.set("baseRelease",base);Files.write(bundle.resolve("submission.json"),bytes(s));
        var c=new MappingBundle().validate(bundle);assertTrue(c.accepted(),c.report().toString());return bundle;
    }
    static void change(Path bundle,String path,Consumer<ObjectNode> mutation) throws Exception {
        Path file=bundle.resolve(path);ObjectNode d=(ObjectNode)read(file);mutation.accept(d);Files.write(file,bytes(d));
        ObjectNode proposal=(ObjectNode)read(bundle.resolve("proposal.json"));
        for(JsonNode e:proposal.path("files"))if(text(e,"path").equals(path))((ObjectNode)e).put("sha256",sha(file));
        Files.write(bundle.resolve("proposal.json"),bytes(proposal));
    }
    void approve(MappingRegistry on,Path bundle,String id) throws Exception {on.approve(bundle,id,"proposer",proposerKey,"approver",approverKey);}
    void release(String stream,String version,String... scope) throws Exception {
        Path b=bundle(service,registry,stream,scope);String id="approval-"+count;approve(service,b,id);service.publish(b,stream+"-rules",version,id);
    }
    void taken(String equipment,String by,org.junit.jupiter.api.function.Executable call){
        assertEquals("mapping.incident-scope-taken:"+equipment+" is judged by stream "+by,assertThrows(Exception.class,call).getMessage());
    }
    @Test void streamsWithDifferentEquipmentArePublished() throws Exception {
        release("zone-a","1.0.0",ONE);release("zone-b","1.0.0",TWO);assertEquals(2,service.catalog().path("releases").size());
    }
    @Test void approvalRefusesEquipmentAnotherStreamJudges() throws Exception {
        release("zone-a","1.0.0",ONE);Path b=bundle(service,registry,"zone-b",TWO,ONE);
        taken(ONE,"zone-a",()->approve(service,b,"late"));assertFalse(Files.exists(registry.resolve("mappings/approvals/late.json")));
    }
    @Test void publicationRefusesWhatWasTakenAfterTheApproval() throws Exception {
        Path b=bundle(service,registry,"zone-b",ONE);approve(service,b,"early");release("zone-a","1.0.0",ONE);
        taken(ONE,"zone-a",()->service.publish(b,"zone-b-rules","1.0.0","early"));
        assertFalse(Files.exists(registry.resolve("mappings/heads/zone-b.json")));assertFalse(Files.exists(registry.resolve("mappings/releases/zone-b-rules/1.0.0")));
    }
    @Test void aStreamRepublishesItsOwnEquipment() throws Exception {release("zone-a","1.0.0",ONE);release("zone-a","1.0.1",ONE,TWO);}
    @Test void equipmentMovesOnceItsStreamHasGivenItUp() throws Exception {
        release("zone-a","1.0.0",ONE,TWO);Path early=bundle(service,registry,"zone-b",TWO);taken(TWO,"zone-a",()->approve(service,early,"early"));
        release("zone-a","1.0.1",ONE);release("zone-b","1.0.0",TWO);
        Path back=bundle(service,registry,"zone-a",ONE,TWO);taken(TWO,"zone-b",()->approve(service,back,"back"));
    }
    /** An incident names one path and is judged by the rule that lists that path, so a station and a tool below it are two scopes. */
    @Test void aStationAndItsToolAreSeparateScopes() throws Exception {release("zone-a","1.0.0",STATION);release("zone-b","1.0.0",ONE);}
    /** Two registries published apart and put together stand for one that was published before this check existed. */
    @Test void aRegistryThatAlreadyOverlapsIsReadAndCorrected() throws Exception {
        release("zone-a","1.0.0",ONE);
        Path apart=tmp.resolve("apart");MappingBroadcastTest.copy(registry.resolve("identity"),apart.resolve("identity"));var other=new MappingRegistry(apart,CLOCK,()->{});
        Path b=bundle(other,apart,"zone-b",ONE);approve(other,b,"apart");other.publish(b,"zone-b-rules","1.0.0","apart");
        MappingBroadcastTest.copy(apart.resolve("mappings/releases/zone-b-rules"),registry.resolve("mappings/releases/zone-b-rules"));
        Files.copy(apart.resolve("mappings/heads/zone-b.json"),registry.resolve("mappings/heads/zone-b.json"));
        assertTrue(service.catalog().path("compatible").asBoolean());assertEquals("zone-b",text(service.status("zone-b"),"streamId"));
        release("zone-b","1.0.1",ONE);release("zone-b","1.0.2",TWO);
        Path back=bundle(service,registry,"zone-b",ONE);taken(ONE,"zone-a",()->approve(service,back,"back"));
    }
    @Test void recoveryFinishesAnInterruptedPublicationBeforeAnotherStreamAsks() throws Exception {
        Path a=bundle(service,registry,"zone-a",ONE);approve(service,a,"a");service.faults(p->{if(p.equals("release-moved"))throw new IllegalStateException("fault");});
        assertThrows(Exception.class,()->service.publish(a,"zone-a-rules","1.0.0","a"));service.faults(p->{});
        Path b=bundle(service,registry,"zone-b",ONE);assertEquals("mapping.recovery-required",assertThrows(Exception.class,()->approve(service,b,"b")).getMessage());
        service.recover();taken(ONE,"zone-a",()->approve(service,b,"b"));
    }
}
