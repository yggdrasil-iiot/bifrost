package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.function.Consumer;
import yggdrasil.bifrost.core.identity.AuthorizedKey;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

/** 2.34: what the state values of a machine mean, as one of the four states of OPC 40001-1. Nutrunner 1 reports a number for its state. */
class MappingStatesTest {
    static final String VERSION="2.34.0",MODEL="semantics/tool-stamped.json",MAPPING="mappings/nutrunner1.json",SOURCE="sources/nutrunner1-state.json",TARGET="targets/nutrunner1.json";
    @TempDir Path tmp;
    Path bundle;
    @BeforeEach void setup() throws Exception {
        bundle=tmp.resolve("bundle");MappingBroadcastTest.copy(Path.of(getClass().getResource("/mapping-fixtures/attribution-plc-stamped").toURI()),bundle);
        ObjectNode source=(ObjectNode)read(bundle.resolve("sources/nutrunner1-running.json"));
        source.put("id","nutrunner1-state").put("rawAddressText","nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1.State");
        ((ObjectNode)source.path("access")).put("identifier","Line2/Station1/Nutrunner1.State");((ObjectNode)source.path("rawRepresentation")).put("valueType","Int32");
        WorkOrderLinkBundle.list(bundle,SOURCE,source);
        change("proposal.json",p->p.put("schemaVersion",VERSION));
        change(MODEL,d->{
            d.put("schemaVersion",VERSION);ObjectNode m=((ArrayNode)d.path("members")).addObject().put("memberId","state").put("name","State").put("semanticId","urn:bifrost:sem:Tool/State").put("description","State of the tool as its controller names it").put("valueType","String");
            m.putObject("unit").put("status","not-applicable");m.put("role","status");m.putNull("range");
            entry(entry(entry(m.putObject("states").put("standard","OPC 40001-1 MachineryItemState").putArray("entries"),"RUN_A","Executing"),"IDLE","NotExecuting"),"FAULT","OutOfService");
        });
        change(MAPPING,d->{
            ObjectNode m=((ArrayNode)d.path("mappings")).get(1).deepCopy();m.put("mappingId","nutrunner1-state");
            ((ObjectNode)m.path("valueRef").path("sourceRef")).put("id","nutrunner1-state");((ObjectNode)m.path("memberPath").get(0)).put("memberId","state");
            ObjectNode map=m.putArray("transform").addObject().put("op","enum-map");map.putArray("entries");map.put("onUnknown","bad-quality");
            raw(map,"558","RUN_A");raw(map,"110","IDLE");raw(map,"574","FAULT");((ArrayNode)d.path("mappings")).add(m);
        });
    }
    static ArrayNode entry(ArrayNode to,String value,String state){to.addObject().put("value",value).put("state",state);return to;}
    static void raw(JsonNode map,String raw,String value){((ArrayNode)map.path("entries")).addObject().put("raw",raw).put("value",value);}
    void change(String path,Consumer<ObjectNode> mutation) throws Exception {
        ObjectNode d=(ObjectNode)read(bundle.resolve(path));mutation.accept(d);Files.write(bundle.resolve(path),bytes(d));EndpointBundle.repin(bundle);
    }
    static ObjectNode member(JsonNode model){return (ObjectNode)model.path("members").get(model.path("members").size()-1);}
    static ArrayNode entries(JsonNode model){return (ArrayNode)member(model).path("states").path("entries");}
    static ObjectNode mapping(JsonNode set){return (ObjectNode)set.path("mappings").get(set.path("mappings").size()-1);}
    List<String> codes(){return new MappingBundle().validate(bundle).report().path("findings").findValuesAsText("ruleCode");}

    @Test void acceptsAStateWhoseEveryValueHasAMeaning(){assertEquals(List.of(),codes());}
    @Test void aMeaningThatNoMappingUsesIsNoFault() throws Exception {change(MODEL,d->entry(entries(d),"BREAK","NotAvailable"));assertEquals(List.of(),codes());}
    @Test void aValueWithoutAMeaningIsRefused() throws Exception {
        change(MAPPING,d->raw(mapping(d).path("transform").get(0),"559","RUN_B"));assertEquals(List.of("state.value-undeclared"),codes());
    }
    @Test void aValueAsTheControllerSendsItMayBeAnything() throws Exception {
        change(SOURCE,d->{d.put("schemaVersion","2.27.0");((ObjectNode)d.path("rawRepresentation")).put("valueType","String");});
        change(MAPPING,d->mapping(d).putArray("transform"));assertEquals(List.of("state.values-open"),codes());
    }
    @Test void oneValueHasOneMeaning() throws Exception {change(MODEL,d->entry(entries(d),"RUN_A","NotExecuting"));assertEquals(List.of("state.value-duplicate"),codes());}
    @Test void onlyAStatusHasStates() throws Exception {change(MODEL,d->member(d).put("role","measurement"));assertEquals(List.of("state.member"),codes());}
    /** OPC 40001-1 has four states. Blocked and starved are not among them: a machine cannot know that by itself. */
    @Test void aStateOutsideTheStandardIsRefused() throws Exception {
        change(MODEL,d->((ObjectNode)entries(d).get(1)).put("state","Blocked"));assertEquals(List.of("mapping.schema:2.34.0/semantic-definition"),codes());
    }
    @Test void anOlderDefinitionCannotSayIt() throws Exception {change(MODEL,d->d.put("schemaVersion","2.33.0"));assertEquals(List.of("mapping.schema:2.33.0/semantic-definition"),codes());}
    @Test void aDefinitionOf234TravelsOnlyInA234Proposal() throws Exception {change("proposal.json",p->p.put("schemaVersion","2.33.0"));assertEquals(List.of("state.envelope"),codes());}
    @Test void statesStayOptional() throws Exception {change(MODEL,d->member(d).remove("states"));assertEquals(List.of(),codes());}

    @Test void aMeaningChangesOnlyWithTheVersionOfItsDefinition() throws Exception {
        Path registry=tmp.resolve("registry");Files.createDirectories(registry.resolve("identity"));
        Path proposer=MappingAttestationTest.resource("proposer.key"),approver=MappingAttestationTest.resource("approver.key");
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"),JSON.writeValueAsString(new AuthorizedKey("proposer",Files.readString(MappingAttestationTest.resource("proposer.pub"))))+"\n"+JSON.writeValueAsString(new AuthorizedKey("approver",Files.readString(MappingAttestationTest.resource("approver.pub"))))+"\n");
        String rule="{\"id\":\"%s\",\"principal\":\"%s\",\"action\":\"%s\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line2\"}";
        Files.writeString(registry.resolve("identity/activation-policy.json"),"{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":["+rule.formatted("p","proposer","publish")+","+rule.formatted("a","approver","approve")+"]}");
        MappingRegistry service=new MappingRegistry(registry,Clock.fixed(Instant.parse("2026-12-31T00:00:00Z"),ZoneOffset.UTC),()->{});
        service.approve(bundle,"first","proposer",proposer,"approver",approver);service.publish(bundle,"release","1.0.0","first");

        JsonNode head=service.status("line2").get("head");change("proposal.json",p->p.set("baseRelease",head));change("submission.json",s->s.put("id","second").set("baseRelease",head));
        change(MODEL,d->((ObjectNode)entries(d).get(0)).put("state","NotExecuting"));
        assertEquals("mapping.state-meaning-changed:tool-stamped-model@1.0.0",assertThrows(IllegalArgumentException.class,()->service.approve(bundle,"second","proposer",proposer,"approver",approver)).getMessage());

        change(MODEL,d->d.put("version","1.1.0"));change(TARGET,d->((ObjectNode)d.path("semanticDefinitionRef")).put("version","1.1.0"));
        change("proposal.json",p->{for(JsonNode e:p.path("files"))if(text(e,"path").equals(MODEL))((ObjectNode)e).put("version","1.1.0");});
        assertEquals(List.of(),codes());
        service.approve(bundle,"second","proposer",proposer,"approver",approver);assertEquals("1.1.0",text(service.publish(bundle,"release","1.1.0","second"),"version"));
    }
}
