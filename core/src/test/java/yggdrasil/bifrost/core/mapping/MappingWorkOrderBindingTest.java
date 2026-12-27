package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

/** 2.31 command binding: a Method that may be called only for a work order, checked at publish. */
class MappingWorkOrderBindingTest {
    static final String LINK=WorkOrderLinkBundle.LINK,SCHEMA="mapping.schema:2.31.0/command-binding";
    @TempDir Path tmp;
    Path bundle;
    @BeforeEach void setup() throws Exception {bundle=tmp.resolve("bundle");WorkOrderLinkBundle.create(bundle);}
    List<String> codes(){return new MappingBundle().validate(bundle).report().path("findings").findValuesAsText("ruleCode");}
    void change(String path,Consumer<ObjectNode> mutation) throws Exception {
        ObjectNode d=(ObjectNode)read(bundle.resolve(path));mutation.accept(d);Files.write(bundle.resolve(path),bytes(d));EndpointBundle.repin(bundle);
    }
    void refused(String code,Consumer<ObjectNode> mutation) throws Exception {change(LINK,mutation);assertEquals(List.of(code),codes());}
    static ObjectNode at(ObjectNode d,String field){return (ObjectNode)d.path(field);}
    static void mapping(ObjectNode set,String id,Consumer<ObjectNode> mutation){for(var m:set.path("mappings"))if(text(m,"mappingId").equals(id))mutation.accept((ObjectNode)m);}

    @Test void acceptsTheLink(){assertEquals(List.of(),codes());}

    // What the link must say.
    @Test void aLinkCannotLeaveOutWhatItRequires() throws Exception {
        byte[] whole=Files.readAllBytes(bundle.resolve(LINK));
        for(String field:List.of("workOrder","visit","maxValiditySeconds","endpointRef")){
            Files.write(bundle.resolve(LINK),whole);change(LINK,d->d.remove(field));assertEquals(List.of(SCHEMA),codes(),field);
        }
    }
    @Test void onlyTheStandardCallFormExists() throws Exception {refused(SCHEMA,d->at(d,"method").put("callForm","select-program"));}
    @Test void theCallFormReplacesTheInputList() throws Exception {refused(SCHEMA,d->at(d,"method").putArray("inputs"));}
    @Test void aProposalLivesAtLeastASecond() throws Exception {refused(SCHEMA,d->d.put("maxValiditySeconds",0));}
    @Test void aLinkCannotAllowMoreThanAnyProposalMay() throws Exception {refused(SCHEMA,d->d.put("maxValiditySeconds",901));}

    // What it names must be there, and be this equipment's.
    @Test void theEquipmentIsANodeOfTheHierarchy() throws Exception {refused("command-binding.unresolved",d->at(d,"equipmentRef").put("equipmentInstanceId","nutrunner9"));}
    @Test void theHierarchyResolvesByVersion() throws Exception {refused("command-binding.unresolved",d->at(d,"equipmentRef").put("version","9.0.0"));}
    @Test void theMappingSetResolves() throws Exception {refused("command-binding.unresolved",d->at(at(d,"visit"),"mappingSetRef").put("version","9.0.0"));}
    @Test void everyVisitMappingResolves() throws Exception {refused("command-binding.unresolved",d->at(d,"visit").put("presentMappingId","nutrunner1-absent"));}
    /** Another tool's or the station's visit would let the command follow a unit this tool does not have. */
    @Test void theVisitIsReadFromTheSameEquipment() throws Exception {
        refused("command-binding.visit",d->{at(at(d,"visit"),"mappingSetRef").put("id","station1-mapping");at(d,"visit").put("unitMappingId","station1-unit").put("visitMappingId","station1-visit").put("presentMappingId","station1-present");});
    }
    @Test void theThreeNodesAreDifferent() throws Exception {refused("command-binding.visit",d->at(d,"visit").put("visitMappingId","nutrunner1-unit"));}
    @Test void theUnitIsAString() throws Exception {refused("command-binding.visit",d->at(d,"visit").put("unitMappingId","nutrunner1-torque"));}
    @Test void presenceIsABoolean() throws Exception {refused("command-binding.visit",d->at(d,"visit").put("presentMappingId","nutrunner1-unit").put("unitMappingId","nutrunner1-present"));}
    @Test void theCertificateIsCheckedAsBefore() throws Exception {
        refused("command-binding.endpoint",d->((ObjectNode)d.at("/endpointRef/certificates/0")).put("thumbprintSha1","0".repeat(40)));
    }

    // No way around the work order.
    @Test void theSameLinkTwiceIsADuplicate() throws Exception {
        WorkOrderLinkBundle.list(bundle,"command-bindings/second.json",((ObjectNode)read(bundle.resolve(LINK))).put("id","second"));EndpointBundle.repin(bundle);
        assertEquals(List.of("command-binding.duplicate"),codes());
    }
    @Test void anotherDeviceCannotNameTheMethodEither() throws Exception {
        // nutrunner2 has no visit members of its own here, so give it nutrunner1's mappings under its own set and link
        ObjectNode set=(ObjectNode)read(bundle.resolve("mappings/nutrunner1.json"));
        ObjectNode link=(ObjectNode)read(bundle.resolve(LINK));link.put("id","second");at(link,"equipmentRef").put("equipmentInstanceId","nutrunner2");
        at(at(link,"visit"),"mappingSetRef").put("id","second-mapping");
        List<com.fasterxml.jackson.databind.JsonNode> docs=new ArrayList<>();
        try(var files=Files.walk(bundle)){for(Path f:files.filter(x->x.toString().endsWith(".json")).toList()){var d=read(f);if(d.has("kind"))docs.add(d);}}
        docs.add(link);docs.add(set.put("id","second-mapping").put("equipmentInstanceId","nutrunner2"));
        CommandBindings.Reader reader=p->Files.readAllBytes(bundle.resolve(p));
        assertEquals("command-binding.duplicate",assertThrows(IllegalArgumentException.class,()->CommandBindings.validate(docs,reader)).getMessage());
        at(link,"method").put("methodNodeId","nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner2/JoiningProcessManagement.SelectJoiningProcess");
        assertDoesNotThrow(()->CommandBindings.validate(docs,reader));
    }
    @Test void anOlderLinkCannotNameTheMethod() throws Exception {
        Path old=tmp.resolve("old");MappingBroadcastTest.copy(Path.of(getClass().getResource("/mapping-fixtures/vor-read").toURI()),old);
        List<com.fasterxml.jackson.databind.JsonNode> docs=new ArrayList<>();
        for(Path root:List.of(old,bundle))try(var files=Files.walk(root)){for(Path f:files.filter(x->x.toString().endsWith(".json")).toList()){var d=read(f);if(d.has("kind"))docs.add(d);}}
        CommandBindings.Reader reader=p->Files.readAllBytes(Files.exists(old.resolve(p))?old.resolve(p):bundle.resolve(p));
        assertDoesNotThrow(()->CommandBindings.validate(docs,reader));
        for(var d:docs)if(text(d,"id").equals("mixer1-set-temperature"))at((ObjectNode)d,"method").put("methodNodeId",WorkOrderLinkBundle.METHOD);
        assertEquals("command-binding.duplicate",assertThrows(IllegalArgumentException.class,()->CommandBindings.validate(docs,reader)).getMessage());
    }

    // 2.32: what the Method changes.
    void declare(String... mappingIds) throws Exception {
        change("proposal.json",p->p.put("schemaVersion","2.32.0"));
        change(LINK,d->{
            ObjectNode effects=d.put("schemaVersion","2.32.0").putObject("effects");
            effects.putObject("mappingSetRef").put("id","nutrunner1-mapping").put("version","1.0.0");
            ArrayNode ids=effects.putArray("mappingIds");for(String id:mappingIds)ids.add(id);
        });
    }
    @Test void aLinkMaySayWhatItsMethodChanges() throws Exception {declare("nutrunner1-running");assertEquals(List.of(),codes());}
    @Test void anEffectResolves() throws Exception {declare("nutrunner1-absent");assertEquals(List.of("command-binding.unresolved"),codes());}
    /** The torque is cast for its consumers; the edge records the node, so the cast does not matter. */
    @Test void anEffectMayHaveATransform() throws Exception {declare("nutrunner1-torque");assertEquals(List.of(),codes());}
    /** The visit decides whether the command may run; a Method that changed it would decide for itself. */
    @Test void theVisitIsNotAnEffect() throws Exception {declare("nutrunner1-visit");assertEquals(List.of("command-binding.effects"),codes());}
    @Test void anEffectBelongsToTheSameEquipment() throws Exception {
        declare("station1-running");change(LINK,d->at(at(d,"effects"),"mappingSetRef").put("id","station1-mapping"));
        assertEquals(List.of("command-binding.effects"),codes());
    }
    @Test void a232LinkNamesAtLeastOneEffect() throws Exception {
        declare();assertEquals(List.of("mapping.schema:2.32.0/command-binding"),codes());
        change(LINK,d->d.remove("effects"));assertEquals(List.of("mapping.schema:2.32.0/command-binding"),codes());
    }
    @Test void a231ProposalCannotCarryA232Link() throws Exception {
        declare("nutrunner1-running");change("proposal.json",p->p.put("schemaVersion","2.31.0"));assertEquals(List.of("command-binding.envelope"),codes());
    }
    @Test void a231LinkRidesInA232Proposal() throws Exception {
        change("proposal.json",p->p.put("schemaVersion","2.32.0"));assertEquals(List.of(),codes());
    }

    // Envelopes.
    @Test void anOlderProposalCannotCarryTheLink() throws Exception {
        change("proposal.json",p->p.put("schemaVersion","2.30.0"));assertEquals(List.of("command-binding.envelope"),codes());
    }
    @Test void olderDocumentsRideInA231Proposal() throws Exception {
        for(String fixture:List.of("scene-binding","vor-read","broadcast","mixed-objects")){
            bundle=tmp.resolve(fixture);MappingBroadcastTest.copy(Path.of(getClass().getResource("/mapping-fixtures/"+fixture).toURI()),bundle);
            change("proposal.json",p->p.put("schemaVersion","2.31.0"));assertEquals(List.of(),codes(),fixture);
        }
        bundle=tmp.resolve("evidence229");Evidence229Bundle.create(bundle,"g23-temp");change("proposal.json",p->p.put("schemaVersion","2.31.0"));
        assertEquals(List.of("interpretation.envelope"),codes());
    }
}
