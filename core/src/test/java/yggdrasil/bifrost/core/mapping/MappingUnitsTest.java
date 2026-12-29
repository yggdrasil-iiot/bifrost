package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

/** 2.33: the units of a resistance weld controller, kA, ms and kN. The torque of nutrunner 1 stands in for its signals. */
class MappingUnitsTest {
    static final String VERSION="2.33.0";
    @TempDir Path tmp;
    Path bundle;
    String source;
    @BeforeEach void setup() throws Exception {
        bundle=tmp.resolve("bundle");WorkOrderLinkBundle.create(bundle);
        source=file(d->text(d,"kind").equals("source-definition")&&text(d,"id").equals("nutrunner1-torque"));
    }
    String file(java.util.function.Predicate<JsonNode> wanted) throws Exception {
        for(JsonNode e:read(bundle.resolve("proposal.json")).path("files"))if(wanted.test(read(bundle.resolve(text(e,"path")))))return text(e,"path");
        throw new AssertionError("no such document");
    }
    List<String> codes(){return new MappingBundle().validate(bundle).report().path("findings").findValuesAsText("ruleCode");}
    void change(String path,Consumer<ObjectNode> mutation) throws Exception {
        ObjectNode d=(ObjectNode)read(bundle.resolve(path));mutation.accept(d);Files.write(bundle.resolve(path),bytes(d));EndpointBundle.repin(bundle);
    }
    static void torque(JsonNode list,String key,String value,Consumer<ObjectNode> mutation){for(JsonNode n:list)if(text(n,key).equals(value))mutation.accept((ObjectNode)n);}
    static ObjectNode unit(String code){return object().put("status","known").put("code",code);}
    /** Every model and machine of the bundle: a meaning has one unit wherever it is used. */
    void use(String code,String version) throws Exception {
        change("proposal.json",p->p.put("schemaVersion",VERSION));
        for(JsonNode e:read(bundle.resolve("proposal.json")).path("files"))switch(text(e,"kind")){
            case "semantic-definition" -> {if(has(e,"members","memberId","torque"))change(text(e,"path"),d->{d.put("schemaVersion",version);torque(d.path("members"),"memberId","torque",m->m.set("unit",unit(code)));});}
            case "source-definition" -> {if(text(e,"id").endsWith("-torque"))change(text(e,"path"),d->d.put("schemaVersion",version).set("unit",unit(code)));}
            case "mapping-set" -> {
                String id=text(e,"id").replace("-mapping","-torque");
                if(has(e,"mappings","mappingId",id))change(text(e,"path"),d->{d.put("schemaVersion",version);torque(d.path("mappings"),"mappingId",id,m->m.set("outputUnit",unit(code)));});
            }
            default -> {}
        }
    }
    boolean has(JsonNode entry,String list,String key,String value) throws Exception {
        for(JsonNode n:read(bundle.resolve(text(entry,"path"))).path(list))if(text(n,key).equals(value))return true;return false;
    }

    @ParameterizedTest @ValueSource(strings={"kA","ms","kN","N.m"}) void acceptsTheUnitsOfAWeldController(String code) throws Exception {
        use(code,VERSION);assertEquals(List.of(),codes());
    }
    @Test void aUnitOutsideTheListIsRefused() throws Exception {
        change("proposal.json",p->p.put("schemaVersion",VERSION));change(source,d->d.put("schemaVersion",VERSION).set("unit",unit("A")));
        assertEquals(List.of("mapping.schema:2.33.0/source-definition"),codes());
    }
    @Test void anOlderDefinitionHasNoSuchUnit() throws Exception {
        change(source,d->d.set("unit",unit("kA")));String version=text(read(bundle.resolve(source)),"schemaVersion");
        assertEquals(List.of("mapping.schema:"+version+"/source-definition"),codes());
    }
    @Test void aDefinitionOf233TravelsOnlyInA233Proposal() throws Exception {
        use("kA",VERSION);change("proposal.json",p->p.put("schemaVersion","2.32.0"));assertEquals(List.of("unit.envelope"),codes());
    }
    /** No rule turns one of the new units into another, so a mapping whose source and result differ is refused. */
    @Test void theUnitIsReadAsItIs() throws Exception {
        use("kA",VERSION);change(source,d->d.set("unit",unit("ms")));assertFalse(codes().isEmpty());
    }
    @Test void aModelOf233MayStillHoldStructures() throws Exception {
        use("kN",VERSION);
        ObjectNode deep=object().put("kind","semantic-definition").put("schemaVersion",VERSION).put("id","deep").put("version","1.0.0");
        ArrayNode at=deep.putArray("members");
        for(int i=0;i<9;i++)at=at.addObject().put("memberId","m"+i).put("valueType","Structure").putArray("members");
        assertEquals("structure.depth",assertThrows(IllegalArgumentException.class,()->schema(deep,"semantic-definition")).getMessage());
    }
}
