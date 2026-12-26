package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** The line 2 bundle attribution-plc-stamped raised to proposal 2.31.0, with one command binding that needs a work order:
 *  nutrunner1's SelectJoiningProcess, checked against the unit, visit and presence its controller stamps. */
public final class WorkOrderLinkBundle {
    public static final String LINK = "command-bindings/nutrunner1-select.json";
    public static final String OBJECT = "nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1/JoiningProcessManagement";
    public static final String METHOD = OBJECT + ".SelectJoiningProcess";

    private WorkOrderLinkBundle() {}

    public static void create(Path bundle) throws Exception {
        MappingBroadcastTest.copy(Path.of(WorkOrderLinkBundle.class.getResource("/mapping-fixtures/attribution-plc-stamped").toURI()), bundle);
        byte[] der = EndpointBundle.der("sim");
        Files.write(bundle.resolve("data/server-certificate-sim.der"), der);
        ObjectNode evidence = (ObjectNode) read(Path.of(WorkOrderLinkBundle.class.getResource("/mapping-fixtures/vor-read/evidence/server-certificate-sim.json").toURI()));
        ((ArrayNode) evidence.withArray("scope").removeAll()).add("nutrunner1");
        list(bundle, "evidence/server-certificate-sim.json", evidence);
        ObjectNode link = object().put("kind", "command-binding").put("schemaVersion", "2.31.0").put("id", "nutrunner1-select").put("version", "1.0.0");
        link.putObject("equipmentRef").put("id", "line2-plant").put("version", "1.0.0").put("equipmentInstanceId", "nutrunner1");
        link.putObject("command").put("group", "Bifrost:Line2").put("edge", "joining-edge-cmd");
        link.putObject("method").put("objectNodeId", OBJECT).put("methodNodeId", METHOD).put("callForm", "opc-40450-1-select-joining-process");
        link.putObject("endpointRef").put("applicationUri", EndpointBundle.URI).putArray("certificates").add(EndpointBundle.entry("server-certificate-sim", der));
        link.putObject("workOrder").put("issuer", "urn:sindri:line2");
        ObjectNode visit = link.putObject("visit");
        visit.putObject("mappingSetRef").put("id", "nutrunner1-mapping").put("version", "1.0.0");
        visit.put("unitMappingId", "nutrunner1-unit").put("visitMappingId", "nutrunner1-visit").put("presentMappingId", "nutrunner1-present");
        link.put("maxValiditySeconds", 30);
        link.putArray("evidenceRefs").addObject().put("artifactId", "manual-line2").putObject("locator").put("kind", "text-line").put("line", 3);
        list(bundle, LINK, link);
        ObjectNode p = (ObjectNode) read(bundle.resolve("proposal.json"));
        Files.write(bundle.resolve("proposal.json"), bytes(p.put("schemaVersion", "2.31.0")));
        EndpointBundle.repin(bundle);
    }

    /** Writes a document and lists it in the proposal; the caller re-pins. */
    static void list(Path bundle, String path, JsonNode doc) throws Exception {
        Files.createDirectories(bundle.resolve(path).getParent());
        Files.write(bundle.resolve(path), bytes(doc));
        ObjectNode p = (ObjectNode) read(bundle.resolve("proposal.json"));
        ((ArrayNode) p.path("files")).addObject().put("path", path).put("kind", text(doc, "kind")).put("id", text(doc, "id")).put("version", text(doc, "version")).put("sha256", "");
        Files.write(bundle.resolve("proposal.json"), bytes(p));
    }
}
