package yggdrasil.bifrost.sim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.stack.core.AttributeId;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.StatusCodes;
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.enumerated.TimestampsToReturn;
import org.junit.jupiter.api.Test;

/** Identification of OPC 40001-1 clause 8: which component the count of a tool belongs to. */
class IdentificationTest {

    private static final String FIRST = "Line2/Station1/Nutrunner1";
    private static final String SECOND = "Line2/Station1/Nutrunner2";
    private static final String ROBOT = "Body/WeldCell/Robot1";

    @Test
    void itHasTheNamesAndTypesOfTheSpecificationAndNobodyCanWriteIt() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                var devices = client.getNamespaceTable().getIndex("http://opcfoundation.org/UA/DI/");
                assertEquals(new QualifiedName(devices, "Identification"),
                        Line2NodeTest.attr(client, NodeId.parse("ns=2;s=" + FIRST + "/Identification"), AttributeId.BrowseName));
                for (String name : List.of("Manufacturer", "Model", "SerialNumber", "ProductInstanceUri")) {
                    NodeId node = node(FIRST, name);
                    boolean text = name.startsWith("M");
                    assertEquals(new QualifiedName(devices, name), Line2NodeTest.attr(client, node, AttributeId.BrowseName));
                    assertEquals(text ? NodeIds.LocalizedText : NodeIds.String, Line2NodeTest.attr(client, node, AttributeId.DataType), name);
                    assertEquals(NodeIds.PropertyType, Line2NodeTest.typeDefinition(client, node));
                    Object other = text ? LocalizedText.english("other") : "other";
                    assertTrue(client.writeValues(List.of(node), List.of(new DataValue(new Variant(other)))).get(0).isBad(), name);
                    assertNotEquals(other, read(client, FIRST, name).getValue().getValue());
                }
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void aToolWhoseMakerGivesNoUriHasNoSuchNode() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                for (String name : List.of("Manufacturer", "SerialNumber")) {
                    assertTrue(read(client, SECOND, name).getStatusCode().isGood(), name);
                }
                for (String name : List.of("Model", "ProductInstanceUri")) {
                    assertEquals(StatusCodes.Bad_NodeIdUnknown, read(client, SECOND, name).getStatusCode().getValue(), name);
                }
            } finally {
                client.disconnect();
            }
        }
    }

    /** The count starts at 0 again, so a tool that kept its name would be a component whose count went back. */
    @Test
    void everyToolOfEveryStartIsAnotherComponentAndStaysOneWhileItRuns() throws Exception {
        List<Object> seen = new ArrayList<>();
        System.setProperty("bifrost.sim.weldRobots", "1");
        try {
            for (int start = 0; start < 2; start++) {
                try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
                    OpcUaClient client = SimStatusControlTest.connect();
                    try {
                        List<Object> now = plates(client);
                        sim.scanNow();
                        assertEquals(now, plates(client));
                        seen.addAll(now);
                    } finally {
                        client.disconnect();
                    }
                }
            }
        } finally {
            System.clearProperty("bifrost.sim.weldRobots");
        }
        assertEquals(10, seen.size());
        assertEquals(10, new HashSet<>(seen).size(), () -> "one of them came twice: " + seen);
    }

    private static List<Object> plates(OpcUaClient client) throws Exception {
        List<Object> found = new ArrayList<>();
        for (String tool : List.of(FIRST, SECOND, ROBOT)) {
            found.add(read(client, tool, "SerialNumber").getValue().getValue());
        }
        for (String tool : List.of(FIRST, ROBOT)) {
            found.add(read(client, tool, "ProductInstanceUri").getValue().getValue());
        }
        return found;
    }

    private static NodeId node(String tool, String name) {
        return NodeId.parse("ns=2;s=" + tool + "/Identification." + name);
    }

    private static DataValue read(OpcUaClient client, String tool, String name) throws Exception {
        return client.readValues(0.0, TimestampsToReturn.Both, List.of(node(tool, name))).get(0);
    }
}
