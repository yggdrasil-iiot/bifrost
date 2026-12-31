package yggdrasil.bifrost.sim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static yggdrasil.bifrost.sim.Line2ControlTest.valueControl;

import java.util.List;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.stack.core.AttributeId;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;
import org.junit.jupiter.api.Test;

/** MachineryItemState of OPC 40001-1 clause 12.2: Executing (3) while a tool runs, NotExecuting (2) while it stands still. */
class MachineryItemStateTest {

    private static final String TOOL = "Line2/Station1/Nutrunner1";
    private static final String OTHER = "Line2/Station1/Nutrunner2";

    @Test
    void theStateFollowsTheToolAndCarriesTheTimeOfItsSnapshot() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                assertState(sim, TOOL, 2, "NotExecuting");
                for (boolean running : new boolean[] {true, false}) {
                    assertTrue(Line2ControlTest.write(client, valueControl(TOOL + ".Running"), new Variant(running)).isGood());
                    sim.scanNow();
                    assertState(sim, TOOL, running ? 3 : 2, running ? "Executing" : "NotExecuting");
                    assertState(sim, OTHER, 2, "NotExecuting");
                }
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void itHasTheNamesOfTheSpecificationAndNobodyCanWriteIt() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                var machinery = client.getNamespaceTable().getIndex("http://opcfoundation.org/UA/Machinery/");
                assertEquals(new QualifiedName(machinery, "MachineryItemState"),
                        Line2NodeTest.attr(client, NodeId.parse("ns=2;s=" + TOOL + "/MachineryItemState"), AttributeId.BrowseName));
                NodeId number = NodeId.parse("ns=2;s=" + state(TOOL) + ".Number");
                assertEquals(new QualifiedName(0, "Number"), Line2NodeTest.attr(client, number, AttributeId.BrowseName));
                assertEquals(NodeIds.UInt32, Line2NodeTest.attr(client, number, AttributeId.DataType));
                assertTrue(client.writeValues(List.of(number), List.of(new DataValue(new Variant(Unsigned.uint(0))))).get(0).isBad());
                assertState(sim, TOOL, 2, "NotExecuting");
            } finally {
                client.disconnect();
            }
        }
    }

    private static void assertState(EmbeddedMiloSim sim, String tool, int number, String name) throws Exception {
        DataValue current = Line2NodeTest.storedValue(sim, state(tool)), code = Line2NodeTest.storedValue(sim, state(tool) + ".Number");
        assertEquals(number, ((Number) code.getValue().getValue()).intValue());
        assertEquals(name, ((LocalizedText) current.getValue().getValue()).text());
        var snapshot = Line2NodeTest.storedValue(sim, tool + ".Running").getSourceTime();
        assertEquals(snapshot, current.getSourceTime());
        assertEquals(snapshot, code.getSourceTime());
    }

    private static String state(String tool) {
        return tool + "/MachineryItemState.CurrentState";
    }
}
