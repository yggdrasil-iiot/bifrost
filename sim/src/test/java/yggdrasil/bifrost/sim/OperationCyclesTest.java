package yggdrasil.bifrost.sim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static yggdrasil.bifrost.sim.Line2ControlTest.valueControl;

import java.util.List;
import java.util.Set;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.stack.core.AttributeId;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;
import org.junit.jupiter.api.Test;

/** OperationCycleCounter of OPC 40001-1 clause 14.2: one more each time a tool switches from standing still to running. */
class OperationCyclesTest {

    private static final String TOOL = "Line2/Station1/Nutrunner1";
    private static final String OTHER = "Line2/Station1/Nutrunner2";

    @Test
    void theCountGoesUpWhenTheToolStartsAndAtNoOtherTime() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                assertEquals(0, cycles(sim, TOOL));
                run(client, sim, true);
                assertEquals(1, cycles(sim, TOOL), "no unit stands there and no result is sent, and it counts");
                sim.scanNow();
                assertTrue(Line2ControlTest.write(client, valueControl(TOOL + ".Torque"), new Variant(45.0)).isGood());
                sim.scanNow();
                assertEquals(1, cycles(sim, TOOL), "still the same run");
                run(client, sim, false);
                assertEquals(1, cycles(sim, TOOL));
                run(client, sim, true);
                assertEquals(2, cycles(sim, TOOL));
                assertEquals(0, cycles(sim, OTHER));
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void theCountCarriesTheTimeOfTheSnapshotItBelongsTo() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            for (int scan = 0; scan < 3; scan++) {
                assertEquals(Line2NodeTest.storedValue(sim, TOOL + ".Running").getSourceTime(), Line2NodeTest.storedValue(sim, counter(TOOL)).getSourceTime());
                sim.scanNow();
            }
        }
    }

    @Test
    void itHasTheNamesOfTheSpecificationAndNobodyCanWriteIt() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                NodeId node = NodeId.parse("ns=2;s=" + counter(TOOL));
                var devices = client.getNamespaceTable().getIndex("http://opcfoundation.org/UA/DI/");
                assertEquals(new QualifiedName(devices, "OperationCycleCounter"), Line2NodeTest.attr(client, node, AttributeId.BrowseName));
                assertEquals(new QualifiedName(devices, "OperationCounters"),
                        Line2NodeTest.attr(client, NodeId.parse("ns=2;s=" + TOOL + "/OperationCounters"), AttributeId.BrowseName));
                assertEquals(NodeIds.UInt32, Line2NodeTest.attr(client, node, AttributeId.DataType));
                assertEquals(NodeIds.PropertyType, Line2NodeTest.typeDefinition(client, node));
                assertTrue(client.writeValues(List.of(node), List.of(new DataValue(new Variant(Unsigned.uint(7))))).get(0).isBad());
                assertEquals(Set.of(), Set.copyOf(Line2NodeTest.componentNames(client, NodeId.parse("ns=2;s=" + TOOL + "/OperationCounters"))),
                        "a property, as the specification has it, and no component");
                assertEquals(0, cycles(sim, TOOL));
            } finally {
                client.disconnect();
            }
        }
    }

    private static void run(OpcUaClient client, EmbeddedMiloSim sim, boolean running) throws Exception {
        assertTrue(Line2ControlTest.write(client, valueControl(TOOL + ".Running"), new Variant(running)).isGood());
        sim.scanNow();
    }

    private static String counter(String tool) {
        return tool + "/OperationCounters.OperationCycleCounter";
    }

    private static int cycles(EmbeddedMiloSim sim, String tool) throws Exception {
        return ((Number) Line2NodeTest.storedValue(sim, counter(tool)).getValue().getValue()).intValue();
    }
}
