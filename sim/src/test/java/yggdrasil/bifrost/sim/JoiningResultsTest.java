package yggdrasil.bifrost.sim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.sdk.client.subscriptions.EventFilterBuilder;
import org.eclipse.milo.opcua.sdk.client.subscriptions.OpcUaMonitoredItem;
import org.eclipse.milo.opcua.sdk.client.subscriptions.OpcUaSubscription;
import org.eclipse.milo.opcua.sdk.core.types.DynamicEnumType;
import org.eclipse.milo.opcua.sdk.core.types.DynamicStructType;
import org.eclipse.milo.opcua.stack.core.AttributeId;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.encoding.EncodingContext;
import org.eclipse.milo.opcua.stack.core.types.builtin.DateTime;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExtensionObject;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.UShort;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;
import org.eclipse.milo.opcua.stack.core.types.enumerated.FilterOperator;
import org.eclipse.milo.opcua.stack.core.types.enumerated.TimestampsToReturn;
import org.eclipse.milo.opcua.stack.core.types.structured.ContentFilter;
import org.eclipse.milo.opcua.stack.core.types.structured.ContentFilterElement;
import org.eclipse.milo.opcua.stack.core.types.structured.LiteralOperand;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Tightening and weld results as a client of OPC 40450-1 reads them: it knows the specification's namespaces and
 * the NodeIds 1002, 1007 and 3008, and decodes the rest from the definitions the server publishes. Time
 * and scans are the test's own, so every result is due at a known instant.
 */
class JoiningResultsTest {

    static final String TOOL1 = SelectJoiningProcessMethodTest.TOOL1, TOOL2 = SelectJoiningProcessMethodTest.TOOL2;
    static final long PERIOD_MS = 5_000;

    record Received(NodeId type, NodeId source, DateTime time, Map<String, Object> result) { }

    private final AtomicLong ticks = new AtomicLong();
    private final BlockingQueue<Received> events = new LinkedBlockingQueue<>();
    private EmbeddedMiloSim sim;
    private OpcUaClient client;

    @BeforeEach
    void start() throws Exception {
        System.setProperty(JoiningResults.PERIOD_PROPERTY, Long.toString(PERIOD_MS));
        System.setProperty("bifrost.sim.weldRobots", "4");
        try {
            sim = Line2NodeTest.quietSim().start();
        } finally {
            System.clearProperty(JoiningResults.PERIOD_PROPERTY);
            System.clearProperty("bifrost.sim.weldRobots");
        }
        ticks.set(DateTime.now().getUtcTime() + 10_000_000L);
        sim.namespace().setLine2Clock(ticks::get);
        client = SimStatusControlTest.connect();
        subscribe();
    }

    @AfterEach
    void stop() throws Exception {
        if (client != null) {
            client.disconnect();
        }
        sim.close();
    }

    private void subscribe() throws Exception {
        var table = client.readNamespaceTable();
        UShort ijt = table.getIndex(JoiningTypes.NAMESPACE_URI), res = table.getIndex(JoiningResults.RESULT_URI);
        var context = client.getDynamicEncodingContext();
        OpcUaSubscription s = new OpcUaSubscription(client, 50.0);
        s.create();
        OpcUaMonitoredItem item = OpcUaMonitoredItem.newEventItem(NodeIds.Server, new EventFilterBuilder()
                .select(NodeIds.BaseEventType, new QualifiedName(0, "EventType"))
                .select(NodeIds.BaseEventType, new QualifiedName(0, "SourceNode"))
                .select(NodeIds.BaseEventType, new QualifiedName(0, "Time"))
                .select(new NodeId(res, Unsigned.uint(1002)), new QualifiedName(res, "Result"))
                .where(new ContentFilter(new ContentFilterElement[] {new ContentFilterElement(FilterOperator.OfType,
                        new ExtensionObject[] {ExtensionObject.encode(client.getStaticEncodingContext(),
                                new LiteralOperand(new Variant(new NodeId(ijt, Unsigned.uint(1007)))))})}))
                .build());
        item.setQueueSize(Unsigned.uint(100));
        item.setEventValueListener((i, f) -> events.add(new Received((NodeId) f[0].getValue(), (NodeId) f[1].getValue(),
                (DateTime) f[2].getValue(), plain((ExtensionObject) f[3].getValue(), context))));
        s.addMonitoredItem(item);
        s.synchronizeMonitoredItems();
        assertTrue(item.getCreateResult().orElseThrow().isGood(), item.getCreateResult().toString());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> plain(ExtensionObject x,
            EncodingContext context) {
        return (Map<String, Object>) value(x, context);
    }

    private static Object value(Object o, EncodingContext context) {
        Object v = o instanceof Variant x ? x.getValue() : o;
        v = v instanceof ExtensionObject x ? x.decode(context) : v;
        if (v instanceof DynamicStructType s) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("", s.getTypeName());
            s.getMembers().forEach((k, x) -> m.put(k, value(x, context)));
            return m;
        }
        if (v instanceof DynamicEnumType e) {
            return e.getValue();
        }
        if (v instanceof Object[] a) {
            List<Object> l = new ArrayList<>();
            for (Object x : a) {
                l.add(value(x, context));
            }
            return l;
        }
        return v;
    }

    private void set(String tool, String member, Object v) throws Exception {
        assertTrue(Line2ControlTest.write(client, Line2ControlTest.valueControl(tool + "." + member), new Variant(v)).isGood());
    }

    private void work(String tool, String unit, String visit, double torque) throws Exception {
        set(tool, "UnitId", unit);
        set(tool, "VisitId", visit);
        set(tool, "VisitPresent", true);
        set(tool, "Torque", torque);
        set(tool, "Running", true);
    }

    /** One scan {@code ms} later than the previous one. */
    private void scan(long ms) {
        ticks.addAndGet(ms * 10_000);
        sim.scanNow();
    }

    private Received next() throws Exception {
        Received r = events.poll(10, TimeUnit.SECONDS);
        assertNotNull(r, "no result arrived");
        return r;
    }

    private void nothingMore() throws Exception {
        assertNull(events.poll(400, TimeUnit.MILLISECONDS));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> meta(Received r) {
        return (Map<String, Object>) r.result().get("ResultMetaData");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> values(Received r) {
        var content = (Map<String, Object>) ((List<?>) r.result().get("ResultContent")).get(0);
        assertEquals("JoiningResultDataType", content.get(""));
        return (List<Map<String, Object>>) content.get("OverallResultValues");
    }

    private static Map<String, Object> torque(Received r) {
        assertEquals(1, values(r).size());
        return values(r).get(0);
    }

    private static String entity(Received r, int type) {
        List<String> found = new ArrayList<>();
        for (Object x : (List<?>) meta(r).get("AssociatedEntities")) {
            if (((Map<?, ?>) x).get("EntityType").equals((short) type)) {
                found.add((String) ((Map<?, ?>) x).get("EntityId"));
            }
        }
        assertEquals(1, found.size(), "entities of type " + type);
        return found.get(0);
    }

    @Test
    void aFinishedTighteningIsReadFromTheSpecificationsTypesAlone() throws Exception {
        work(TOOL1, "UNIT0000000000001", "V1", 24.5);
        scan(500);
        nothingMore();
        scan(PERIOD_MS);
        Received r = next();
        assertEquals("ResultDataType", r.result().get(""));
        assertEquals("JoiningResultMetaDataType", meta(r).get(""));
        assertEquals(NodeId.parse(Line2NodeTest.NS + TOOL1), r.source());
        assertEquals(1L, ((Number) meta(r).get("SequenceNumber")).longValue());
        assertEquals(Unsigned.ubyte(1), meta(r).get("Classification"));
        assertEquals(false, meta(r).get("IsPartial"));
        assertEquals(1, meta(r).get("ResultEvaluation"));
        assertNull(meta(r).get("IsSimulated"));
        assertEquals("UNIT0000000000001", entity(r, 20));
        assertEquals("J1", entity(r, 23));
        assertEquals("TP-10", entity(r, 27));
        assertEquals("Nutrunner1", entity(r, 4));
        Map<String, Object> t = torque(r);
        assertEquals(24.5, t.get("MeasuredValue"));
        assertEquals(10.0, t.get("LowLimit"));
        assertEquals(45.0, t.get("HighLimit"));
        assertEquals((short) 1, t.get("ValueTag"));
        assertEquals(Unsigned.ubyte(2), t.get("PhysicalQuantity"));
        Map<?, ?> unit = (Map<?, ?>) t.get("EngineeringUnits");
        assertEquals(20053, unit.get("UnitId"));
        assertEquals(JoiningResults.UNITS_URI, unit.get("NamespaceUri"));
        // the time and the torque are those of the snapshot the variables hold
        var member = client.readValue(0, TimestampsToReturn.Source,
                NodeId.parse(Line2NodeTest.NS + TOOL1 + ".Torque"));
        assertEquals(member.getSourceTime(), r.time());
        assertEquals(member.getValue().getValue(), t.get("MeasuredValue"));
        nothingMore();
    }

    @Test
    void resultsFollowTheVisitTheSelectedProgramAndTheLimits() throws Exception {
        work(TOOL1, "UNIT-A", "V1", 45.0);
        scan(500);
        scan(PERIOD_MS);
        SelectJoiningProcessMethodTest.select(client, TOOL1, "", SelectJoiningProcessMethodTest.process(client, "TP-17", null, null));
        set(TOOL1, "Torque", 45.5);
        scan(PERIOD_MS);
        set(TOOL1, "Running", false);
        scan(PERIOD_MS);
        work(TOOL1, "UNIT-B", "V2", 9.9);
        scan(500);
        scan(PERIOD_MS);
        List<Received> all = List.of(next(), next(), next());
        nothingMore();
        assertEquals(List.of("UNIT-A", "UNIT-A", "UNIT-B"), all.stream().map(r -> entity(r, 20)).toList());
        assertEquals(List.of("J1", "J2", "J1"), all.stream().map(r -> entity(r, 23)).toList());
        assertEquals(List.of("TP-10", "TP-17", "TP-17"), all.stream().map(r -> entity(r, 27)).toList());
        assertEquals(List.of(1, 2, 2), all.stream().map(r -> meta(r).get("ResultEvaluation")).toList());
        assertEquals(List.of(1, 2, 2), all.stream().map(r -> torque(r).get("ResultEvaluation")).toList());
        assertEquals(List.of(1L, 2L, 3L), all.stream().map(r -> ((Number) meta(r).get("SequenceNumber")).longValue()).toList());
        Set<Object> ids = new HashSet<>();
        all.forEach(r -> ids.add(meta(r).get("ResultId")));
        assertEquals(3, ids.size());
    }

    @Test
    void aToolWithoutAUnitSendsNothingAndTheTwoToolsShareOneSequence() throws Exception {
        set(TOOL2, "Running", true);
        scan(500);
        scan(PERIOD_MS);
        nothingMore();
        work(TOOL1, "UNIT-A", "V1", 20.0);
        work(TOOL2, "UNIT-A", "V1", 30.0);
        scan(500);
        scan(PERIOD_MS);
        List<Received> both = List.of(next(), next());
        nothingMore();
        assertEquals(Set.of("Nutrunner1 TP-10 20.0", "Nutrunner2 TP-20 30.0"), Set.copyOf(both.stream()
                .map(r -> entity(r, 4) + " " + entity(r, 27) + " " + torque(r).get("MeasuredValue")).toList()));
        assertEquals(List.of(1L, 2L), both.stream().map(r -> ((Number) meta(r).get("SequenceNumber")).longValue()).toList());
    }

    private void weld(String robot, String unit, String visit) throws Exception {
        set(robot, "UnitId", unit);
        set(robot, "VisitId", visit);
        set(robot, "VisitPresent", true);
        set(robot, "Running", true);
    }

    @Test
    void aWeldHasACurrentATimeAndAForceOfItsProgram() throws Exception {
        weld("Body/WeldCell/Robot1", "UNIT-A", "V1");
        scan(500);
        scan(PERIOD_MS);
        SelectJoiningProcessMethodTest.select(client, "Body/WeldCell/Robot1", "",
                SelectJoiningProcessMethodTest.process(client, "BW-20", null, null));
        scan(PERIOD_MS);
        List<Received> two = List.of(next(), next());
        nothingMore();
        assertEquals(List.of("Robot1 UNIT-A J1 BW-10", "Robot1 UNIT-A J2 BW-20"), two.stream()
                .map(r -> entity(r, 4) + " " + entity(r, 20) + " " + entity(r, 23) + " " + entity(r, 27)).toList());
        double[][] targets = {{8.0, 160, 2.6}, {9.5, 220, 3.2}};
        for (int i = 0; i < 2; i++) {
            List<Map<String, Object>> values = values(two.get(i));
            assertEquals(List.of("WeldCurrent 11 4338226", "WeldTime 1 4403766", "ElectrodeForce 8 4338743"), values.stream()
                    .map(v -> v.get("Name") + " " + v.get("PhysicalQuantity") + " " + ((Map<?, ?>) v.get("EngineeringUnits")).get("UnitId")).toList());
            for (int k = 0; k < 3; k++) {
                assertEquals(targets[i][k] * 0.9, (double) values.get(k).get("LowLimit"), 1e-9);
                assertEquals(targets[i][k] * 1.1, (double) values.get(k).get("HighLimit"), 1e-9);
                assertEquals(targets[i][k], (double) values.get(k).get("MeasuredValue"), targets[i][k] * 0.031);
                assertEquals(1, values.get(k).get("ResultEvaluation"));
            }
            assertEquals(1, meta(two.get(i)).get("ResultEvaluation"));
        }
    }

    @Test
    void aRobotThatStandsStillSendsNothingAndTheRobotsShareTheSequenceOfTheNutrunners() throws Exception {
        set("Body/WeldCell/Cell", "Running", true);
        set("Body/WeldCell/Robot2", "UnitId", "UNIT-A");
        set("Body/WeldCell/Robot2", "VisitPresent", true);
        weld("Body/WeldCell/Robot4", "UNIT-A", "V1");
        work(TOOL1, "UNIT-B", "V2", 20.0);
        scan(500);
        scan(PERIOD_MS);
        List<Received> both = List.of(next(), next());
        nothingMore();
        assertEquals(Set.of("Robot4 UNIT-A BW-22", "Nutrunner1 UNIT-B TP-10"),
                Set.copyOf(both.stream().map(r -> entity(r, 4) + " " + entity(r, 20) + " " + entity(r, 27)).toList()));
        assertEquals(List.of(1L, 2L), both.stream().map(r -> ((Number) meta(r).get("SequenceNumber")).longValue()).toList());
    }

    @Test
    void theNumberOfWeldRobotsIsReadExactlyOrRefused() {
        assertEquals(0, EmbeddedMiloSim.SimNamespace.weldRobots(null));
        assertEquals(4, EmbeddedMiloSim.SimNamespace.weldRobots(" 4 "));
        for (String wrong : List.of("", "0", "5", "-1", "four")) {
            assertThrows(IllegalArgumentException.class, () -> EmbeddedMiloSim.SimNamespace.weldRobots(wrong));
        }
    }

    @Test
    void theEventTypeIsASubtypeOfTheSpecificationsAbstractType() throws Exception {
        var table = client.readNamespaceTable();
        NodeId ready = new NodeId(table.getIndex(JoiningTypes.NAMESPACE_URI), Unsigned.uint(1007));
        NodeId own = new NodeId(table.getIndex(JoiningResults.EVENTS_URI), JoiningResults.EVENT_TYPE);
        assertEquals(true, Line2NodeTest.attr(client, ready, AttributeId.IsAbstract));
        assertEquals(false, Line2NodeTest.attr(client, own, AttributeId.IsAbstract));
        assertEquals(2, table.getIndex(EmbeddedMiloSim.NAMESPACE_URI).intValue(), "the simulator's own namespace keeps its index");
        assertEquals(3, table.getIndex(JoiningTypes.NAMESPACE_URI).intValue());
    }

    @Test
    void withoutThePropertyTheServerHasNeitherTheTypesNorTheEvents() throws Exception {
        stop();
        sim = Line2NodeTest.quietSim().start();
        client = SimStatusControlTest.connect();
        var table = client.readNamespaceTable();
        assertNull(table.getIndex(JoiningResults.RESULT_URI));
        assertNull(table.getIndex(JoiningResults.EVENTS_URI));
        assertFalse(client.readValue(0, TimestampsToReturn.Neither, NodeId.parse(Line2NodeTest.NS + "Body/WeldCell")).getStatusCode().isGood());
        assertFalse(client.readValue(0, TimestampsToReturn.Neither,
                new NodeId(table.getIndex(JoiningTypes.NAMESPACE_URI), Unsigned.uint(1007))).getStatusCode().isGood());
    }

    @Test
    void thePeriodIsReadExactlyOrRefused() {
        assertEquals(0, JoiningResults.period(null));
        assertEquals(5000, JoiningResults.period(" 5000 "));
        for (String wrong : List.of("", "0", "-1", "5s", "86400001")) {
            var e = assertThrows(IllegalArgumentException.class, () -> JoiningResults.period(wrong));
            assertTrue(e.getMessage().contains(JoiningResults.PERIOD_PROPERTY), e.getMessage());
        }
    }
}
