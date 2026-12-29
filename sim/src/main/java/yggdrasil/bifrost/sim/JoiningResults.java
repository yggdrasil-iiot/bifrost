package yggdrasil.bifrost.sim;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.eclipse.milo.opcua.sdk.core.Reference;
import org.eclipse.milo.opcua.sdk.server.ManagedNamespaceWithLifecycle;
import org.eclipse.milo.opcua.sdk.server.ObjectTypeManager;
import org.eclipse.milo.opcua.sdk.server.OpcUaServer;
import org.eclipse.milo.opcua.sdk.server.items.DataItem;
import org.eclipse.milo.opcua.sdk.server.items.MonitoredItem;
import org.eclipse.milo.opcua.sdk.server.model.objects.BaseEventTypeNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaDataTypeNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaNodeContext;
import org.eclipse.milo.opcua.sdk.server.nodes.UaObjectNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaObjectTypeNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaVariableNode;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.encoding.binary.OpcUaBinaryEncoder;
import org.eclipse.milo.opcua.stack.core.types.builtin.ByteString;
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue;
import org.eclipse.milo.opcua.stack.core.types.builtin.DateTime;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExtensionObject;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.UByte;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.ULong;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;
import org.eclipse.milo.opcua.stack.core.types.enumerated.StructureType;
import org.eclipse.milo.opcua.stack.core.types.structured.EUInformation;
import org.eclipse.milo.opcua.stack.core.types.structured.EnumDefinition;
import org.eclipse.milo.opcua.stack.core.types.structured.EnumField;
import org.eclipse.milo.opcua.stack.core.types.structured.StructureDefinition;
import org.eclipse.milo.opcua.stack.core.types.structured.StructureField;

/**
 * Sends each finished tightening or spot weld as an event of the Server object, the way OPC 40450-1 (IJT Base) and
 * OPC 40001-101 (Machinery Result) describe it: a {@code ResultDataType} whose metadata names the
 * vehicle, the joint, the program and the tool, and whose content holds the final values with their limits:
 * the torque of a tightening, or the current, the time and the electrode force of a weld.
 *
 * <p>The types carry the specifications' names, fields and field order (release 1.01.0) and the NodeIds of
 * their published NodeSets, so a client that knows only the specification can read the results. It is a
 * subset: the structures this simulator never sends (traces, steps, errors, counters, processing times)
 * are there by name and without a definition, and there is no {@code JoiningSystem} object. Nothing here
 * claims conformance to a profile.
 *
 * <p>The result event types of both specifications are abstract, so the events are of
 * {@code Line2JoiningResultEventType}, a subtype in the simulator's own namespace.
 */
final class JoiningResults {

    static final String RESULT_URI = "http://opcfoundation.org/UA/Machinery/Result/";
    static final String EVENTS_URI = "urn:yggdrasil:bifrost:sim:joining-results";
    static final String EVENT_TYPE = "Line2JoiningResultEventType";

    /** UNECE common code NU, newton metre. */
    static final String UNITS_URI = "http://www.opcfoundation.org/UA/units/un/cefact";
    static final int NEWTON_METRE = 20053;
    /** UNECE common codes B22 kiloampere, C26 millisecond and B47 kilonewton. */
    static final int KILOAMPERE = 4338226, MILLISECOND = 4403766, KILONEWTON = 4338743;

    /** The values of PhysicalQuantity that are sent (OPC 40450-1, 9.1). */
    private static final int TIME = 1, TORQUE = 2, FORCE = 8, CURRENT = 11;

    /** The limits every program judges the final torque by. */
    static final double LOW_LIMIT = 10.0, HIGH_LIMIT = 45.0;

    static final int RESULT_READY_EVENT = 1002, JOINING_RESULT_READY_EVENT = 1007, REQUESTED_RESULT_EVENT = 1035;
    static final int RESULT_DATA_TYPE = 3008;

    private static final int TOOL = 4, VEHICLE = 20, JOINT = 23, PROGRAM = 27;

    /** Off when absent: {@code -Dbifrost.sim.joiningResultMs=<ms>}, how long one tightening or weld takes. */
    static final String PERIOD_PROPERTY = "bifrost.sim.joiningResultMs";

    /** 0 (no results) when absent; anything but a whole number of milliseconds 1..86400000 is refused. */
    static long period(String raw) {
        if (raw == null) {
            return 0;
        }
        long v;
        try {
            v = Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(PERIOD_PROPERTY + "='" + raw + "' is not an integer number of milliseconds", e);
        }
        if (v < 1 || v > EmbeddedMiloSim.MAX_SCAN_MS) {
            throw new IllegalArgumentException(PERIOD_PROPERTY + "=" + v + " is outside 1.." + EmbeddedMiloSim.MAX_SCAN_MS);
        }
        return v;
    }

    /** One final value with its limits. {@code unit} is the UNECE common code as OPC UA numbers it. */
    record Value(String name, int quantity, double measured, double low, double high, int unit, String symbol, String unitName) {
        static Value torque(double newtonMetres) {
            return new Value("Torque", TORQUE, newtonMetres, LOW_LIMIT, HIGH_LIMIT, NEWTON_METRE, "N.m", "newton metre");
        }

        boolean ok() {
            return measured >= low && measured <= high;
        }
    }

    /** What a weld program asks for, and how far a weld may be off: a tenth of it either way. */
    record WeldProgram(double kiloamperes, double milliseconds, double kilonewtons) {
        /** The three values of a weld that is {@code off} away from what was asked, 0.02 being two percent. */
        List<Value> weld(double off) {
            return List.of(value("WeldCurrent", CURRENT, kiloamperes, off, KILOAMPERE, "kA", "kiloampere"),
                    value("WeldTime", TIME, milliseconds, 0, MILLISECOND, "ms", "millisecond"),
                    value("ElectrodeForce", FORCE, kilonewtons, -off, KILONEWTON, "kN", "kilonewton"));
        }

        private static Value value(String name, int quantity, double target, double off, int unit, String symbol, String unitName) {
            return new Value(name, quantity, target * (1 + off), target * 0.9, target * 1.1, unit, symbol, unitName);
        }
    }

    /** One finished joint. {@code time} is that of the snapshot it belongs to. */
    record Joint(NodeId tool, String toolName, String unit, String joint, String program, List<Value> values, DateTime time) {
        boolean ok() {
            return values.stream().allMatch(Value::ok);
        }
    }

    private static final int MANDATORY = 0, OPTIONAL = 1, SUBTYPES = 2;

    /** A field; {@code type} is the DataType, {@code use} one of the three above. */
    private record Field(String name, NodeId type, boolean array, int use) { }

    /** A structure with its complete field list, the inherited fields first. */
    private record Struct(NodeId id, NodeId binary, String name, NodeId parent, List<Field> fields) {
        StructureType shape() {
            return fields.stream().anyMatch(f -> f.use() == SUBTYPES) ? StructureType.StructureWithSubtypedValues
                    : fields.stream().anyMatch(f -> f.use() == OPTIONAL) ? StructureType.StructureWithOptionalFields
                    : StructureType.Structure;
        }
    }

    private final OpcUaServer server;
    private final JoiningTypes ijt;
    private final Space results, events;
    private final Map<NodeId, Struct> structs = new HashMap<>();
    private Struct result, metaData, content;
    private long sequence;

    JoiningResults(OpcUaServer server, JoiningTypes ijt) {
        this.server = server;
        this.ijt = ijt;
        this.results = new Space(server, RESULT_URI);
        this.events = new Space(server, EVENTS_URI);
    }

    void startup() {
        results.startup();
        events.startup();
        createTypes();
        eventType(results, results.id(RESULT_READY_EVENT), "ResultReadyEventType", NodeIds.BaseEventType, true);
        eventType(ijt, ijt.id(JOINING_RESULT_READY_EVENT), "JoiningSystemResultReadyEventType", results.id(RESULT_READY_EVENT), true);
        eventType(ijt, ijt.id(REQUESTED_RESULT_EVENT), "RequestedResultEventType", ijt.id(JOINING_RESULT_READY_EVENT), true);
        eventType(events, events.id(EVENT_TYPE), EVENT_TYPE, ijt.id(JOINING_RESULT_READY_EVENT), false);
        server.updateDataTypeTree();
    }

    void shutdown() {
        events.shutdown();
        results.shutdown();
    }

    // ----- the types -----

    private void createTypes() {
        NodeId text = NodeIds.String, trimmed = NodeIds.TrimmedString, localized = NodeIds.LocalizedText;
        NodeId bool = NodeIds.Boolean, number = NodeIds.Double, tiny = NodeIds.Byte;

        NodeId evaluation = results.id(3002);
        UaDataTypeNode e = dataType(results, evaluation, "ResultEvaluationEnum", NodeIds.Enumeration);
        String[] names = {"Undefined", "OK", "NotOK", "NotDecidable"};
        EnumField[] values = new EnumField[names.length];
        for (int i = 0; i < names.length; i++) {
            values[i] = new EnumField((long) i, LocalizedText.english(names[i]), LocalizedText.NULL_VALUE, names[i]);
        }
        e.setDataTypeDefinition(new EnumDefinition(values));

        // Never sent, so named and left without a definition.
        NodeId processing = results.id(3006);
        dataType(results, processing, "ProcessingTimesDataType", NodeIds.Structure);
        NodeId counter = ijt.id(3004), error = ijt.id(3006), keyValue = ijt.id(3008), step = ijt.id(3009), trace = ijt.id(3012);
        dataType(ijt, counter, "ResultCounterDataType", NodeIds.Structure);
        dataType(ijt, error, "ErrorInformationDataType", NodeIds.Structure);
        dataType(ijt, keyValue, "KeyValueDataType", NodeIds.Structure);
        dataType(ijt, step, "StepResultDataType", NodeIds.Structure);
        dataType(ijt, trace, "JoiningTraceDataType", NodeIds.Structure);

        List<Field> base = List.of(must("ResultId", trimmed), may("HasTransferableDataOnFile", bool), may("IsPartial", bool),
                may("IsSimulated", bool), may("ResultState", NodeIds.Int32), may("StepId", trimmed), may("PartId", trimmed),
                may("ExternalRecipeId", trimmed), may("InternalRecipeId", trimmed), may("ProductId", trimmed),
                may("ExternalConfigurationId", trimmed), may("InternalConfigurationId", trimmed), may("JobId", trimmed),
                may("CreationTime", NodeIds.UtcTime), may("ProcessingTimes", processing), mayList("ResultUri", NodeIds.UriString),
                may("ResultEvaluation", evaluation), may("ResultEvaluationCode", NodeIds.Int64),
                may("ResultEvaluationDetails", localized), mayList("FileFormat", text));
        Struct plainMetaData = struct(results, 3007, 5005, "ResultMetaDataType", NodeIds.Structure, base);
        result = struct(results, RESULT_DATA_TYPE, 5008, "ResultDataType", NodeIds.Structure, List.of(
                new Field("ResultMetaData", plainMetaData.id(), false, SUBTYPES),
                new Field("ResultContent", NodeIds.BaseDataType, true, MANDATORY)));

        Struct entity = struct(ijt, 3010, 5079, "EntityDataType", NodeIds.Structure, List.of(may("Name", text),
                may("Description", text), must("EntityId", trimmed), may("EntityOriginId", trimmed), may("IsExternal", bool),
                must("EntityType", NodeIds.Int16)));
        Struct value = struct(ijt, 3007, 5056, "ResultValueDataType", NodeIds.Structure, List.of(must("MeasuredValue", number),
                may("Name", text), may("ResultEvaluation", evaluation), may("ValueId", trimmed), may("ValueTag", NodeIds.Int16),
                may("TracePointIndex", NodeIds.Int32), may("TracePointTimeOffset", NodeIds.Duration),
                mayList("ParameterIdList", trimmed), may("ViolationType", tiny), may("ViolationConsequence", tiny),
                may("SensorId", trimmed), may("LowLimit", number), may("HighLimit", number), may("TargetValue", number),
                may("ResultStep", text), may("PhysicalQuantity", tiny), may("EngineeringUnits", NodeIds.EUInformation)));
        content = struct(ijt, 3005, 5049, "JoiningResultDataType", NodeIds.Structure, List.of(may("FailureReason", tiny),
                new Field("OverallResultValues", value.id(), true, MANDATORY), mayList("StepResults", step), mayList("Errors", error),
                may("FailingStepResultId", trimmed), may("Trace", trace)));
        List<Field> joining = new ArrayList<>(base);
        joining.addAll(List.of(may("JoiningTechnology", localized), may("SequenceNumber", NodeIds.UInt64), may("Name", text),
                may("Description", localized), may("Classification", tiny), may("OperationMode", tiny), may("AssemblyType", tiny),
                mayList("AssociatedEntities", entity.id()), mayList("ResultCounters", counter), may("InterventionType", tiny),
                may("IsGeneratedOffline", bool), mayList("ExtendedMetaData", keyValue)));
        metaData = struct(ijt, 3020, 5046, "JoiningResultMetaDataType", plainMetaData.id(), joining);
    }

    private static Field must(String name, NodeId type) {
        return new Field(name, type, false, MANDATORY);
    }

    private static Field may(String name, NodeId type) {
        return new Field(name, type, false, OPTIONAL);
    }

    private static Field mayList(String name, NodeId type) {
        return new Field(name, type, true, OPTIONAL);
    }

    /** What the types need of the namespace they are created in. */
    interface Home {
        NodeId id(int number);

        QualifiedName name(String name);

        void add(UaNode node);

        UaNodeContext context();
    }

    private static UaDataTypeNode dataType(Home home, NodeId id, String name, NodeId parent) {
        UaDataTypeNode node = new UaDataTypeNode(home.context(), id, home.name(name), LocalizedText.english(name),
                LocalizedText.NULL_VALUE, Unsigned.uint(0), Unsigned.uint(0), false);
        home.add(node);
        node.addReference(new Reference(id, NodeIds.HasSubtype, parent.expanded(), false));
        return node;
    }

    private Struct struct(Home home, int id, int binary, String name, NodeId parent, List<Field> fields) {
        Struct s = new Struct(home.id(id), home.id(binary), name, parent, fields);
        UaDataTypeNode node = dataType(home, s.id(), name, parent);
        // In StructureWithSubtypedValues, IsOptional says that the field takes subtypes (OPC 10000-3, 8.51).
        node.setDataTypeDefinition(new StructureDefinition(s.binary(), parent, s.shape(), fields.stream()
                .map(f -> new StructureField(f.name(), LocalizedText.NULL_VALUE, f.type(), f.array() ? 1 : -1, null,
                        Unsigned.uint(0), f.use() != MANDATORY))
                .toArray(StructureField[]::new)));
        UaObjectNode encoding = UaObjectNode.builder(home.context()).setNodeId(s.binary())
                .setBrowseName(new QualifiedName(0, "Default Binary")).setDisplayName(LocalizedText.english("Default Binary"))
                .setTypeDefinition(NodeIds.DataTypeEncodingType).build();
        home.add(encoding);
        node.addReference(new Reference(s.id(), NodeIds.HasEncoding, s.binary().expanded(), true));
        structs.put(s.id(), s);
        return s;
    }

    private void eventType(Home home, NodeId id, String name, NodeId parent, boolean isAbstract) {
        UaObjectTypeNode node = UaObjectTypeNode.builder(home.context()).setNodeId(id).setBrowseName(home.name(name))
                .setDisplayName(LocalizedText.english(name)).setIsAbstract(isAbstract).build();
        home.add(node);
        node.addReference(new Reference(id, NodeIds.HasSubtype, parent.expanded(), false));
        if (home == results) {
            UaVariableNode r = new UaVariableNode.UaVariableNodeBuilder(home.context()).setNodeId(home.id(6032))
                    .setBrowseName(home.name("Result")).setDisplayName(LocalizedText.english("Result"))
                    .setDataType(result.id()).setTypeDefinition(NodeIds.BaseDataVariableType).build();
            home.add(r);
            node.addReference(new Reference(id, NodeIds.HasComponent, r.getNodeId().expanded(), true));
            r.addReference(new Reference(r.getNodeId(), NodeIds.HasModellingRule, NodeIds.ModellingRule_Mandatory.expanded(), true));
        }
        server.getObjectTypeManager().registerObjectType(id, BaseEventTypeNode.class,
                (ObjectTypeManager.ObjectNodeConstructor) BaseEventTypeNode::new);
    }

    // ----- one result -----

    /**
     * Sends {@code j}, numbered one after the previous result of this server. {@code IsSimulated} is left
     * out: it marks a result a controller made in a simulation mode, and this controller has none. That the
     * whole plant is synthetic is said where its data is shown, not per result.
     */
    void send(Joint j) throws Exception {
        UUID id = UUID.randomUUID();
        List<Map<String, Object>> values = j.values().stream().map(v -> Map.<String, Object>of("MeasuredValue", v.measured(),
                "Name", v.name(), "ResultEvaluation", v.ok() ? 1 : 2, "ValueTag", (short) 1, "LowLimit", v.low(), "HighLimit", v.high(),
                "PhysicalQuantity", Unsigned.ubyte(v.quantity()), "EngineeringUnits", new EUInformation(UNITS_URI, v.unit(),
                        LocalizedText.english(v.symbol()), LocalizedText.english(v.unitName())))).toList();
        Map<String, Object> meta = Map.of("ResultId", id.toString(), "IsPartial", false, "CreationTime", j.time(),
                "ResultEvaluation", j.ok() ? 1 : 2, "SequenceNumber", Unsigned.ulong(++sequence), "Classification", Unsigned.ubyte(1),
                "AssociatedEntities", List.of(entity(TOOL, "Tool", j.toolName()), entity(VEHICLE, "Vehicle", j.unit()),
                        entity(JOINT, "Joint", j.joint()), entity(PROGRAM, "Program", j.program())));
        ExtensionObject body = encode(result, Map.of("ResultMetaData", encode(metaData, meta),
                "ResultContent", List.of(encode(content, Map.of("OverallResultValues", values)))));

        NodeId type = events.id(EVENT_TYPE);
        BaseEventTypeNode event = server.getEventFactory().createEvent(events.id("event/" + id), type);
        try {
            ((UaVariableNode) event.findNode(results.name("Result")).orElseThrow()).setValue(new DataValue(new Variant(body)));
            event.setBrowseName(events.name("Result"));
            event.setDisplayName(LocalizedText.english("Result"));
            event.setEventId(ByteString.of(ByteBuffer.allocate(16).putLong(id.getMostSignificantBits())
                    .putLong(id.getLeastSignificantBits()).array()));
            event.setEventType(type);
            event.setSourceNode(j.tool());
            event.setSourceName(j.toolName());
            event.setTime(j.time());
            event.setReceiveTime(j.time());
            event.setMessage(LocalizedText.english("joint " + sequence + (j.ok() ? " OK" : " not OK")));
            event.setSeverity(Unsigned.ushort(1));
            server.getEventNotifier().fire(event);
        } finally {
            event.delete();
        }
    }

    private static Map<String, Object> entity(int type, String name, String id) {
        return Map.of("Name", name, "EntityId", id, "EntityType", (short) type);
    }

    private ExtensionObject encode(Struct s, Map<String, ?> values) {
        ByteBuf b = Unpooled.buffer();
        try {
            OpcUaBinaryEncoder e = new OpcUaBinaryEncoder(server.getStaticEncodingContext());
            e.setBuffer(b);
            write(e, s, values);
            byte[] out = new byte[b.readableBytes()];
            b.readBytes(out);
            return ExtensionObject.of(ByteString.of(out), s.binary());
        } finally {
            b.release();
        }
    }

    private void write(OpcUaBinaryEncoder e, Struct s, Map<String, ?> values) {
        if (s.shape() == StructureType.StructureWithOptionalFields) {
            long mask = 0;
            int bit = 0;
            for (Field f : s.fields()) {
                if (f.use() == OPTIONAL) {
                    mask |= values.containsKey(f.name()) ? 1L << bit : 0;
                    bit++;
                }
            }
            e.encodeUInt32(Unsigned.uint(mask));
        }
        for (Field f : s.fields()) {
            Object v = values.get(f.name());
            if (v == null) {
                if (f.use() != OPTIONAL) {
                    throw new IllegalArgumentException(s.name() + " needs " + f.name());
                }
            } else if (f.array()) {
                e.encodeInt32(((List<?>) v).size());
                ((List<?>) v).forEach(x -> write(e, f, x));
            } else {
                write(e, f, v);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void write(OpcUaBinaryEncoder e, Field f, Object v) {
        if (NodeIds.BaseDataType.equals(f.type())) {
            e.encodeVariant(new Variant(v));
        } else if (v instanceof ExtensionObject x) {
            e.encodeExtensionObject(x);
        } else if (v instanceof Map<?, ?> m) {
            write(e, structs.get(f.type()), (Map<String, ?>) m);
        } else if (v instanceof EUInformation u) {
            e.encodeString(u.getNamespaceUri());
            e.encodeInt32(u.getUnitId());
            e.encodeLocalizedText(u.getDisplayName());
            e.encodeLocalizedText(u.getDescription());
        } else if (v instanceof Boolean x) {
            e.encodeBoolean(x);
        } else if (v instanceof UByte x) {
            e.encodeByte(x);
        } else if (v instanceof Short x) {
            e.encodeInt16(x);
        } else if (v instanceof Integer x) {
            e.encodeInt32(x);
        } else if (v instanceof ULong x) {
            e.encodeUInt64(x);
        } else if (v instanceof Double x) {
            e.encodeDouble(x);
        } else if (v instanceof DateTime x) {
            e.encodeDateTime(x);
        } else {
            e.encodeString((String) v);
        }
    }

    private static final class Space extends ManagedNamespaceWithLifecycle implements Home {
        Space(OpcUaServer server, String uri) {
            super(server, uri);
        }

        @Override
        public NodeId id(int number) {
            return newNodeId(number);
        }

        NodeId id(String name) {
            return newNodeId(name);
        }

        @Override
        public QualifiedName name(String name) {
            return newQualifiedName(name);
        }

        @Override
        public void add(UaNode node) {
            getNodeManager().addNode(node);
        }

        @Override
        public UaNodeContext context() {
            return getNodeContext();
        }

        @Override
        public void onDataItemsCreated(List<DataItem> items) { }

        @Override
        public void onDataItemsModified(List<DataItem> items) { }

        @Override
        public void onDataItemsDeleted(List<DataItem> items) { }

        @Override
        public void onMonitoringModeChanged(List<MonitoredItem> items) { }
    }
}
