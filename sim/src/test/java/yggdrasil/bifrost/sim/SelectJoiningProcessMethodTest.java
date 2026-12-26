package yggdrasil.bifrost.sim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Period;
import java.util.List;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.sdk.client.identity.X509IdentityProvider;
import org.eclipse.milo.opcua.sdk.core.types.DynamicStructType;
import org.eclipse.milo.opcua.stack.core.AttributeId;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.security.SecurityPolicy;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExtensionObject;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;
import org.eclipse.milo.opcua.stack.core.types.enumerated.MessageSecurityMode;
import org.eclipse.milo.opcua.stack.core.types.structured.CallMethodRequest;
import org.eclipse.milo.opcua.stack.core.types.structured.CallMethodResult;
import org.eclipse.milo.opcua.stack.core.util.SelfSignedCertificateBuilder;
import org.eclipse.milo.opcua.stack.core.util.SelfSignedCertificateGenerator;
import org.junit.jupiter.api.Test;

/**
 * OPC 40450-1 {@code SelectJoiningProcess} on the Line2 nutrunners over a real Call. The client builds
 * the argument from the DataType definition it reads from the server, so the structure is checked as a
 * client of the specification would use it.
 */
class SelectJoiningProcessMethodTest {

    static final String TOOL1 = "Line2/Station1/Nutrunner1", TOOL2 = "Line2/Station1/Nutrunner2";
    static final long BAD_INVALID_ARGUMENT = 0x80AB0000L;
    static final long BAD_USER_ACCESS_DENIED = 0x801F0000L;

    @Test
    void aSelectionChangesOnlyTheToolItWasMadeOnAndIsCounted() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                assertState(client, TOOL1, "TP-10", 0);
                assertState(client, TOOL2, "TP-20", 0);
                assertStatus(0, select(client, TOOL1, "", process(client, "TP-17", null, null)));
                assertState(client, TOOL1, "TP-17", 1);
                assertStatus(0, select(client, TOOL1, null, process(client, "TP-10", null, null)));
                assertState(client, TOOL1, "TP-10", 2);
                assertState(client, TOOL2, "TP-20", 0);
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void aRefusedSelectionIsAGoodCallWithANonZeroStatusAndChangesNothing() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                assertStatus(4, select(client, TOOL1, "", process(client, "TP-99", null, null)));
                assertStatus(4, select(client, TOOL1, "", process(client, "TP-20", null, null)));
                assertStatus(4, select(client, TOOL1, "", process(client, "", null, null)));
                // The id decides alone when it is present, and the other two fields are looked at only without it.
                assertStatus(4, select(client, TOOL1, "", process(client, "TP-99", "TP-17", "TP-17")));
                assertStatus(4, select(client, TOOL1, "", process(client, null, "TP-17", null)));
                assertStatus(4, select(client, TOOL1, "", process(client, null, null, "TP-17")));
                assertStatus(5, select(client, TOOL1, "", process(client, null, null, null)));
                assertStatus(2, select(client, TOOL1, "urn:another:tool", process(client, "TP-17", null, null)));
                assertState(client, TOOL1, "TP-10", 0);
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void anArgumentOfAnotherTypeNeverReachesTheMethod() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                for (Object wrong : new Object[] {"TP-17", 17.0}) {
                    CallMethodResult r = call(client, TOOL1, TOOL1, new Variant(""), new Variant(wrong));
                    assertEquals(BAD_INVALID_ARGUMENT, r.getStatusCode().getValue(), r.toString());
                }
                assertTrue(call(client, TOOL1, TOOL1, new Variant("")).getStatusCode().isBad());
                assertStatus(5, call(client, TOOL1, TOOL1, new Variant(""), Variant.NULL_VALUE));
                assertTrue(call(client, TOOL2, TOOL1, new Variant(""), process(client, "TP-17", null, null))
                        .getStatusCode().isBad(), "Nutrunner1's Method called on Nutrunner2");
                assertState(client, TOOL1, "TP-10", 0);
                assertState(client, TOOL2, "TP-20", 0);
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void theNamesAndTypesAreThoseOfTheSpecification() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                NodeId identification = identification(client);
                assertEquals(3029, ((Number) identification.getIdentifier()).intValue());
                assertEquals(new QualifiedName(identification.getNamespaceIndex(), "SelectJoiningProcess"),
                        Line2NodeTest.attr(client, method(TOOL1), AttributeId.BrowseName));
                assertEquals(2, client.getNamespaceTable().getIndex(EmbeddedMiloSim.NAMESPACE_URI).intValue(),
                        "the simulator's own namespace keeps its index");
                var method = client.getAddressSpace().getObjectNode(object(TOOL1)).getMethod(
                        new QualifiedName(identification.getNamespaceIndex(), "SelectJoiningProcess"));
                var in = method.getInputArguments();
                var out = method.getOutputArguments();
                assertEquals(List.of("productInstanceUri", "joiningProcessIdentification"),
                        List.of(in[0].getName(), in[1].getName()));
                assertEquals(List.of(NodeIds.String, identification), List.of(in[0].getDataType(), in[1].getDataType()));
                assertEquals(List.of("status", "statusMessage"), List.of(out[0].getName(), out[1].getName()));
                assertEquals(List.of(NodeIds.Int64, NodeIds.LocalizedText), List.of(out[0].getDataType(), out[1].getDataType()));
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void theSelectionIsReadOnlyAndTheLineKeepsRunning() throws Exception {
        try (EmbeddedMiloSim sim = Line2NodeTest.quietSim().start()) {
            OpcUaClient client = SimStatusControlTest.connect();
            try {
                for (String name : List.of("SelectedJoiningProcessId", "SelectionCount")) {
                    assertEquals(Unsigned.ubyte(1), Line2NodeTest.attr(client, state(TOOL1, name), AttributeId.AccessLevel));
                }
                var before = Line2NodeTest.storedValue(sim, TOOL1 + ".Torque");
                assertStatus(0, select(client, TOOL1, "", process(client, "TP-17", null, null)));
                sim.scanNow();
                var after = Line2NodeTest.storedValue(sim, TOOL1 + ".Torque");
                assertTrue(after.getSourceTime().getUtcTime() > before.getSourceTime().getUtcTime());
                assertState(client, TOOL1, "TP-17", 1);
            } finally {
                client.disconnect();
            }
        }
    }

    @Test
    void withIdentityRequiredOnlyTheGovernedCertificateMaySelect() throws Exception {
        KeyPair keys = SelfSignedCertificateGenerator.generateRsaKeyPair(2048);
        X509Certificate cert = new SelfSignedCertificateBuilder(keys).setCommonName("select-test-edge")
                .setApplicationUri("urn:bifrost:test:edge").setValidityPeriod(Period.ofDays(1))
                .setSignatureAlgorithm(SelfSignedCertificateBuilder.SA_SHA256_RSA).build();
        try (EmbeddedMiloSim sim = new EmbeddedMiloSim(EmbeddedMiloSim.BIND_PORT, EmbeddedMiloSim.DEFAULT_BIND_HOST,
                true, GovernedWriteFilter.thumbprintOf(cert)).start()) {
            OpcUaClient anonymous = OpcUaClient.create(SetTemperatureMethodTest.URL,
                    eps -> eps.stream().filter(e -> e.getSecurityMode() == MessageSecurityMode.None).findFirst(),
                    t -> { }, c -> { });
            anonymous.connect();
            OpcUaClient governed = OpcUaClient.create(SetTemperatureMethodTest.URL,
                    eps -> eps.stream().filter(e -> SecurityPolicy.Basic256Sha256.getUri().equals(e.getSecurityPolicyUri())).findFirst(),
                    t -> { },
                    c -> c.setApplicationUri("urn:bifrost:test:edge").setCertificate(cert)
                            .setCertificateChain(new X509Certificate[] {cert}).setKeyPair(keys)
                            .setIdentityProvider(new X509IdentityProvider(cert, keys.getPrivate())));
            governed.connect();
            try {
                CallMethodResult refused = select(anonymous, TOOL1, "", process(anonymous, "TP-17", null, null));
                assertEquals(BAD_USER_ACCESS_DENIED, refused.getStatusCode().getValue());
                assertState(anonymous, TOOL1, "TP-10", 0);
                assertStatus(0, select(governed, TOOL1, "", process(governed, "TP-17", null, null)));
                assertState(anonymous, TOOL1, "TP-17", 1);
            } finally {
                anonymous.disconnect();
                governed.disconnect();
            }
        }
    }

    // ----- helpers -----

    private static NodeId object(String tool) {
        return NodeId.parse("ns=2;s=" + tool + "/JoiningProcessManagement");
    }

    private static NodeId method(String tool) {
        return state(tool, "SelectJoiningProcess");
    }

    private static NodeId state(String tool, String name) {
        return NodeId.parse("ns=2;s=" + tool + "/JoiningProcessManagement." + name);
    }

    private static NodeId identification(OpcUaClient client) {
        return new NodeId(client.getNamespaceTable().getIndex("http://opcfoundation.org/UA/IJT/Base/"), Unsigned.uint(3029));
    }

    /** The structure with the given fields; a null leaves an optional field out. */
    private static Variant process(OpcUaClient client, String id, String origin, String selectionName) throws Exception {
        DynamicStructType s = DynamicStructType.newInstance(client.getDataTypeTree().getDataType(identification(client)));
        s.getMembers().put("JoiningProcessId", id);
        s.getMembers().put("JoiningProcessOriginId", origin);
        s.getMembers().put("SelectionName", selectionName);
        return new Variant(ExtensionObject.encode(client.getDynamicEncodingContext(), s));
    }

    private static CallMethodResult select(OpcUaClient client, String tool, String product, Variant process) throws Exception {
        return call(client, tool, tool, new Variant(product), process);
    }

    private static CallMethodResult call(OpcUaClient client, String objectOf, String methodOf, Variant... inputs) throws Exception {
        return client.call(List.of(new CallMethodRequest(object(objectOf), method(methodOf), inputs))).getResults()[0];
    }

    private static void assertStatus(long expected, CallMethodResult r) {
        assertTrue(r.getStatusCode().isGood(), r.toString());
        assertEquals(expected, r.getOutputArguments()[0].getValue(), r.toString());
        assertTrue(r.getOutputArguments()[1].getValue() instanceof LocalizedText);
    }

    private static void assertState(OpcUaClient client, String tool, String process, int count) throws Exception {
        assertEquals(process, Line2NodeTest.attr(client, state(tool, "SelectedJoiningProcessId"), AttributeId.Value));
        assertEquals(Unsigned.uint(count), Line2NodeTest.attr(client, state(tool, "SelectionCount"), AttributeId.Value));
    }
}
