package yggdrasil.bifrost.heimdall;

import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import yggdrasil.bifrost.core.acl.AclMapperFactory;
import yggdrasil.bifrost.core.acl.CommandPolicy;
import yggdrasil.bifrost.core.acl.opa.OpaMethodAuthorizer;
import yggdrasil.bifrost.core.command.CommandLedger;
import yggdrasil.bifrost.core.command.CommandLedgerEntry;
import yggdrasil.bifrost.core.command.CommandProposal;
import yggdrasil.bifrost.core.identity.AuthorizedKey;
import yggdrasil.bifrost.core.identity.Dsse;
import yggdrasil.bifrost.core.identity.Ed25519Keys;
import yggdrasil.bifrost.core.mapping.MappingRegistry;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import org.eclipse.tahu.message.model.Metric.MetricBuilder;
import org.eclipse.tahu.message.model.MetricDataType;
import org.eclipse.tahu.message.model.PropertyDataType;
import org.eclipse.tahu.message.model.PropertySet.PropertySetBuilder;
import org.eclipse.tahu.message.model.PropertyValue;
import org.eclipse.tahu.message.model.SparkplugBPayload;
import org.eclipse.tahu.message.model.SparkplugBPayload.SparkplugBPayloadBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.io.TempDir;

/**
 * The op=method path through the real bridge, registry, ledger and compiled OPA policy, with a fake
 * plant: the nine checks refuse in order with their reason codes, nothing before the reservation
 * consumes a cmdId, and once reserved a cmdId is never executed again.
 */
class NcmdBridgeMethodTest {
    static final String GROUP = "Bifrost:Line1", EDGE = "recipe-edge-cmd";
    static final String NCMD = "spBv1.0/" + GROUP + "/NCMD/" + EDGE;
    static final String OBJECT = "nsu=urn:bifrost:opcua:sim;s=Line1/Mixer1", METHOD = OBJECT + ".SetTemperature";
    static final String TEMP = OBJECT + ".Temp";
    static final String OBJECT2 = "nsu=urn:bifrost:opcua:sim;s=Line1/Mixer2", METHOD2 = OBJECT2 + ".SetTemperature";
    static final String DEVICE = "synthetic-site:line1:mixer1", DEVICE2 = "synthetic-site:line1:mixer2";
    static final String SIM_URI = "urn:bifrost:opcua:sim-server";

    /** A certificate from core's test resources. */
    static byte[] der(String resource) {
        try {
            return Files.readAllBytes(Path.of("../core/src/test/resources/" + resource));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-11-02T10:00:00Z");
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    /** A plant whose precondition sample and Method answer the test sets. */
    static final class FakePlant implements Applier {
        final MovableClock clock;
        boolean good = true;
        long ageMs = 1000;
        Boolean methodOk = true;
        int calls;
        final List<String> sampled = new ArrayList<>();
        /** The server the session is on: the certificate it presented and its endpoint's ApplicationUri. */
        byte[] serverCertificate = der("mapping-fixtures/vor-read/data/server-certificate-sim.der");
        String serverApplicationUri = SIM_URI;
        /** A reconnect between the bridge's endpoint comparison and the call: the session moves to this server first. */
        byte[] reconnectTo;
        FakePlant(MovableClock clock) { this.clock = clock; }
        @Override public Peer peer() { return new Peer(serverCertificate, serverApplicationUri); }
        @Override public ReadBack read(String nodeId) { return new ReadBack("0", true); }
        @Override public double readDouble(String nodeId) { return 0; }
        @Override public Result write(String nodeId, double value) { throw new AssertionError("the Method path never writes"); }
        @Override public Result call(String t, String d, long ms) { throw new AssertionError("the Method path never triggers"); }
        @Override public Sample sample(String nodeId) {
            sampled.add(nodeId);
            return new Sample(42.0, good, clock.now.minusMillis(ageMs));
        }
        @Override public MethodResult method(String objectNodeId, String methodNodeId, double input,
                java.util.function.Function<Peer, String> endpoint) throws Exception {
            if (reconnectTo != null) serverCertificate = reconnectTo;
            String refused = endpoint.apply(peer());
            if (refused != null) throw new EndpointRefused(refused);
            calls++;
            if (methodOk == null) throw new PlantUnreachableException("session lost mid-call");
            return methodOk ? new MethodResult(true, String.valueOf(input), "called " + methodNodeId + "(" + input + ")")
                    : new MethodResult(false, null, "Bad_OutOfRange");
        }
    }

    @TempDir Path tmp;
    Path registry, ledgerDir, operatorKey;
    final Map<String, KeyPair> keys = new LinkedHashMap<>();
    final MovableClock clock = new MovableClock();
    FakePlant plant;
    CommandPolicy policy;

    @BeforeEach void setup(TestInfo info) throws Exception {
        Path bundle = tmp.resolve("bundle");
        Path fixture = Path.of("../core/src/test/resources/mapping-fixtures/vor-read");
        try (var walk = Files.walk(fixture)) {
            for (Path p : walk.toList()) {
                Path q = bundle.resolve(fixture.relativize(p).toString());
                if (Files.isDirectory(p)) Files.createDirectories(q); else Files.copy(p, q);
            }
        }
        if (info.getTags().contains("legacy")) legacy(bundle);
        registry = tmp.resolve("registry");
        Files.createDirectories(registry.resolve("identity"));
        StringBuilder lines = new StringBuilder();
        for (String who : List.of("proposer", "approver", "agent", "operator", "other")) {
            KeyPair kp = Ed25519Keys.generate();
            keys.put(who, kp);
            Files.writeString(tmp.resolve(who + ".key"), Ed25519Keys.privateKeyB64(kp.getPrivate()));
            lines.append(JSON.writeValueAsString(new AuthorizedKey(who, Ed25519Keys.publicKeyB64(kp.getPublic())))).append('\n');
        }
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"), lines);
        grants(true);
        var service = new MappingRegistry(registry, clock, () -> {});
        service.approve(bundle, "approval-1", "proposer", tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"));
        service.publish(bundle, "vor-read", "1.0.0", "approval-1", new MappingRegistry.HeadSigners("proposer",
                tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"), Duration.ofDays(90)));
        policy = AclMapperFactory.create().readValue("{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":["
                + rule("set-temperature", DEVICE, METHOD) + "," + rule("set-temperature-mixer2", DEVICE2, METHOD2) + "]}", CommandPolicy.class);
        ledgerDir = tmp.resolve("ledger");
        plant = new FakePlant(clock);
    }

    static String rule(String id, String device, String method) {
        return "{\"id\":\"" + id + "\",\"principal\":\"agent\",\"target\":{\"group\":\"" + GROUP + "\",\"edge\":\"" + EDGE
                + "\",\"device\":\"" + device + "\"},\"command\":\"" + method + "\",\"constraint\":{\"type\":\"Double\",\"min\":0.0,\"max\":100.0}}";
    }

    void grants(boolean operatorMayCoSign) throws Exception {
        List<String> rules = new ArrayList<>(List.of(
                "{\"id\":\"publish-map\",\"principal\":\"proposer\",\"action\":\"publish\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line1\"}",
                "{\"id\":\"approve-map\",\"principal\":\"approver\",\"action\":\"approve\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line1\"}",
                "{\"id\":\"agent-proposes\",\"principal\":\"agent\",\"action\":\"propose_command\",\"target\":\"command\",\"kind\":\"method\",\"ref\":\"line1\"}"));
        if (operatorMayCoSign) {
            rules.add("{\"id\":\"operator-co-signs\",\"principal\":\"operator\",\"action\":\"approve_command\",\"target\":\"command\",\"kind\":\"method\",\"ref\":\"line1\"}");
        }
        Files.writeString(registry.resolve("identity/activation-policy.json"),
                "{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":[" + String.join(",", rules) + "]}");
    }

    NcmdOpcUaBridge bridge(boolean logOnly, CommandLedger ledger, boolean identity) {
        return new NcmdOpcUaBridge(GROUP, EDGE, policy, plant, null, null, null, logOnly, new EdgeHealth(), 1, 8,
                false, 16, null, ledger, false, new NcmdOpcUaBridge.MethodPath(registry, new OpaMethodAuthorizer(), clock, identity));
    }
    NcmdOpcUaBridge bridge(boolean logOnly, CommandLedger ledger) { return bridge(logOnly, ledger, true); }
    NcmdOpcUaBridge bridge() { return bridge(false, new CommandLedger(ledgerDir, clock)); }

    /** An agent-signed statement as vor-propose writes it; {@code coSign} adds the operator's signature over the same bytes. */
    JsonNode envelope(double value, boolean coSign, Consumer<ObjectNode> edit) throws Exception {
        return envelope(1, value, coSign, edit);
    }
    /** {@code mixer} picks whose evidence the statement carries: the pin and the binding that mixer's released read binding names. */
    JsonNode envelope(int mixer, double value, boolean coSign, Consumer<ObjectNode> edit) throws Exception {
        byte[] headBytes = Files.readAllBytes(registry.resolve("mappings/heads/line1.json"));
        JsonNode head = JSON.readTree(headBytes);
        String file = "mappings/releases/vor-read/1.0.0/payload/data/" + (mixer == 1 ? "vor-read-binding.json" : "vor-read-binding-mixer2.json");
        JsonNode released = JSON.readTree(Files.readAllBytes(registry.resolve(file)));
        ObjectNode answer = object();
        ObjectNode ans = answer.putObject("answer");
        ans.putObject("pin").put("stream_id", "line1").put("release_id", text(head, "id"))
                .put("version", text(head, "version")).put("release_sha256", text(head, "sha256"))
                .put("file", mixer == 1 ? "payload/mappings/0.json" : "payload/mappings/1.json").put("field_id", mixer == 1 ? "temp" : "temp-mixer2");
        ObjectNode binding = ans.putObject("binding");
        for (String f : List.of("group", "edge", "device", "metric")) binding.put(f, text(released, f));
        binding.set("governedDefinitionRef", released.path("governedDefinitionRef").deepCopy());
        binding.putObject("source").put("file", file).put("sha256", sha(Files.readAllBytes(registry.resolve(file))));
        answer.putObject("verdict").put("usable", true);
        byte[] evidence = JSON.writeValueAsBytes(answer);
        ObjectNode s = object().put("_type", CommandProposal.STATEMENT);
        ArrayNode sub = s.putArray("subject");
        sub.add(object().put("name", "heads/line1.json").set("digest", object().put("sha256", sha(headBytes))));
        sub.add(object().put("name", "releases/vor-read/1.0.0/release.json").set("digest", object().put("sha256", text(head, "sha256"))));
        sub.add(object().put("name", "evidence").set("digest", object().put("sha256", sha(evidence))));
        s.put("predicateType", CommandProposal.PREDICATE);
        ObjectNode p = s.putObject("predicate");
        p.put("cmdId", UUID.randomUUID().toString()).put("streamId", "line1");
        p.putObject("target").put("group", GROUP).put("edge", EDGE).put("device", mixer == 1 ? DEVICE : DEVICE2);
        ObjectNode m = p.putObject("method");
        m.put("objectNodeId", mixer == 1 ? OBJECT : OBJECT2).put("methodNodeId", mixer == 1 ? METHOD : METHOD2);
        m.putArray("inputs").addObject().put("name", "targetTemperature").put("type", "Double").put("value", value);
        p.putObject("validity").put("notBefore", clock.now.minusSeconds(60).toString()).put("notAfter", clock.now.plusSeconds(600).toString());
        p.put("proposedBy", "agent").put("approvedBy", "operator");
        p.putObject("evidence").put("mediaType", "application/json").put("base64", Base64.getEncoder().encodeToString(evidence));
        edit.accept(p);
        byte[] payload = JSON.writeValueAsBytes(s);
        byte[] pae = Dsse.pae(Dsse.IN_TOTO, payload);
        List<Dsse.Signature> sigs = new ArrayList<>(List.of(new Dsse.Signature("agent", Ed25519Keys.sign(pae, keys.get("agent").getPrivate()))));
        if (coSign) sigs.add(new Dsse.Signature("operator", Ed25519Keys.sign(pae, keys.get("operator").getPrivate())));
        return Dsse.envelope(Dsse.IN_TOTO, payload, sigs);
    }
    JsonNode approved(double value) throws Exception { return envelope(value, true, p -> {}); }
    static String cmdId(JsonNode env) throws Exception {
        return text(JSON.readTree(Base64.getDecoder().decode(text(env, "payload"))).path("predicate"), "cmdId");
    }

    static SparkplugBPayload ncmd(JsonNode env, String metric, String op) throws Exception {
        var props = new PropertySetBuilder().addProperty("op", new PropertyValue(PropertyDataType.String, op)).createPropertySet();
        return new SparkplugBPayloadBuilder().setUuid(cmdId(env)).setTimestamp(new Date())
                .addMetric(new MetricBuilder(metric, MetricDataType.String, JSON.writeValueAsString(env)).properties(props).createMetric())
                .createPayload();
    }
    static SparkplugBPayload ncmd(JsonNode env) throws Exception { return ncmd(env, NcmdOpcUaBridge.METHOD_METRIC, "method"); }

    static void refused(NcmdResponse r, String code) {
        assertFalse(r.ok(), r.detail());
        assertTrue(r.detail().startsWith("denied: " + code), "expected " + code + ", got: " + r.detail());
    }
    List<CommandLedgerEntry> entries() throws Exception { return new CommandLedger(ledgerDir, clock).readCurrent(GROUP, EDGE); }

    @Test void anApprovedProposalIsCalledOnceAndItsReservationOutlivesTheBridge() throws Exception {
        JsonNode env = approved(42.0);
        NcmdResponse r = bridge().handle(NCMD, ncmd(env));
        assertTrue(r.ok(), r.detail());
        assertEquals(cmdId(env), r.cmdId(), "the answer correlates by the proposal's cmdId");
        assertEquals("42.0", r.value());
        assertEquals(1, plant.calls);
        assertEquals(List.of(TEMP), plant.sampled, "the precondition is the release's source for the evidence field");
        List<CommandLedgerEntry> e = entries();
        assertEquals(2, e.size());
        assertEquals("reserved", e.get(0).event().outcome());
        assertEquals("applied", e.get(1).event().outcome());
        assertEquals("agent", e.get(0).event().subject());

        refused(bridge().handle(NCMD, ncmd(env)), "command.replay");
        refused(bridge().handle(NCMD, ncmd(env)), "command.replay");
        assertEquals(1, plant.calls, "a reserved cmdId is never called again, by this bridge or a new one");
    }

    @Test void refusalsBeforeTheReservationLeaveTheCmdIdFree() throws Exception {
        JsonNode env = approved(42.0);
        NcmdOpcUaBridge b = bridge();
        refused(b.handle("bifrost/" + GROUP + "/QUERY/" + EDGE, ncmd(env)), "command.malformed");
        refused(b.handle(NCMD, ncmd(env, NcmdOpcUaBridge.METHOD_METRIC, "write")), "command.malformed");
        SparkplugBPayload two = ncmd(env);
        two.addMetric(new MetricBuilder("extra", MetricDataType.String, "x").createMetric());
        refused(b.handle(NCMD, two), "command.malformed");
        SparkplugBPayload otherUuid = ncmd(env);
        otherUuid.setUuid("00000000-0000-4000-8000-000000000000");
        refused(b.handle(NCMD, otherUuid), "command.malformed");
        SparkplugBPayload noUuid = ncmd(env);
        noUuid.setUuid(null);
        refused(b.handle(NCMD, noUuid), "command.malformed");
        refused(b.handle(NCMD, ncmd(envelope(42.0, false, p -> {}))), "command.signature");
        refused(b.handle(NCMD, ncmd(envelope(42.0, true, p -> ((ObjectNode) p.get("target")).put("edge", "other-edge")))), "command.malformed");
        plant.good = false;
        refused(b.handle(NCMD, ncmd(env)), "command.precondition");
        plant.good = true;
        plant.ageMs = 5001;
        refused(b.handle(NCMD, ncmd(env)), "command.precondition");
        plant.ageMs = 1000;
        clock.now = clock.now.plusSeconds(600);
        refused(b.handle(NCMD, ncmd(env)), "command.window");
        clock.now = clock.now.minusSeconds(600);
        assertEquals(0, plant.calls);
        assertTrue(entries().stream().allMatch(x -> "denied".equals(x.event().outcome())), "every refusal is an audit entry, none a reservation");

        assertTrue(b.handle(NCMD, ncmd(env)).ok(), "the same cmdId still executes: nothing above consumed it");
        assertEquals(1, plant.calls);
    }

    @Test void eachMixerIsCalledThroughItsOwnLink() throws Exception {
        NcmdResponse r = bridge().handle(NCMD, ncmd(envelope(2, 42.0, true, p -> {})));
        assertTrue(r.ok(), r.detail());
        assertEquals(List.of(OBJECT2 + ".Temp"), plant.sampled, "the precondition is mixer2's own released source");
        assertEquals(1, plant.calls);
    }

    @Test void mixer1EvidenceCannotReachMixer2sMethod() throws Exception {
        NcmdResponse r = bridge().handle(NCMD, ncmd(envelope(1, 42.0, true, p -> {
            ((ObjectNode) p.get("target")).put("device", DEVICE2);
            ((ObjectNode) p.get("method")).put("objectNodeId", OBJECT2).put("methodNodeId", METHOD2);
        })));
        refused(r, "command.link.mismatch");
        assertTrue(r.detail().contains("binding.source"), r.detail());
        refused(bridge().handle(NCMD, ncmd(envelope(1, 42.0, true, p -> ((ObjectNode) p.get("target")).put("device", "Line1/Mixer1")))),
                "command.link.missing");
        refused(bridge().handle(NCMD, ncmd(envelope(1, 42.0, true, p -> ((ObjectNode) p.get("method")).put("objectNodeId", OBJECT2)))),
                "command.link.mismatch");
        assertEquals(0, plant.calls);
        assertTrue(plant.sampled.isEmpty(), "refused before the precondition reads the plant");
        assertTrue(entries().stream().allMatch(x -> "denied".equals(x.event().outcome())));
    }

    @Test void theOpaMethodTableComesFromTheLinkAndThePolicyRule() throws Exception {
        policy = AclMapperFactory.create().readValue("{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":["
                + rule("set-temperature", DEVICE, METHOD).replace(",\"max\":100.0", "") + "]}", CommandPolicy.class);
        NcmdResponse r = bridge().handle(NCMD, ncmd(approved(42.0)));
        refused(r, "command.opa.denied");
        assertTrue(r.detail().contains("method"), "an open bound leaves the Method out of the table: " + r.detail());
        assertEquals(0, plant.calls);
    }

    @Test void bothPoliciesMustAllow() throws Exception {
        refused(bridge().handle(NCMD, ncmd(approved(150.0))), "command.policy.denied");
        grants(false);
        NcmdResponse r = bridge().handle(NCMD, ncmd(approved(42.0)));
        refused(r, "command.opa.denied");
        assertTrue(r.detail().contains("grant.approve"), r.detail());
        assertEquals(0, plant.calls);
    }

    @Test void logOnlyDoesNotApplyToTheMethodPath() throws Exception {
        refused(bridge(true, new CommandLedger(ledgerDir, clock)).handle(NCMD, ncmd(approved(150.0))), "command.policy.denied");
        assertEquals(0, plant.calls, "a would-deny on the Method path is a deny");
    }

    @Test void theLedgerIsRequired() throws Exception {
        refused(bridge(false, null).handle(NCMD, ncmd(approved(42.0))), "command.ledger.required");
        // A regular file where the edge's segment directory must be: the reservation cannot be written.
        Files.createDirectories(ledgerDir.resolve("commands/Bifrost-Line1"));
        Files.writeString(ledgerDir.resolve("commands/Bifrost-Line1/recipe-edge-cmd"), "not a directory");
        refused(bridge().handle(NCMD, ncmd(approved(42.0))), "command.ledger.required");
        assertEquals(0, plant.calls);
    }

    @Test void anAnonymousEdgeRefusesEveryMethodBeforeTheReservation() throws Exception {
        JsonNode env = approved(42.0);
        refused(bridge(false, new CommandLedger(ledgerDir, clock), false).handle(NCMD, ncmd(env)), "command.identity.required");
        assertEquals(0, plant.calls);
        assertTrue(plant.sampled.isEmpty(), "refused before the precondition reads the plant");
        assertTrue(entries().stream().allMatch(x -> "denied".equals(x.event().outcome())), "a refusal, not a reservation");
        assertTrue(bridge().handle(NCMD, ncmd(env)).ok(), "the cmdId is still free for an edge with an identity");
        assertEquals(1, plant.calls);
    }

    @Test void aFailedOrUnconfirmedCallStillConsumesTheCmdId() throws Exception {
        plant.methodOk = false;
        JsonNode failed = approved(42.0);
        NcmdResponse r = bridge().handle(NCMD, ncmd(failed));
        assertFalse(r.ok());
        assertTrue(r.detail().startsWith("failed: command.method.failed (method-failed)"), r.detail());
        plant.methodOk = null;
        JsonNode lost = approved(43.0);
        assertTrue(bridge().handle(NCMD, ncmd(lost)).detail().startsWith("failed: command.method.failed (unknown)"));
        plant.methodOk = true;
        refused(bridge().handle(NCMD, ncmd(failed)), "command.replay");
        refused(bridge().handle(NCMD, ncmd(lost)), "command.replay");
        assertEquals(2, plant.calls, "never retried: a new attempt needs a new proposal");
        assertEquals(List.of("reserved", "method-failed", "reserved", "unknown", "denied", "denied"),
                entries().stream().map(x -> x.event().outcome()).toList());
    }

    /** The bundle as contract 2.25.0 published it: links that name no server, and no certificate artifact. */
    static void legacy(Path bundle) throws Exception {
        for (String l : List.of("command-bindings/mixer1-set-temperature.json", "command-bindings/mixer2-set-temperature.json")) {
            ObjectNode d = (ObjectNode) read(bundle.resolve(l));
            d.put("schemaVersion", "2.25.0").remove("endpointRef");
            Files.write(bundle.resolve(l), bytes(d));
        }
        ObjectNode p = (ObjectNode) read(bundle.resolve("proposal.json"));
        p.put("schemaVersion", "2.25.0");
        ArrayNode kept = JSON.createArrayNode();
        for (JsonNode e : p.path("files")) if (!text(e, "id").equals("server-certificate-sim")) kept.add(e);
        p.set("files", kept);
        Files.delete(bundle.resolve("evidence/server-certificate-sim.json"));
        Files.delete(bundle.resolve("data/server-certificate-sim.der"));
        for (JsonNode e : kept) ((ObjectNode) e).put("sha256", sha(bundle.resolve(text(e, "path"))));
        Files.write(bundle.resolve("proposal.json"), bytes(p));
        ObjectNode sub = (ObjectNode) read(bundle.resolve("submission.json"));
        String digest = sha(bundle.resolve("proposal.json"));
        sub.put("proposalSha256", digest).put("workspaceSha256", digest);
        Files.write(bundle.resolve("submission.json"), bytes(sub));
    }

    // endpointRef (2.26.0): the session is compared with the link after the precondition and again on the calling client.

    @Test void aServerTheLinkDoesNotNameIsRefusedBeforeTheReservation() throws Exception {
        JsonNode env = approved(42.0);
        NcmdOpcUaBridge b = bridge();
        // another server whose certificate the trust list would accept: trusted is not authorized
        plant.serverCertificate = der("server-certificates/sim-b.der");
        refused(b.handle(NCMD, ncmd(env)), "command.link.endpoint: certificate ");
        plant.serverCertificate = der("mapping-fixtures/vor-read/data/server-certificate-sim.der");
        plant.serverApplicationUri = "urn:bifrost:opcua:other-server";
        refused(b.handle(NCMD, ncmd(env)), "command.link.endpoint: server.applicationUri");
        plant.serverCertificate = null;
        plant.serverApplicationUri = SIM_URI;
        refused(b.handle(NCMD, ncmd(env)), "command.link.endpoint: certificate none");
        assertEquals(0, plant.calls);
        assertEquals(3, plant.sampled.size(), "compared after the precondition read, which opens the session");
        assertTrue(entries().stream().allMatch(x -> "denied".equals(x.event().outcome())), "a refusal, not a reservation");

        plant.serverCertificate = der("mapping-fixtures/vor-read/data/server-certificate-sim.der");
        assertTrue(b.handle(NCMD, ncmd(env)).ok(), "the same cmdId executes on the linked server: nothing above consumed it");
        assertEquals(1, plant.calls);
    }

    @Test void aReconnectToAnotherServerBeforeTheCallIsRefusedAndConsumesTheCmdId() throws Exception {
        JsonNode env = approved(42.0);
        plant.reconnectTo = der("server-certificates/sim-b.der");
        NcmdResponse r = bridge().handle(NCMD, ncmd(env));
        refused(r, "command.link.endpoint: certificate " + yggdrasil.bifrost.core.mapping.ServerCertificates.sha1(plant.reconnectTo));
        assertEquals(0, plant.calls, "not called on the server it reconnected to");
        assertEquals(List.of("reserved", "denied"), entries().stream().map(x -> x.event().outcome()).toList());
        plant.reconnectTo = null;
        plant.serverCertificate = der("mapping-fixtures/vor-read/data/server-certificate-sim.der");
        refused(bridge().handle(NCMD, ncmd(env)), "command.replay");
        assertEquals(0, plant.calls, "never retried");
    }

    @Test @Tag("legacy") void aLinkThatNamesNoServerIsRefusedBeforeThePlantIsRead() throws Exception {
        JsonNode env = approved(42.0);
        refused(bridge().handle(NCMD, ncmd(env)), "command.link.endpoint: missing");
        assertEquals(0, plant.calls);
        assertTrue(plant.sampled.isEmpty(), "refused at admission");
        assertTrue(entries().stream().allMatch(x -> "denied".equals(x.event().outcome())));
    }

    @Test void aLedgerThatLostItsEndLetsNoCommandThroughUntilItIsBack() throws Exception {
        Path identity = tmp.resolve("edge-identity");
        yggdrasil.bifrost.core.command.LedgerSeal.seal(identity, ledgerDir, GROUP, EDGE, null, clock);
        clock.now = clock.now.plusSeconds(120);
        var key = yggdrasil.bifrost.core.command.LedgerKey.load(identity, GROUP, EDGE);
        JsonNode env = approved(42.0);
        try (CommandLedger ledger = new CommandLedger(ledgerDir, clock, key)) {
            assertTrue(bridge(false, ledger).handle(NCMD, ncmd(env)).ok());
        }
        // The bridge stamps outcomes with the machine's own time, so the two entries are in two segments.
        Map<Path, byte[]> whole = new LinkedHashMap<>();
        try (var files = Files.list(CommandLedger.directory(ledgerDir, GROUP, EDGE))) {
            for (Path p : files.filter(p -> p.toString().endsWith(".jsonl")).toList()) whole.put(p, Files.readAllBytes(p));
        }
        for (Path p : whole.keySet()) Files.write(p, new byte[0]);
        try (CommandLedger ledger = new CommandLedger(ledgerDir, clock, key)) {
            NcmdOpcUaBridge b = bridge(true, ledger);
            refused(b.handle(NCMD, ncmd(env)), "command.ledger.untrusted: command.ledger.behind-head");
            refused(b.handle(NCMD, ncmd(approved(43.0))), "command.ledger.untrusted: command.ledger.behind-head");
            assertEquals(1, plant.calls, "neither the lost command again nor a new one, log-only or not");
            for (var p : whole.entrySet()) Files.write(p.getKey(), p.getValue());
            refused(b.handle(NCMD, ncmd(env)), "command.replay");
            assertTrue(b.handle(NCMD, ncmd(approved(43.0))).ok());
        }
    }
}
