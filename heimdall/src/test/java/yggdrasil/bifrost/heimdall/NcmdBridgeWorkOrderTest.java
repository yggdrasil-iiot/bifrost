package yggdrasil.bifrost.heimdall;

import static org.junit.jupiter.api.Assertions.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import yggdrasil.bifrost.core.acl.AclMapperFactory;
import yggdrasil.bifrost.core.acl.CommandPolicy;
import yggdrasil.bifrost.core.acl.opa.OpaMethodAuthorizer;
import yggdrasil.bifrost.core.command.CommandLedger;
import yggdrasil.bifrost.core.command.CommandLedgerEntry;
import yggdrasil.bifrost.core.command.WorkOrderCommand;
import yggdrasil.bifrost.core.identity.AuthorizedKey;
import yggdrasil.bifrost.core.identity.Dsse;
import yggdrasil.bifrost.core.identity.Ed25519Keys;
import yggdrasil.bifrost.core.mapping.MappingRegistry;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A command that needs a work order (v3), through the real bridge, registry, ledger and compiled OPA policy with a fake
 * plant: line 2's nutrunner may select a joining process only for the unit the execution system ordered it for, while that
 * unit stands there. Each refusal changes one thing in a command that is otherwise admitted.
 */
class NcmdBridgeWorkOrderTest {
    static final String GROUP = "Bifrost:Line2", EDGE = "joining-edge-cmd", NCMD = "spBv1.0/" + GROUP + "/NCMD/" + EDGE;
    static final String TOOL = "nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1";
    static final String OBJECT = TOOL + "/JoiningProcessManagement", METHOD = OBJECT + ".SelectJoiningProcess";
    static final String DEVICE = "synthetic-site:line2:station1:nutrunner1", ISSUER = "urn:sindri:line2";
    static final String UNIT = "UNIT0000000000002", VISIT = "visit-7", PROCESS = "TP-17";

    /** Nutrunner 1 with a unit on it. */
    static final class FakeTool implements Applier {
        final NcmdBridgeMethodTest.MovableClock clock;
        final Map<String, Object> values = new HashMap<>(Map.of(TOOL + ".UnitId", UNIT, TOOL + ".VisitId", VISIT, TOOL + ".VisitPresent", true));
        boolean good = true;
        long ageMs = 200;
        long status = 0;
        int reads;
        final List<String> selected = new ArrayList<>();
        boolean observable = true;

        FakeTool(NcmdBridgeMethodTest.MovableClock clock) { this.clock = clock; }
        @Override public Peer peer() {
            return new Peer(NcmdBridgeMethodTest.der("mapping-fixtures/vor-read/data/server-certificate-sim.der"), NcmdBridgeMethodTest.SIM_URI);
        }
        @Override public ReadBack read(String nodeId) { throw new AssertionError("not read one by one"); }
        @Override public double readDouble(String nodeId) { throw new AssertionError("no number is read"); }
        @Override public Result write(String nodeId, double value) { throw new AssertionError("never writes"); }
        @Override public Result call(String t, String d, long ms) { throw new AssertionError("never triggers"); }
        @Override public MethodResult method(String o, String m, double in, Function<Peer, String> e) { throw new AssertionError("not a setpoint"); }
        @Override public List<Sample> samples(List<String> nodeIds) {
            reads++;
            return nodeIds.stream().map(n -> new Sample(values.get(n), good, clock.now.minusMillis(ageMs))).toList();
        }
        @Override public List<yggdrasil.bifrost.core.command.ObservedValue> observe(List<String> nodeIds) throws Exception {
            if (!observable) throw new java.io.IOException("no answer");
            return nodeIds.stream().map(n -> new yggdrasil.bifrost.core.command.ObservedValue(n, "after " + selected.size(), "String", 0L, null, null, "now")).toList();
        }
        @Override public MethodResult selectJoiningProcess(String object, String method, String process, Function<Peer, String> endpoint) throws Exception {
            assertEquals(List.of(OBJECT, METHOD), List.of(object, method));
            String refused = endpoint.apply(peer());
            if (refused != null) throw new EndpointRefused(refused);
            selected.add(process);
            return new MethodResult(status == 0, String.valueOf(status), "status " + status);
        }
    }

    @TempDir Path tmp;
    Path registry, ledgerDir;
    final Map<String, KeyPair> keys = new LinkedHashMap<>();
    final NcmdBridgeMethodTest.MovableClock clock = new NcmdBridgeMethodTest.MovableClock();
    FakeTool tool;
    CommandPolicy policy;

    @BeforeEach void setup() throws Exception {
        Path bundle = tmp.resolve("bundle");
        bundle(bundle);
        registry = tmp.resolve("registry");
        Files.createDirectories(registry.resolve("identity"));
        StringBuilder lines = new StringBuilder();
        for (String who : List.of("proposer", "approver", "line-controller", "operator", "sindri")) {
            KeyPair kp = Ed25519Keys.generate();
            keys.put(who, kp);
            Files.writeString(tmp.resolve(who + ".key"), Ed25519Keys.privateKeyB64(kp.getPrivate()));
            lines.append(JSON.writeValueAsString(new AuthorizedKey(who, Ed25519Keys.publicKeyB64(kp.getPublic())))).append('\n');
        }
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"), lines);
        grants(ISSUER);
        var service = new MappingRegistry(registry, clock, () -> {});
        service.approve(bundle, "approval-1", "proposer", tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"));
        service.publish(bundle, "line2-joining", "1.0.0", "approval-1", new MappingRegistry.HeadSigners("proposer",
                tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"), Duration.ofDays(90)));
        policy("\"type\":\"String\",\"allowed\":[\"TP-10\",\"TP-17\"]");
        ledgerDir = tmp.resolve("ledger");
        tool = new FakeTool(clock);
    }

    /** The line 2 fixture raised to contract 2.31.0 with nutrunner 1's link, as core's own tests publish it. */
    static void bundle(Path bundle) throws Exception {
        Path fixtures = Path.of("../core/src/test/resources/mapping-fixtures"), line2 = fixtures.resolve("attribution-plc-stamped");
        try (var walk = Files.walk(line2)) {
            for (Path p : walk.toList()) {
                Path q = bundle.resolve(line2.relativize(p).toString());
                if (Files.isDirectory(p)) Files.createDirectories(q); else Files.copy(p, q);
            }
        }
        byte[] der = NcmdBridgeMethodTest.der("mapping-fixtures/vor-read/data/server-certificate-sim.der");
        Files.write(bundle.resolve("data/server-certificate-sim.der"), der);
        ObjectNode certificate = (ObjectNode) read(fixtures.resolve("vor-read/evidence/server-certificate-sim.json"));
        ((ArrayNode) certificate.withArray("scope").removeAll()).add("nutrunner1");
        ObjectNode link = object().put("kind", "command-binding").put("schemaVersion", "2.31.0").put("id", "nutrunner1-select").put("version", "1.0.0");
        link.putObject("equipmentRef").put("id", "line2-plant").put("version", "1.0.0").put("equipmentInstanceId", "nutrunner1");
        link.putObject("command").put("group", GROUP).put("edge", EDGE);
        link.putObject("method").put("objectNodeId", OBJECT).put("methodNodeId", METHOD).put("callForm", "opc-40450-1-select-joining-process");
        ObjectNode entry = link.putObject("endpointRef").put("applicationUri", NcmdBridgeMethodTest.SIM_URI).putArray("certificates").addObject();
        entry.put("thumbprintSha1", yggdrasil.bifrost.core.mapping.ServerCertificates.sha1(der));
        entry.putObject("certificateRef").put("id", text(certificate, "id")).put("version", text(certificate, "version"));
        link.putObject("workOrder").put("issuer", ISSUER);
        ObjectNode visit = link.putObject("visit");
        visit.putObject("mappingSetRef").put("id", "nutrunner1-mapping").put("version", "1.0.0");
        visit.put("unitMappingId", "nutrunner1-unit").put("visitMappingId", "nutrunner1-visit").put("presentMappingId", "nutrunner1-present");
        link.put("maxValiditySeconds", 30);
        link.putArray("evidenceRefs").addObject().put("artifactId", "manual-line2").putObject("locator").put("kind", "text-line").put("line", 3);
        ObjectNode p = (ObjectNode) read(bundle.resolve("proposal.json"));
        p.put("schemaVersion", "2.31.0");
        for (var e : Map.of("evidence/server-certificate-sim.json", certificate, "command-bindings/nutrunner1-select.json", link).entrySet()) {
            Files.createDirectories(bundle.resolve(e.getKey()).getParent());
            Files.write(bundle.resolve(e.getKey()), bytes(e.getValue()));
            ((ArrayNode) p.path("files")).addObject().put("path", e.getKey()).put("kind", text(e.getValue(), "kind"))
                    .put("id", text(e.getValue(), "id")).put("version", text(e.getValue(), "version")).put("sha256", "");
        }
        for (JsonNode f : p.path("files")) ((ObjectNode) f).put("sha256", sha(bundle.resolve(text(f, "path"))));
        Files.write(bundle.resolve("proposal.json"), bytes(p));
        ObjectNode sub = (ObjectNode) read(bundle.resolve("submission.json"));
        String digest = sha(bundle.resolve("proposal.json"));
        Files.write(bundle.resolve("submission.json"), bytes(sub.put("proposalSha256", digest).put("workspaceSha256", digest)));
    }

    /** The operator may approve commands and sindri may attest work orders, for one issuer: neither right gives the other. */
    void grants(String issuer) throws Exception {
        List<String> rules = new ArrayList<>();
        for (String[] g : new String[][]{{"proposer", "publish", "mapping-publication", "mapping-release"}, {"approver", "approve", "mapping-publication", "mapping-release"},
                {"line-controller", "propose_command", "command", "method"}, {"operator", "approve_command", "command", "method"},
                {"sindri", "attest_work_order", "work-order", issuer}}) {
            rules.add("{\"id\":\"" + g[0] + "\",\"principal\":\"" + g[0] + "\",\"action\":\"" + g[1] + "\",\"target\":\"" + g[2] + "\",\"kind\":\"" + g[3] + "\",\"ref\":\"line2\"}");
        }
        Files.writeString(registry.resolve("identity/activation-policy.json"), "{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":[" + String.join(",", rules) + "]}");
    }

    void policy(String constraint) throws Exception {
        policy = AclMapperFactory.create().readValue("{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":[{\"id\":\"select-process\",\"principal\":\"line-controller\","
                + "\"target\":{\"group\":\"" + GROUP + "\",\"edge\":\"" + EDGE + "\",\"device\":\"" + DEVICE + "\"},\"command\":\"" + METHOD
                + "\",\"constraint\":{" + constraint + "}}]}", CommandPolicy.class);
    }

    NcmdOpcUaBridge bridge() {
        return new NcmdOpcUaBridge(GROUP, EDGE, policy, tool, null, null, null, false, new EdgeHealth(), 1, 8, false, 16, null,
                new CommandLedger(ledgerDir, clock), false, new NcmdOpcUaBridge.MethodPath(registry, new OpaMethodAuthorizer(), clock, true));
    }

    static ObjectNode permit() {
        ObjectNode e = object().put("specversion", "1.0").put("id", "00000007-permit").put("source", ISSUER).put("type", "sindri.work-permit.recorded")
                .put("time", "2026-11-02T10:00:00Z").put("datacontenttype", "application/json").put("dataschema", WorkOrderCommand.PERMIT_SCHEMA);
        e.putObject("data").put("orderId", "WO-002").put("unitId", UNIT).put("equipment", DEVICE).put("joiningProcessId", PROCESS).put("arrivalEventId", "sindri-00000003");
        return e;
    }

    /** A command signed by the line controller and, unless null, by {@code coSigner}; {@code permit} null leaves the evidence out. */
    JsonNode command(ObjectNode permit, String coSigner, String approvedBy, Consumer<ObjectNode> edit) throws Exception {
        byte[] head = Files.readAllBytes(registry.resolve("mappings/heads/line2.json"));
        ObjectNode s = object().put("_type", "https://in-toto.io/Statement/v1").put("predicateType", WorkOrderCommand.PREDICATE);
        ArrayNode subject = s.putArray("subject");
        subject.addObject().put("name", "heads/line2.json").putObject("digest").put("sha256", sha(head));
        subject.addObject().put("name", "releases/line2-joining/1.0.0/release.json").putObject("digest").put("sha256", text(JSON.readTree(head), "sha256"));
        ObjectNode p = s.putObject("predicate").put("cmdId", UUID.randomUUID().toString()).put("streamId", "line2");
        p.putObject("target").put("group", GROUP).put("edge", EDGE).put("device", DEVICE);
        p.putObject("method").put("objectNodeId", OBJECT).put("methodNodeId", METHOD).put("joiningProcessId", PROCESS);
        p.put("visitId", VISIT);
        p.putObject("validity").put("notBefore", clock.now.minusSeconds(5).toString()).put("notAfter", clock.now.plusSeconds(25).toString());
        p.put("proposedBy", "line-controller").put("approvedBy", approvedBy);
        if (permit == null) {
            p.putNull("evidence");
        } else {
            byte[] bytes = JSON.writeValueAsBytes(permit);
            subject.addObject().put("name", "evidence").putObject("digest").put("sha256", sha(bytes));
            p.putObject("evidence").put("mediaType", WorkOrderCommand.PERMIT_MEDIA_TYPE).put("base64", Base64.getEncoder().encodeToString(bytes));
        }
        edit.accept(p);
        byte[] payload = JSON.writeValueAsBytes(s), pae = Dsse.pae(Dsse.IN_TOTO, payload);
        List<Dsse.Signature> sigs = new ArrayList<>();
        for (String who : coSigner == null ? List.of("line-controller") : List.of("line-controller", coSigner)) {
            sigs.add(new Dsse.Signature(who, Ed25519Keys.sign(pae, keys.get(who).getPrivate())));
        }
        return Dsse.envelope(Dsse.IN_TOTO, payload, sigs);
    }
    JsonNode ordered(Consumer<ObjectNode> edit) throws Exception { return command(permit(), "sindri", "sindri", edit); }
    JsonNode ordered() throws Exception { return ordered(p -> {}); }

    NcmdResponse send(JsonNode envelope) throws Exception { return bridge().handle(NCMD, NcmdBridgeMethodTest.ncmd(envelope)); }
    void refused(JsonNode envelope, String code) throws Exception {
        NcmdBridgeMethodTest.refused(send(envelope), code);
        assertEquals(List.of(), tool.selected, "nothing reached the tool");
        List<CommandLedgerEntry> e = entries();
        assertEquals("denied", e.get(e.size() - 1).event().outcome());
        assertTrue(e.get(e.size() - 1).event().reason().startsWith(code), "the ledger says why: " + e.get(e.size() - 1).event().reason());
    }
    List<CommandLedgerEntry> entries() throws Exception { return new CommandLedger(ledgerDir, clock).readCurrent(GROUP, EDGE); }

    /** The callback thread must return: the publish it would wait for is acknowledged on that same thread. */
    @Test void anOverloadIsAnsweredWithoutHoldingTheCallbackThread() throws Exception {
        NcmdOpcUaBridge b = bridge();   // one stripe, eight places
        var answers = new java.util.concurrent.atomic.AtomicInteger();
        var free = new java.util.concurrent.CountDownLatch(1);
        var publishers = java.util.concurrent.ConcurrentHashMap.<String>newKeySet();
        b.outbound((topic, payload, qos, retained) -> {
            publishers.add(Thread.currentThread().getName());
            free.await();
            answers.incrementAndGet();
        });
        try {
            byte[] raw = new org.eclipse.tahu.message.SparkplugBPayloadEncoder().getBytes(NcmdBridgeMethodTest.ncmd(ordered()), false);
            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
                Thread.currentThread().setName("callback");
                for (int i = 0; i < 20; i++) b.messageArrived(NCMD, new org.eclipse.paho.client.mqttv3.MqttMessage(raw));
            });
            free.countDown();
            long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while (answers.get() < 20 && System.nanoTime() < end) Thread.sleep(20);
            assertEquals(20, answers.get(), "applied, refused or overloaded, every command is answered");
            assertFalse(publishers.contains("callback"), publishers.toString());
        } finally {
            free.countDown();
            b.close();
        }
    }

    /** Signed commands share one metric name; the queue they wait in is their device's. */
    @Test void aSignedCommandQueuesWithItsOwnDevice() throws Exception {
        String one = NcmdOpcUaBridge.stripeKey(NcmdBridgeMethodTest.ncmd(ordered()));
        assertEquals(one, NcmdOpcUaBridge.stripeKey(NcmdBridgeMethodTest.ncmd(ordered())), "two commands for one device keep their order");
        assertTrue(one.endsWith("|" + DEVICE), one);
        String other = NcmdOpcUaBridge.stripeKey(NcmdBridgeMethodTest.ncmd(ordered(p -> p.withObject("/target").put("device", DEVICE + "2"))));
        assertNotEquals(one, other);
        assertEquals(NcmdOpcUaBridge.METHOD_METRIC, NcmdOpcUaBridge.stripeKey(NcmdBridgeMethodTest.ncmd(object().put("payload", Base64.getEncoder().encodeToString("{}".getBytes())))));
    }

    @Test void anOrderedProcessIsSelectedOnceForTheUnitThatStandsThere() throws Exception {
        JsonNode env = ordered();
        NcmdResponse r = send(env);
        assertTrue(r.ok(), r.detail());
        assertEquals(List.of(PROCESS), tool.selected);
        assertEquals(1, tool.reads, "unit, visit and presence come from one Read");
        assertEquals(List.of("reserved", "applied"), entries().stream().map(x -> x.event().outcome()).toList());
        assertEquals(PROCESS, entries().get(0).event().value());
        assertEquals("line-controller", entries().get(0).event().subject());
        NcmdBridgeMethodTest.refused(send(env), "command.replay");
        assertEquals(1, tool.selected.size());
    }

    /** A 2.32.0 link names what the Method changes, and the ledger holds it from before and after the call. */
    @Test void whatTheMethodChangesIsRecordedAroundTheCall() throws Exception {
        assertTrue(send(ordered()).ok());
        assertTrue(entries().stream().allMatch(e -> e.event().observed() == null), "a 2.31.0 link does not say, so nothing is claimed");
        declareEffects();
        assertTrue(send(ordered()).ok());
        List<CommandLedgerEntry> e = entries();
        assertEquals(List.of(TOOL + ".Running", "after 1"), observed(e.get(2)));
        assertEquals(List.of(TOOL + ".Running", "after 2"), observed(e.get(3)));
        tool.observable = false;
        assertTrue(send(ordered()).ok(), "evidence that cannot be read refuses nothing");
        assertEquals(Arrays.asList(TOOL + ".Running", null), observed(entries().get(4)));
        assertEquals(Arrays.asList(TOOL + ".Running", null), observed(entries().get(5)));
    }
    static List<String> observed(CommandLedgerEntry e) {
        assertEquals(1, e.event().observed().size());
        return Arrays.asList(e.event().observed().get(0).node(), e.event().observed().get(0).value());
    }
    /** The same stream in a registry of its own, whose link is 2.32.0 and names the tool's running flag. */
    void declareEffects() throws Exception {
        Path bundle = tmp.resolve("bundle232"), identity = registry.resolve("identity");
        bundle(bundle);
        Path at = bundle.resolve("command-bindings/nutrunner1-select.json");
        ObjectNode link = (ObjectNode) read(at);
        ObjectNode effects = link.put("schemaVersion", "2.32.0").putObject("effects");
        effects.putObject("mappingSetRef").put("id", "nutrunner1-mapping").put("version", "1.0.0");
        effects.putArray("mappingIds").add("nutrunner1-running");
        Files.write(at, bytes(link));
        ObjectNode p = (ObjectNode) read(bundle.resolve("proposal.json"));
        p.put("schemaVersion", "2.32.0");
        for (JsonNode f : p.path("files")) ((ObjectNode) f).put("sha256", sha(bundle.resolve(text(f, "path"))));
        Files.write(bundle.resolve("proposal.json"), bytes(p));
        ObjectNode sub = (ObjectNode) read(bundle.resolve("submission.json"));
        String digest = sha(bundle.resolve("proposal.json"));
        Files.write(bundle.resolve("submission.json"), bytes(sub.put("proposalSha256", digest).put("workspaceSha256", digest)));
        registry = tmp.resolve("registry232");
        Files.createDirectories(registry.resolve("identity"));
        for (String f : List.of("authorized-keys.jsonl", "activation-policy.json")) Files.copy(identity.resolve(f), registry.resolve("identity").resolve(f));
        var service = new MappingRegistry(registry, clock, () -> {});
        service.approve(bundle, "approval-1", "proposer", tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"));
        service.publish(bundle, "line2-joining", "1.0.0", "approval-1", new MappingRegistry.HeadSigners("proposer",
                tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"), Duration.ofDays(90)));
    }

    @Test void twoValidSignaturesWithoutAWorkOrderAreNotEnough() throws Exception {
        // The same two signatures admit nothing without the permit, and the same command with it is admitted.
        refused(command(null, "operator", "operator", p -> {}), "command.workorder.required");
        refused(command(null, "sindri", "sindri", p -> {}), "command.workorder.required");
        refused(command(null, null, "operator", p -> {}), "command.workorder.required");
        ObjectNode other = permit();
        other.put("dataschema", "urn:other:schema");
        refused(command(other, "sindri", "sindri", p -> {}), "command.workorder.required");
        ObjectNode extra = permit();
        ((ObjectNode) extra.get("data")).put("note", "x");
        refused(command(extra, "sindri", "sindri", p -> {}), "command.workorder.required");
        assertTrue(send(ordered()).ok());
    }

    @Test void onlyTheIssuerTheLinkNamesMayAttest() throws Exception {
        refused(command(permit(), "operator", "operator", p -> {}), "command.workorder.issuer");
        ObjectNode foreign = permit();
        foreign.put("source", "urn:sindri:line3");
        refused(command(foreign, "sindri", "sindri", p -> {}), "command.workorder.issuer");
        refused(command(permit(), null, "sindri", p -> {}), "command.signature");
        refused(command(permit(), "operator", "sindri", p -> {}), "command.signature");
        JsonNode env = ordered();
        grants("urn:sindri:line3");
        refused(env, "command.workorder.issuer");
        grants(ISSUER);
        assertTrue(send(env).ok(), "the refusals left the cmdId free");
    }

    @Test void thePermitMustBeForThisToolAndProcess() throws Exception {
        for (String[] change : new String[][]{{"equipment", "synthetic-site:line2:station1:nutrunner2"}, {"joiningProcessId", "TP-10"}}) {
            ObjectNode e = permit();
            ((ObjectNode) e.get("data")).put(change[0], change[1]);
            refused(command(e, "sindri", "sindri", p -> {}), "command.workorder.mismatch: " + change[0]);
            // The execution system does not co-sign such a command; the reason is still the work order.
            refused(command(e, null, "sindri", p -> {}), "command.workorder.mismatch: " + change[0]);
        }
        refused(ordered(p -> ((ObjectNode) p.get("target")).put("device", "synthetic-site:line2:station1:nutrunner2")), "command.link.mismatch: device");
        refused(ordered(p -> ((ObjectNode) p.get("method")).put("methodNodeId", METHOD.replace("Nutrunner1", "Nutrunner2"))), "command.link.missing");
    }

    @Test void aCommandLivesNoLongerThanTheLinkSays() throws Exception {
        refused(ordered(p -> ((ObjectNode) p.get("validity")).put("notAfter", clock.now.plusSeconds(26).toString())), "command.window: longer than 30s");
        JsonNode env = ordered();
        Instant then = clock.now;
        clock.now = then.plusSeconds(25);
        refused(env, "command.window");
        clock.now = then.minusSeconds(6);
        refused(env, "command.window");
        clock.now = then.plusSeconds(24);
        assertTrue(send(env).ok());
    }

    @Test void theOrderedUnitMustStandThereInThatVisit() throws Exception {
        JsonNode env = ordered();
        for (var other : List.of(Map.entry(".UnitId", (Object) "UNIT0000000000003"), Map.entry(".VisitId", (Object) "visit-9"),
                Map.entry(".VisitPresent", (Object) false), Map.entry(".VisitPresent", (Object) "true"))) {
            Object was = tool.values.put(TOOL + other.getKey(), other.getValue());
            refused(env, "command.workorder.visit: " + TOOL + other.getKey());
            tool.values.put(TOOL + other.getKey(), was);
        }
        tool.good = false;
        refused(env, "command.workorder.visit");
        tool.good = true;
        tool.ageMs = 5001;
        refused(env, "command.workorder.visit");
        tool.ageMs = -1;
        refused(env, "command.workorder.visit");
        tool.ageMs = 5000;
        assertTrue(send(env).ok(), "the refusals left the cmdId free");
    }

    @Test void bothPoliciesHoldTheListOfProcesses() throws Exception {
        policy("\"type\":\"String\",\"allowed\":[\"TP-10\"]");
        refused(ordered(), "command.policy.denied: not-in-allowed-list");
        policy("\"type\":\"String\"");
        refused(ordered(), "command.policy.denied");
        policy("\"type\":\"Double\",\"min\":0,\"max\":100");
        refused(ordered(), "command.policy.denied: type-mismatch");
        assertEquals(0, tool.reads, "refused before the plant is read");
    }

    @Test void aToolThatRefusesTheSelectionIsAFailedCommand() throws Exception {
        tool.status = 4;
        JsonNode env = ordered();
        NcmdResponse r = send(env);
        assertFalse(r.ok());
        assertTrue(r.detail().startsWith("failed: command.method.failed (method-failed)"), r.detail());
        assertEquals(List.of("reserved", "method-failed"), entries().stream().map(x -> x.event().outcome()).toList());
        NcmdBridgeMethodTest.refused(send(env), "command.replay");
    }

    @Test void aStatementOfAnotherShapeIsMalformed() throws Exception {
        for (Consumer<ObjectNode> edit : List.<Consumer<ObjectNode>>of(p -> p.remove("visitId"), p -> p.put("visitId", ""), p -> p.put("note", "x"),
                p -> ((ObjectNode) p.get("method")).put("inputs", 1), p -> ((ObjectNode) p.get("method")).put("joiningProcessId", 17), p -> p.putNull("evidence"))) {
            NcmdBridgeMethodTest.refused(send(ordered(edit)), "command.malformed");
        }
        refused(ordered(p -> ((ObjectNode) p.get("evidence")).put("base64", "e30=")), "command.evidence.digest");
        refused(command(permit(), "line-controller", "line-controller", p -> {}), "identity.four-eyes.same-key");
        assertEquals(List.of(), tool.selected);
    }
}
