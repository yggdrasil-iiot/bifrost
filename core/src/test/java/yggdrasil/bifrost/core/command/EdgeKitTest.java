package yggdrasil.bifrost.core.command;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import yggdrasil.bifrost.core.identity.*;
import yggdrasil.bifrost.core.mapping.*;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** The kit an edge is installed from: it permits nothing until a person fills it in, and check names what is still wrong. */
class EdgeKitTest {
    static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-09T00:10:03Z"), ZoneOffset.UTC);
    static final String GROUP = "Bifrost:Line2", EDGE = "joining-edge-cmd", DEVICE = "synthetic-site:line2:station1:nutrunner1";
    static final String ROW = DEVICE + "," + WorkOrderLinkBundle.METHOD + ",";
    /** One published release for every test: building, filling and checking a kit only read the registry. */
    @TempDir static Path shared;
    static Path registry;
    @TempDir Path tmp;
    Path kit;

    @BeforeEach void place() {kit = tmp.resolve("kit");}

    @BeforeAll static void publish() throws Exception {
        Path tmp = shared, bundle = tmp.resolve("bundle");
        WorkOrderLinkBundle.create(bundle);
        registry = tmp.resolve("registry");
        Files.createDirectories(registry.resolve("identity"));
        StringBuilder lines = new StringBuilder();
        for (String who : List.of("proposer", "approver", "line-controller", "visitor", "sindri")) {
            var kp = Ed25519Keys.generate();
            Files.writeString(tmp.resolve(who + ".key"), Ed25519Keys.privateKeyB64(kp.getPrivate()));
            lines.append(JSON.writeValueAsString(new AuthorizedKey(who, Ed25519Keys.publicKeyB64(kp.getPublic())))).append('\n');
        }
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"), lines);
        duties("sindri");
        var service = new MappingRegistry(registry, CLOCK, () -> {});
        service.approve(bundle, "approval-1", "proposer", tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"));
        service.publish(bundle, "line2-joining", "1.0.0", "approval-1", new MappingRegistry.HeadSigners("proposer",
            tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"), Duration.ofDays(90)));
    }

    static void duties(String attester) throws Exception {
        Files.writeString(registry.resolve("identity/activation-policy.json"), "{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":["
            + "{\"id\":\"p\",\"principal\":\"proposer\",\"action\":\"publish\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line2\"},"
            + "{\"id\":\"a\",\"principal\":\"approver\",\"action\":\"approve\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line2\"},"
            + "{\"id\":\"c\",\"principal\":\"line-controller\",\"action\":\"propose_command\",\"target\":\"command\",\"kind\":\"method\",\"ref\":\"line2\"},"
            + "{\"id\":\"w\",\"principal\":\"" + attester + "\",\"action\":\"attest_work_order\",\"target\":\"work-order\",\"kind\":\"urn:sindri:line2\",\"ref\":\"line2\"}]}");
    }

    JsonNode build(String broker, String server, Path grants) throws Exception {
        return EdgeKit.build(registry, "line2", GROUP, EDGE, kit, broker, server, grants, CLOCK);
    }
    JsonNode build() throws Exception {return build("tcp://broker:1883", "opc.tcp://plant:4840", null);}
    void grant(String... rows) throws Exception {Files.writeString(kit.resolve("policy/grants.csv"), "equipment,method,principal,allowed\n" + String.join("\n", rows) + "\n");}
    List<String> findings() throws Exception {
        List<String> out = new ArrayList<>();
        EdgeKit.check(kit, CLOCK).path("findings").forEach(f -> out.add(f.asText()));
        return out;
    }
    void refused(String code, org.junit.jupiter.api.function.Executable e) {assertEquals(code, assertThrows(IllegalArgumentException.class, e).getMessage());}
    static String thumb() throws Exception {return ServerCertificates.sha1(EndpointBundle.der("sim"));}

    /** The test certificate stands in for the edge's own: only its one URI matters here. */
    void identity() throws Exception {
        Files.createDirectories(kit.resolve("identity"));
        Files.write(kit.resolve("identity/edge-cert.der"), EndpointBundle.der("sim"));
        env("HEIMDALL_APPLICATION_URI", EndpointBundle.URI);
    }
    void trust() throws Exception {Files.copy(kit.resolve("trust/candidates/" + thumb() + ".der"), kit.resolve("trust/trusted/certs/plant.der"));}
    void seal() throws Exception {
        String line = LedgerSeal.seal(kit.resolve("identity"), kit.resolve("ledger"), GROUP, EDGE, null, CLOCK).registration();
        Files.writeString(registry.resolve("identity/edge-keys.jsonl"), line + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }
    void env(String key, String value) throws Exception {
        List<String> lines = new ArrayList<>(Files.readAllLines(kit.resolve("edge.env")));
        lines.removeIf(l -> l.startsWith(key + "="));
        lines.add(key + "=" + value);
        Files.write(kit.resolve("edge.env"), lines);
    }
    void ready() throws Exception {
        build();
        identity();
        trust();
        seal();
        grant(ROW + "line-controller,TP-10;TP-17");
        EdgeKit.policy(kit, false, CLOCK);
        assertEquals(List.of(), findings());
    }

    @Test void aNewKitPermitsNothingAndSaysWhatIsMissing() throws Exception {
        var r = build(null, null, null);
        assertEquals(1, r.path("equipment").asInt());
        assertFalse(Files.exists(kit.resolve("policy/policy.json")));
        assertFalse(Files.exists(kit.resolve("identity")), "the edge's key is minted on site");
        try (var trusted = Files.list(kit.resolve("trust/trusted/certs"))) {assertEquals(0, trusted.count(), "a candidate is not trusted by itself");}
        assertArrayEquals(EndpointBundle.der("sim"), Files.readAllBytes(kit.resolve("trust/candidates/" + thumb() + ".der")));
        assertEquals(List.of("env.unfilled:MQTT_URL", "env.unfilled:OPCUA_URL", "identity.missing", "trust.missing:" + thumb(), "policy.missing", "ledger.not-sealed"), findings());
    }

    @Test void theUnfilledTableIsAPolicyThatPermitsNothing() throws Exception {
        build();
        identity();
        trust();
        seal();
        assertEquals(0, EdgeKit.policy(kit, false, CLOCK).path("granted").asInt());
        var c = EdgeKit.check(kit, CLOCK);
        assertTrue(c.path("ready").asBoolean(), c.toString());
        assertEquals(0, c.path("granted").asInt());
        assertEquals(1, c.path("equipment").asInt());
        assertEquals("[]", MappingJson.read(kit.resolve("policy/policy.json")).path("rules").toString());
    }

    @Test void aFilledRowBecomesOneRule() throws Exception {
        ready();
        var rule = MappingJson.read(kit.resolve("policy/policy.json")).path("rules").get(0);
        assertEquals("{\"id\":\"nutrunner1-select\",\"principal\":\"line-controller\",\"target\":{\"group\":\"Bifrost:Line2\",\"edge\":\"joining-edge-cmd\",\"device\":\"" + DEVICE
            + "\"},\"command\":\"" + WorkOrderLinkBundle.METHOD + "\",\"constraint\":{\"type\":\"String\",\"allowed\":[\"TP-10\",\"TP-17\"]}}", rule.toString());
        assertEquals(1, EdgeKit.check(kit, CLOCK).path("granted").asInt());
    }

    @Test void theTableIsRefusedRatherThanGuessedAt() throws Exception {
        build();
        for (String[] c : new String[][]{
            {"edge-kit.grant-incomplete:" + DEVICE, ROW + "line-controller,"}, {"edge-kit.grant-incomplete:" + DEVICE, ROW + ",TP-10"},
            {"edge-kit.principal-unregistered:nobody", ROW + "nobody,TP-10"}, {"edge-kit.grant-outside-release:other", "other," + WorkOrderLinkBundle.METHOD + ",line-controller,TP-10"},
            {"edge-kit.grant-duplicate:" + DEVICE, ROW + ",\n" + ROW + ","}, {"edge-kit.table", DEVICE + ",x"}, {"edge-kit.table", "\"open"}}) {
            grant(c[1]);
            refused(c[0], () -> EdgeKit.policy(kit, false, CLOCK));
            assertFalse(Files.exists(kit.resolve("policy/policy.json")), c[0]);
        }
    }

    @Test void aSpreadsheetsOwnFormIsRead() throws Exception {
        build();
        Files.writeString(kit.resolve("policy/grants.csv"), "\uFEFFequipment,method,principal,allowed\r\n\"" + DEVICE + "\",\"" + WorkOrderLinkBundle.METHOD
            + "\",line-controller,\"TP-10; A,\"\"B\"\"\"\r\n,,,\r\n");
        EdgeKit.policy(kit, false, CLOCK);
        assertEquals("[\"TP-10\",\"A,\\\"B\\\"\"]", MappingJson.read(kit.resolve("policy/policy.json")).at("/rules/0/constraint/allowed").toString());
    }

    @Test void aPolicyIsReplacedOnlyWhenAsked() throws Exception {
        ready();
        refused("edge-kit.policy-exists", () -> EdgeKit.policy(kit, false, CLOCK));
        EdgeKit.policy(kit, true, CLOCK);
    }

    @Test void theNextKitKeepsTheAnswersAndNamesWhatIsGone() throws Exception {
        ready();
        Path earlier = tmp.resolve("earlier.csv");
        Files.writeString(earlier, Files.readString(kit.resolve("policy/grants.csv")) + "gone,x,line-controller,TP-1\n");
        kit = tmp.resolve("second");
        var r = build("tcp://b:1883", "opc.tcp://p:4840", earlier);
        assertEquals(1, r.path("carriedOver").asInt());
        assertEquals("[\"gone\"]", r.path("noLongerReleased").toString());
        assertEquals("[]", r.path("added").toString());
        assertTrue(Files.readString(kit.resolve("policy/grants.csv")).contains(ROW + "line-controller,TP-10;TP-17"));
    }

    @Test void checkNamesEachThingThatWouldFailOnSite() throws Exception {
        ready();
        String policy = Files.readString(kit.resolve("policy/policy.json")), env = Files.readString(kit.resolve("edge.env"));
        String[][] edits = {
            {"policy.outside-release:nutrunner1-select", "nutrunner1\"", "nutrunner9\""}, {"policy.principal-unregistered:nutrunner1-select", "line-controller", "nobody"},
            {"policy.principal-not-granted:nutrunner1-select", "line-controller", "visitor"}, {"policy.invalid", "\"deny\"", "\"allow\""},
            {"policy.no-values:nutrunner1-select", "\"String\"", "\"Double\""}};
        for (String[] e : edits) {
            String changed = policy.replace(e[1], e[2]);
            assertNotEquals(policy, changed, e[0]);
            Files.writeString(kit.resolve("policy/policy.json"), changed);
            assertEquals(List.of(e[0]), findings());
        }
        Files.writeString(kit.resolve("policy/policy.json"), policy);
        for (String[] e : new String[][]{{"env.edge", "SPB_EDGE", "other"}, {"env.signing-off:REQUIRE_SIGNED_COMMAND", "REQUIRE_SIGNED_COMMAND", "off"},
            {"env.unfilled:OPCUA_URL", "OPCUA_URL", ""}, {"identity.uri", "HEIMDALL_APPLICATION_URI", "urn:other"}}) {
            env(e[1], e[2]);
            assertEquals(List.of(e[0]), findings());
            Files.writeString(kit.resolve("edge.env"), env);
        }
        Files.write(kit.resolve("trust/trusted/certs/note.txt"), new byte[]{1});
        assertEquals(List.of("trust.unreadable:note.txt"), findings());
        Files.delete(kit.resolve("trust/trusted/certs/note.txt"));
        byte[] own = Files.readAllBytes(kit.resolve("identity/edge-cert.der"));
        Files.write(kit.resolve("identity/edge-cert.der"), new byte[]{1});
        assertEquals(List.of("identity.unreadable"), findings());
        Files.write(kit.resolve("identity/edge-cert.der"), own);
        duties("nobody");
        try {assertEquals(List.of("work-order.no-attester:urn:sindri:line2"), findings());} finally {duties("sindri");}
    }

    @Test void anotherServersCertificateIsNamedOnBothSides() throws Exception {
        ready();
        Files.delete(kit.resolve("trust/trusted/certs/plant.der"));
        byte[] other = null;
        try (var all = Files.list(Path.of(getClass().getResource("/server-certificates").toURI()))) {
            for (Path p : all.sorted().toList()) try {ServerCertificates.parse(Files.readAllBytes(p)); other = Files.readAllBytes(p); break;} catch (IllegalArgumentException skip) {}
        }
        Files.write(kit.resolve("trust/trusted/certs/other.der"), other);
        assertEquals(List.of("trust.missing:" + thumb(), "trust.unlisted:" + ServerCertificates.sha1(other)), findings());
    }

    @Test void anExpiredHeadStopsTheCheck() throws Exception {
        ready();
        refused("mapping.head-expired", () -> EdgeKit.check(kit, Clock.offset(CLOCK, Duration.ofDays(91))));
    }

    @Test void buildRefusesWhatItCannotServe() throws Exception {
        refused("edge-kit.edge-unknown", () -> EdgeKit.build(registry, "line2", GROUP, "other", kit, null, null, null, CLOCK));
        refused("edge-kit.value", () -> build("tcp://b\nREQUIRE_SIGNED_COMMAND=off", null, null));
        assertFalse(Files.exists(kit), "a refusal leaves no kit");
        build();
        refused("edge-kit.out-exists", this::build);
    }

    @Test void theLedgerMustBeSealedByAKeyTheRegistryHas() throws Exception {
        ready();
        Path keys = registry.resolve("identity/edge-keys.jsonl"), dir = CommandLedger.directory(kit.resolve("ledger"), GROUP, EDGE);
        String registered = Files.readString(keys);
        Files.writeString(keys, "");
        assertEquals(List.of("ledger.untrusted:command.ledger.head-signature"), findings());
        Files.writeString(keys, registered);
        try (CommandLedger l = new CommandLedger(kit.resolve("ledger"), CLOCK, LedgerKey.load(kit.resolve("identity"), GROUP, EDGE))) {
            l.append(new CommandEvent(GROUP, EDGE, "c", null, "m", null, null, CommandEvent.INTENT, "denied", null, CLOCK.instant().toString()));
        }
        assertEquals(List.of(), findings());
        Files.delete(dir.resolve("2026-11-09.jsonl"));
        assertEquals(List.of("ledger.untrusted:command.ledger.behind-head"), findings());
        env("REQUIRE_COMMAND_LEDGER_HEAD", "off");
        assertFalse(EdgeKit.check(kit, CLOCK).path("ledgerSealed").asBoolean(), "a kit from before says so and is not stopped");
        assertEquals(List.of(), findings());
    }
}
