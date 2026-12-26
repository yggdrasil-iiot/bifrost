package yggdrasil.bifrost.core.command;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import yggdrasil.bifrost.core.identity.*;
import yggdrasil.bifrost.core.mapping.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.KeyPair;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** The proposer's side of a work-order command: what propose writes is what the edge admits once it is co-signed. */
class WorkOrderProposeTest {
    static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-09T00:10:03.250Z"), ZoneOffset.UTC);
    static final byte[] PERMIT = ("{\"specversion\":\"1.0\",\"id\":\"00000004-1\",\"source\":\"urn:sindri:line2\",\"type\":\"sindri.work-permit.recorded\","
        + "\"dataschema\":\"urn:bifrost:schema:work-permit:1.0.0\",\"data\":{\"orderId\":\"WO-1\",\"unitId\":\"UNIT0000000000001\","
        + "\"equipment\":\"synthetic-site:line2:station1:nutrunner1\",\"joiningProcessId\":\"TP-17\",\"arrivalEventId\":\"mes-line2-00000001\"}}").getBytes(StandardCharsets.UTF_8);
    @TempDir Path tmp;
    Path registry;
    final Map<String, KeyPair> keys = new HashMap<>();

    @BeforeEach void publish() throws Exception {
        Path bundle = tmp.resolve("bundle");
        WorkOrderLinkBundle.create(bundle);
        registry = tmp.resolve("registry");
        Files.createDirectories(registry.resolve("identity"));
        StringBuilder lines = new StringBuilder();
        for (String who : List.of("proposer", "approver", "line-controller", "sindri")) {
            KeyPair kp = Ed25519Keys.generate();
            keys.put(who, kp);
            Files.writeString(tmp.resolve(who + ".key"), Ed25519Keys.privateKeyB64(kp.getPrivate()));
            lines.append(JSON.writeValueAsString(new AuthorizedKey(who, Ed25519Keys.publicKeyB64(kp.getPublic())))).append('\n');
        }
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"), lines);
        Files.writeString(registry.resolve("identity/activation-policy.json"), "{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":["
            + "{\"id\":\"p\",\"principal\":\"proposer\",\"action\":\"publish\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line2\"},"
            + "{\"id\":\"a\",\"principal\":\"approver\",\"action\":\"approve\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line2\"},"
            + "{\"id\":\"w\",\"principal\":\"sindri\",\"action\":\"attest_work_order\",\"target\":\"work-order\",\"kind\":\"urn:sindri:line2\",\"ref\":\"line2\"}]}");
        var service = new MappingRegistry(registry, CLOCK, () -> {});
        service.approve(bundle, "approval-1", "proposer", tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"));
        service.publish(bundle, "line2-joining", "1.0.0", "approval-1", new MappingRegistry.HeadSigners("proposer",
            tmp.resolve("proposer.key"), "approver", tmp.resolve("approver.key"), Duration.ofDays(90)));
    }

    WorkOrderCommand.Proposed propose(String method, byte[] permit, String keyOf) throws Exception {
        return WorkOrderCommand.propose(registry, "line2", method, "TP-17", "visit-7", permit, "line-controller", tmp.resolve(keyOf + ".key"),
            "sindri", Duration.ofSeconds(30), CLOCK);
    }

    com.fasterxml.jackson.databind.node.ObjectNode cosigned(WorkOrderCommand.Proposed p) throws Exception {
        var first = p.envelope().path("signatures").get(0);
        byte[] payload = p.command().payload();
        return Dsse.envelope(Dsse.IN_TOTO, payload, List.of(new Dsse.Signature(text(first, "keyid"), text(first, "sig")),
            new Dsse.Signature("sindri", Ed25519Keys.sign(Dsse.pae(Dsse.IN_TOTO, payload), keys.get("sindri").getPrivate()))));
    }

    @Test void theEdgeAdmitsWhatProposeWroteOnceItIsCoSigned() throws Exception {
        var proposed = propose(WorkOrderLinkBundle.METHOD, PERMIT, "line-controller");
        assertEquals("synthetic-site:line2:station1:nutrunner1", proposed.command().target().device());
        assertEquals(WorkOrderLinkBundle.OBJECT, proposed.command().objectNodeId());
        assertEquals(Instant.parse("2026-11-09T00:10:33Z"), proposed.command().notAfter());
        assertArrayEquals(PERMIT, proposed.command().evidence());
        assertEquals("WO-1", WorkOrderCommand.admit(registry, cosigned(proposed), CLOCK).permit().orderId());
    }

    @Test void withoutAWorkOrderItIsWrittenAndTheEdgeRefusesIt() throws Exception {
        var proposed = propose(WorkOrderLinkBundle.METHOD, null, "line-controller");
        assertEquals(2, proposed.command().statement().path("subject").size());
        var e = assertThrows(CommandLink.Refusal.class, () -> WorkOrderCommand.admit(registry, cosigned(proposed), CLOCK));
        assertEquals("command.workorder.required", e.getMessage());
    }

    /** Commands judged at the same time in one process: each gets its own answer, not a lock error. */
    @Test void commandsAdmittedAtTheSameTimeAreAllJudged() throws Exception {
        var good = cosigned(propose(WorkOrderLinkBundle.METHOD, PERMIT, "line-controller"));
        var bare = propose(WorkOrderLinkBundle.METHOD, null, "line-controller").envelope();
        var pool = java.util.concurrent.Executors.newFixedThreadPool(8);
        try {
            List<java.util.concurrent.Callable<String>> calls = new ArrayList<>();
            for (int i = 0; i < 24; i++) {
                var envelope = i % 2 == 0 ? good : bare;
                calls.add(() -> {
                    try {return WorkOrderCommand.admit(registry, envelope, CLOCK).permit().orderId();}
                    catch (Exception e) {return e.getClass().getSimpleName() + " " + e.getMessage();}
                });
            }
            var answers = pool.invokeAll(calls);
            for (int i = 0; i < answers.size(); i++) assertEquals(i % 2 == 0 ? "WO-1" : "Refusal command.workorder.required", answers.get(i).get());
        } finally {
            pool.shutdownNow();
        }
    }

    /** Resolving one command reads the signals of its own equipment and no other's, so its cost does not grow with the
     *  equipment in the release. The unrelated definitions are gone from disk and the link still resolves; a changed byte in
     *  one it does read refuses it. Admission as a whole still refuses the gap: the head check covers every release file. */
    @Test void resolvingOneCommandReadsOnlyTheSignalsItNames() throws Exception {
        var proposed = propose(WorkOrderLinkBundle.METHOD, PERMIT, "line-controller");
        var envelope = cosigned(proposed);
        var release = CommandLink.Release.of(registry, new MappingRegistry(registry, CLOCK, () -> {}).verifyHead("line2").path("head"));
        Path sources = release.dir().resolve("payload/sources");
        Set<String> own = Set.of("nutrunner1-unit.json", "nutrunner1-visit.json", "nutrunner1-present.json");
        int removed = 0;
        try (var files = Files.list(sources)) {
            for (Path f : files.toList()) if (!own.contains(f.getFileName().toString())) {Files.delete(f); removed++;}
        }
        assertTrue(removed > 0);
        assertEquals("nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1.UnitId", WorkOrderCommand.resolve(release, proposed.command()).visit().unit().nodeId());
        assertThrows(Exception.class, () -> WorkOrderCommand.admit(registry, envelope, CLOCK));
        for (String name : own) {
            byte[] before = Files.readAllBytes(sources.resolve(name));
            Files.writeString(sources.resolve(name), new String(before, StandardCharsets.UTF_8) + " ");
            assertEquals("command.link.mismatch", assertThrows(CommandLink.Refusal.class, () -> WorkOrderCommand.resolve(release, proposed.command())).getMessage(), name);
            Files.write(sources.resolve(name), before);
        }
    }

    @Test void aMethodWithoutALinkOrAnotherPrincipalsKeyWritesNothing() {
        assertEquals("command.link.missing", assertThrows(CommandLink.Refusal.class,
            () -> propose(WorkOrderLinkBundle.METHOD.replace("Nutrunner1", "Nutrunner2"), PERMIT, "line-controller")).getMessage());
        assertEquals("command.signature", assertThrows(IllegalArgumentException.class,
            () -> propose(WorkOrderLinkBundle.METHOD, PERMIT, "sindri")).getMessage());
    }
}
