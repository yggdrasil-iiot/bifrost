package yggdrasil.bifrost.gates;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import yggdrasil.bifrost.core.command.CommandEvent;
import yggdrasil.bifrost.core.command.CommandLedger;
import yggdrasil.bifrost.core.command.ObservedValue;
import yggdrasil.bifrost.core.mapping.ServerCertificates;

import static org.junit.jupiter.api.Assertions.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static yggdrasil.bifrost.gates.MappingGateTest.cli;

/** tag-history over a published release, a ledger the edge's own class wrote, and recorded messages, through the dispatcher. */
class TagHistoryGateTest {
    static final Path FIXTURES = Path.of("../core/src/test/resources/mapping-fixtures");
    static final String TOOL = "nsu=urn:bifrost:opcua:sim;s=Line2/Station1/Nutrunner1", RUNNING = TOOL + ".Running", TORQUE = TOOL + ".Torque";
    static final String METHOD = TOOL + "/JoiningProcessManagement.SelectJoiningProcess", DEVICE = "synthetic-site:line2:station1:nutrunner1";

    @TempDir Path dir;

    @Test void oneTagOnOneTimeAxis() throws Exception {
        Path registry = publish();
        Instant t0 = Instant.now().truncatedTo(ChronoUnit.MILLIS).plusSeconds(1);
        Path ledger = dir.resolve("ledger"), samples = dir.resolve("samples/ot.messages/0.jsonl");
        Files.createDirectories(samples.getParent());
        CommandLedger edge = new CommandLedger(ledger, Clock.fixed(t0, ZoneOffset.UTC));
        edge.append(event(t0.plusMillis(1500), CommandEvent.INTENT, "reserved", "false"));
        edge.append(event(t0.plusMillis(1540), CommandEvent.OUTCOME, "applied", "true"));
        List<String> lines = new ArrayList<>(List.of(message(1, t0, "false", 1.5), message(2, t0.plusMillis(1000), "false", 1.6), message(3, t0.plusMillis(2000), "true", 1.7)));
        Files.write(samples, lines);

        assertEquals(0, run(registry, ledger, "a"), "the one change is the command's");
        JsonNode manifest = read(dir.resolve("a/manifest.json"));
        assertEquals(1, manifest.path("tags").size(), "without --tag, the tags a command may change");
        assertEquals(RUNNING, manifest.at("/tags/0/tag").asText());
        assertEquals("{\"explained\":1,\"not-in-ledger\":0,\"undecided\":0}", manifest.at("/tags/0/changes").toString());
        assertEquals(sha(dir.resolve("a/history.jsonl")), text(manifest, "historySha256"));
        assertEquals(sha(samples), manifest.at("/samples/0/sha256").asText());
        List<JsonNode> events = new ArrayList<>();
        for (String line : Files.readAllLines(dir.resolve("a/history.jsonl"))) events.add(JSON.readTree(line));
        assertEquals(List.of("definition", "reading", "command", "change", "reading"), events.stream().map(e -> text(e, "type").replace("bifrost.tag-history.", "")).toList());
        for (JsonNode e : events) assertEquals("1.0", text(e, "specversion"));
        assertEquals(events.size(), events.stream().map(e -> text(e, "id")).distinct().count());
        assertEquals(0, run(registry, ledger, "b"));
        assertArrayEquals(Files.readAllBytes(dir.resolve("a/history.jsonl")), Files.readAllBytes(dir.resolve("b/history.jsonl")), "the same inputs, the same bytes");
        assertArrayEquals(Files.readAllBytes(dir.resolve("a/manifest.json")), Files.readAllBytes(dir.resolve("b/manifest.json")));

        assertEquals(0, run(registry, ledger, "torque", "--tag", TORQUE));
        assertEquals("not-a-target", read(dir.resolve("torque/manifest.json")).at("/tags/0/notJudged").asText());

        lines.add(message(4, t0.plusMillis(3000), "false", 1.8));
        Files.write(samples, lines);
        assertEquals(1, run(registry, ledger, "c"), "nobody commanded the last one");
        assertEquals("{\"explained\":1,\"not-in-ledger\":1,\"undecided\":0}", read(dir.resolve("c/manifest.json")).at("/tags/0/changes").toString());

        assertEquals(2, run(registry, ledger, "d", "--tag", TOOL + ".Absent"));
        Path segment = edge.segment("Bifrost:Line2", "joining-edge-cmd");
        Files.writeString(segment, Files.readString(segment).replaceFirst("\"value\":\"false\"", "\"value\":\"true\""));
        assertEquals(2, run(registry, ledger, "e"), "an edited ledger explains nothing");
        assertFalse(Files.exists(dir.resolve("e")), "a refusal writes nothing");
        assertEquals(2, GatesCli.run(new String[]{"tag-history", registry.toString()}));
    }

    int run(Path registry, Path ledger, String out, String... more) {
        List<String> a = new ArrayList<>(List.of("tag-history", registry.toString(), "--stream", "line2", "--ledger", ledger.toString(),
                "--samples", dir.resolve("samples").toString(), "--out", dir.resolve(out).toString()));
        a.addAll(List.of(more));
        return GatesCli.run(a.toArray(String[]::new));
    }

    static CommandEvent event(Instant at, String phase, String outcome, String value) {
        return new CommandEvent("Bifrost:Line2", "joining-edge-cmd", "c1", "line-controller", METHOD, "TP-17", "String", phase, outcome, null, at.toString(),
                List.of(new ObservedValue(RUNNING, value, "Boolean", 0L, at.toString(), at.toString(), at.toString())));
    }

    static String message(int seq, Instant at, String running, double torque) throws Exception {
        long ms = at.toEpochMilli();
        ObjectNode value = object().put("edge", "edge-line2").put("device", DEVICE).put("birthPublishTs", 1).put("bdSeq", 0).put("seq", seq).put("publishTs", ms + 5)
                .put("definitionSha256", "ab".repeat(32));
        ArrayNode members = value.putArray("members");
        members.addObject().put("metric", "Running").put("value", Boolean.parseBoolean(running)).put("uaStatusCode", 0).put("sourceTs", ms).put("serverTs", ms);
        members.addObject().put("metric", "Torque").put("value", torque).put("uaStatusCode", 0).put("sourceTs", ms).put("serverTs", ms);
        return JSON.writeValueAsString(object().put("offset", seq).put("key", DEVICE).set("value", value));
    }

    /** The other reader of the same release: which equipment a communication policy may name. */
    @Test void aConduitNamesEquipmentOfTheCurrentRelease() throws Exception {
        Path registry = publish(), out = dir.resolve("conduits.yaml");
        assertEquals(0, project(registry, "nutrunner1", "line2", out));
        String policy = Files.readString(out);
        String digest = sha(registry.resolve("mappings/releases/line2-joining/1.0.0/release.json"));
        assertTrue(policy.contains("stream line2, release line2-joining 1.0.0, sha256 " + digest), policy);
        assertTrue(policy.contains("nutrunner1") && policy.contains("10.10.20.11") && policy.contains("MODBUS_TCP"), policy);

        Path refused = dir.resolve("refused.yaml");
        assertEquals(2, project(registry, "line2", "line2", refused), "the release places the line, and defines no tag of it");
        assertEquals(2, project(registry, "nutrunner9", "line2", refused));
        assertEquals(2, project(registry, "nutrunner1", "line3", refused), "no such stream");
        assertEquals(2, GatesCli.run(new String[]{"conduit-project", registry.toString(), "--edge", "10.10.20.5", "--bind", "nutrunner1=10.10.20.11", "--out", refused.toString()}),
                "without a stream a ref is a type definition");
        assertEquals(2, GatesCli.run(new String[]{"conduit-project", registry.toString(), "--edge", "10.10.20.5", "--bind", "nutrunner1=10.10.20.11", "--out", refused.toString(), "--stream"}));
        Path source = registry.resolve("mappings/releases/line2-joining/1.0.0/payload/proposal.json");
        Files.writeString(source, Files.readString(source) + "\n");
        assertEquals(2, project(registry, "nutrunner1", "line2", refused), "a changed release names nothing");
        assertFalse(Files.exists(refused), "a refusal writes nothing");
    }

    static int project(Path registry, String equipment, String stream, Path out) {
        return GatesCli.run(new String[]{"conduit-project", registry.toString(), "--stream", stream, "--edge", "10.10.20.5", "--bind", equipment + "=10.10.20.11", "--out", out.toString()});
    }

    /** The line 2 fixture with nutrunner 1's 2.32.0 link, whose Method is said to change the running flag; approved and published. */
    Path publish() throws Exception {
        Path bundle = dir.resolve("bundle"), registry = dir.resolve("registry"), keys = dir.resolve("keys"), line2 = FIXTURES.resolve("attribution-plc-stamped");
        try (var walk = Files.walk(line2)) {
            for (Path p : walk.toList()) {
                Path q = bundle.resolve(line2.relativize(p).toString());
                if (Files.isDirectory(p)) Files.createDirectories(q); else Files.copy(p, q);
            }
        }
        byte[] der = Files.readAllBytes(FIXTURES.resolve("vor-read/data/server-certificate-sim.der"));
        Files.write(bundle.resolve("data/server-certificate-sim.der"), der);
        ObjectNode certificate = (ObjectNode) read(FIXTURES.resolve("vor-read/evidence/server-certificate-sim.json"));
        ((ArrayNode) certificate.withArray("scope").removeAll()).add("nutrunner1");
        ObjectNode link = (ObjectNode) JSON.readTree("""
            {"kind":"command-binding","schemaVersion":"2.32.0","id":"nutrunner1-select","version":"1.0.0",
             "equipmentRef":{"id":"line2-plant","version":"1.0.0","equipmentInstanceId":"nutrunner1"},
             "command":{"group":"Bifrost:Line2","edge":"joining-edge-cmd"},
             "method":{"objectNodeId":"OBJECT","methodNodeId":"METHOD","callForm":"opc-40450-1-select-joining-process"},
             "endpointRef":{"applicationUri":"urn:bifrost:opcua:sim-server","certificates":[{"thumbprintSha1":"THUMB","certificateRef":{"id":"CERT","version":"1.0.0"}}]},
             "workOrder":{"issuer":"urn:sindri:line2"},
             "visit":{"mappingSetRef":{"id":"nutrunner1-mapping","version":"1.0.0"},"unitMappingId":"nutrunner1-unit","visitMappingId":"nutrunner1-visit","presentMappingId":"nutrunner1-present"},
             "effects":{"mappingSetRef":{"id":"nutrunner1-mapping","version":"1.0.0"},"mappingIds":["nutrunner1-running"]},
             "maxValiditySeconds":30,"evidenceRefs":[{"artifactId":"manual-line2","locator":{"kind":"text-line","line":3}}]}"""
                .replace("OBJECT", TOOL + "/JoiningProcessManagement").replace("METHOD", METHOD).replace("THUMB", ServerCertificates.sha1(der)).replace("CERT", text(certificate, "id")));
        ObjectNode proposal = (ObjectNode) read(bundle.resolve("proposal.json"));
        proposal.put("schemaVersion", "2.32.0");
        for (var e : Map.of("evidence/server-certificate-sim.json", (JsonNode) certificate, "command-bindings/select.json", link).entrySet()) {
            Files.createDirectories(bundle.resolve(e.getKey()).getParent());
            Files.write(bundle.resolve(e.getKey()), bytes(e.getValue()));
            ((ArrayNode) proposal.path("files")).addObject().put("path", e.getKey()).put("kind", text(e.getValue(), "kind"))
                    .put("id", text(e.getValue(), "id")).put("version", text(e.getValue(), "version")).put("sha256", "");
        }
        for (JsonNode f : proposal.path("files")) ((ObjectNode) f).put("sha256", sha(bundle.resolve(text(f, "path"))));
        Files.write(bundle.resolve("proposal.json"), bytes(proposal));
        String digest = sha(bundle.resolve("proposal.json"));
        Files.write(bundle.resolve("submission.json"), bytes(((ObjectNode) read(bundle.resolve("submission.json"))).put("proposalSha256", digest).put("workspaceSha256", digest)));

        Files.createDirectories(registry.resolve("identity"));
        StringBuilder pub = new StringBuilder();
        for (String who : List.of("proposer", "approver")) {
            PrintStream old = System.out;
            ByteArrayOutputStream sink = new ByteArrayOutputStream();
            try {
                System.setOut(new PrintStream(sink));
                assertEquals(0, IdentityGate.run(new String[]{"keygen", who, "--out", keys.toString()}));
            } finally {
                System.setOut(old);
            }
            pub.append(sink.toString(StandardCharsets.UTF_8).strip()).append('\n');
        }
        Files.writeString(registry.resolve("identity/authorized-keys.jsonl"), pub.toString());
        Files.writeString(registry.resolve("identity/activation-policy.json"), "{\"version\":\"1.0.0\",\"default\":\"deny\",\"rules\":["
                + "{\"id\":\"p\",\"principal\":\"proposer\",\"action\":\"publish\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line2\"},"
                + "{\"id\":\"a\",\"principal\":\"approver\",\"action\":\"approve\",\"target\":\"mapping-publication\",\"kind\":\"mapping-release\",\"ref\":\"line2\"}]}");
        String[] signers = {"--by", "proposer", "--by-key", keys.resolve("proposer.key").toString(), "--approved-by", "approver", "--approved-by-key", keys.resolve("approver.key").toString()};
        cli(0, concat(new String[]{"mapping", "approve", registry.toString(), bundle.toString(), "approval-1"}, signers));
        cli(0, concat(new String[]{"mapping", "publish", registry.toString(), bundle.toString(), "line2-joining", "1.0.0", "--approval", "approval-1"}, signers));
        return registry;
    }

    static String[] concat(String[] a, String[] b) {
        String[] out = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
