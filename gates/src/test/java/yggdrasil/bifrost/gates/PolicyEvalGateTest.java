package yggdrasil.bifrost.gates;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import yggdrasil.bifrost.core.identity.Ed25519Keys;
import yggdrasil.bifrost.core.mapping.MappingJson;

/** B1: the verdict the command-only example policy and the legacy policy give, read before any edge runs. */
class PolicyEvalGateTest {

    /** Run from the gates module, as Maven does. */
    private static final String COMMAND_POLICY = "../heimdall/registry/policy.command.json";
    private static final String LEGACY_POLICY = "../heimdall/registry/policy.json";

    private record Run(int code, String out) {
        JsonNode json() throws Exception { return MappingJson.JSON.readTree(out); }
    }

    private static Run run(String... args) {
        PrintStream saved = System.out;
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int code;
        try {
            System.setOut(new PrintStream(buf, true, StandardCharsets.UTF_8));
            code = PolicyEvalGate.run(args);
        } finally {
            System.setOut(saved);
        }
        return new Run(code, buf.toString(StandardCharsets.UTF_8));
    }

    private static String[] cmd(String policy, String edge, String principal, String command, String type,
                                String value, String... extra) {
        List<String> a = new ArrayList<>(List.of("--policy", policy, "--group", "Bifrost:Line1", "--edge", edge,
                "--principal", principal, "--command", command));
        if (type != null) { a.add("--type"); a.add(type); }
        if (value != null) { a.add("--value"); a.add(value); }
        a.addAll(List.of(extra));
        return a.toArray(new String[0]);
    }

    @Test void theCommandPolicyAllowsASetpointOnHermodsDefaultCommandEdge() throws Exception {
        Run r = run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer", "ns=2;s=Recipe/Rpm", "Double", "1500"));
        assertEquals(0, r.code(), r.out());
        assertEquals("allow", r.json().get("decision").asText());
        assertEquals("cmd-rpm", r.json().get("matchedRuleId").asText());
        assertEquals("not-checked (no --registry)", r.json().get("checked").get("trustedKey").asText());
    }

    @Test void theCommandPolicyAllowsTheActivationTrigger() throws Exception {
        Run r = run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer", "ns=2;s=Recipe/ApplyRecipe",
                "Boolean", "true"));
        assertEquals(0, r.code(), r.out());
        assertEquals("cmd-activate", r.json().get("matchedRuleId").asText());
    }

    /** B1-01: the legacy example grants recipe-edge only, so Hermod's default command edge gets nothing. */
    @Test void theLegacyPolicyGrantsNothingOnTheCommandEdge() throws Exception {
        Run r = run(cmd(LEGACY_POLICY, "recipe-edge-cmd", "recipe-writer", "ns=2;s=Recipe/Rpm", "Double", "1500"));
        assertEquals(1, r.code(), r.out());
        assertEquals("deny", r.json().get("decision").asText());
        assertTrue(r.json().get("reason").asText().startsWith("no-matching-rule"), r.out());
        assertTrue(r.json().get("matchedRuleId").isNull());
    }

    @Test void anotherPrincipalIsRefused() throws Exception {
        Run r = run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "intruder", "ns=2;s=Recipe/Rpm", "Double", "1500"));
        assertEquals(1, r.code());
        assertTrue(r.json().get("reason").asText().startsWith("principal-mismatch"), r.out());
    }

    @Test void anUnlistedCommandIsRefused() throws Exception {
        Run r = run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer", "ns=2;s=Recipe/Secret", "Double", "1"));
        assertEquals(1, r.code());
        assertTrue(r.json().get("reason").asText().startsWith("no-matching-rule"), r.out());
    }

    @Test void aWrongTypeIsRefused() throws Exception {
        Run r = run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer", "ns=2;s=Recipe/Rpm", "Int32", "1500"));
        assertEquals(1, r.code());
        assertTrue(r.json().get("reason").asText().startsWith("type-mismatch"), r.out());
    }

    @Test void aPrincipalWithoutARegisteredKeyIsRefused(@TempDir Path reg) throws Exception {
        Files.createDirectories(reg.resolve("identity"));
        Files.writeString(reg.resolve("identity/authorized-keys.jsonl"),
                "{\"principal\":\"someone-else\",\"publicKey\":\""
                        + Ed25519Keys.publicKeyB64(Ed25519Keys.generate().getPublic()) + "\"}\n");
        Run r = run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer", "ns=2;s=Recipe/Rpm", "Double", "1500",
                "--registry", reg.toString()));
        assertEquals(1, r.code(), r.out());
        assertEquals("principal-not-registered", r.json().get("reason").asText());
        assertEquals("not-registered", r.json().get("checked").get("trustedKey").asText());
    }

    @Test void aRegisteredPrincipalIsAllowed(@TempDir Path reg) throws Exception {
        Files.createDirectories(reg.resolve("identity"));
        Files.writeString(reg.resolve("identity/authorized-keys.jsonl"),
                "{\"principal\":\"recipe-writer\",\"publicKey\":\""
                        + Ed25519Keys.publicKeyB64(Ed25519Keys.generate().getPublic()) + "\"}\n");
        Run r = run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer", "ns=2;s=Recipe/Rpm", "Double", "1500",
                "--registry", reg.toString()));
        assertEquals(0, r.code(), r.out());
        assertEquals("registered", r.json().get("checked").get("trustedKey").asText());
    }

    @Test void configurationErrorsExitTwo(@TempDir Path d) throws Exception {
        assertEquals(2, run(cmd(d.resolve("missing.json").toString(), "recipe-edge-cmd", "recipe-writer",
                "ns=2;s=Recipe/Rpm", "Double", "1500")).code());
        Path broken = Files.writeString(d.resolve("broken.json"), "{not json");
        assertEquals(2, run(cmd(broken.toString(), "recipe-edge-cmd", "recipe-writer",
                "ns=2;s=Recipe/Rpm", "Double", "1500")).code());
        assertEquals(2, run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer",
                "ns=2;s=Recipe/Rpm", "Double", "fast")).code());
        assertEquals(2, run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer",
                "ns=2;s=Recipe/Rpm", "Double", "1500", "--registry", d.resolve("nope").toString())).code());
        assertEquals(2, run("--policy", COMMAND_POLICY).code());
        assertEquals(2, run(cmd(COMMAND_POLICY, "recipe-edge-cmd", "recipe-writer",
                "ns=2;s=Recipe/Rpm", "Double", "1500", "--bogus", "x")).code());
    }

    @Test void theDispatcherRoutesPolicyEval() {
        assertEquals(1, GatesCli.run(new String[]{"policy-eval", "--policy", LEGACY_POLICY, "--group", "Bifrost:Line1",
                "--edge", "recipe-edge-cmd", "--principal", "recipe-writer", "--command", "ns=2;s=Recipe/Rpm",
                "--type", "Double", "--value", "1500"}));
    }

    /** The new example policy passes the existing form lint. */
    @Test void theCommandPolicyPassesTheLint() {
        assertEquals(0, PolicyGate.run(new String[]{COMMAND_POLICY}));
    }
}
