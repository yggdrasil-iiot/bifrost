package yggdrasil.bifrost.heimdall;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import yggdrasil.bifrost.core.acl.CommandAuthorizer;
import yggdrasil.bifrost.core.acl.CommandPolicy;
import yggdrasil.bifrost.core.acl.CommandRequest;
import yggdrasil.bifrost.core.acl.Target;

/** B1: the start checks on the command policy, and the command-only example policy against the legacy one. */
class NcmdOpcUaBridgeMainPolicyTest {

    private static final String LEGACY = "registry/policy.json";
    private static final String COMMAND = "registry/policy.command.json";
    private static final Target CMD_EDGE = new Target("Bifrost:Line1", "recipe-edge-cmd", null);

    private static NcmdOpcUaBridgeMain.Config config(Map<String, String> env) {
        return NcmdOpcUaBridgeMain.resolve(env::get);
    }

    @Test void aMissingPolicyStopsTheStartWithItsOwnReason(@TempDir Path d) {
        var e = assertThrows(IllegalStateException.class,
                () -> NcmdOpcUaBridgeMain.loadPolicy(d.resolve("absent.json").toString()));
        assertTrue(e.getMessage().startsWith("policy.unreadable:"), e.getMessage());
    }

    @Test void aPolicyThatDoesNotParseStopsTheStartWithItsOwnReason(@TempDir Path d) throws Exception {
        Path broken = Files.writeString(d.resolve("p.json"), "{\"version\":\"1.0.0\",\"rules\":[");
        var e = assertThrows(IllegalStateException.class, () -> NcmdOpcUaBridgeMain.loadPolicy(broken.toString()));
        assertTrue(e.getMessage().startsWith("policy.invalid:"), e.getMessage());
        Path noRules = Files.writeString(d.resolve("q.json"), "{\"version\":\"1.0.0\",\"default\":\"deny\"}");
        e = assertThrows(IllegalStateException.class, () -> NcmdOpcUaBridgeMain.loadPolicy(noRules.toString()));
        assertTrue(e.getMessage().startsWith("policy.invalid:"), e.getMessage());
    }

    @Test void requireMatchingRuleIsOffByDefault() {
        assertFalse(NcmdOpcUaBridgeMain.requireMatchingRule(k -> null));
        assertTrue(NcmdOpcUaBridgeMain.requireMatchingRule(Map.of("REQUIRE_MATCHING_RULE", "on")::get));
    }

    /** B1-01 at start: the legacy policy grants nothing on the default command edge. */
    @Test void aWritingDeploymentRefusesAPolicyWithNoRuleForItsEdge() {
        CommandPolicy legacy = NcmdOpcUaBridgeMain.loadPolicy(LEGACY);
        var cfg = config(Map.of("POLICY_PATH", LEGACY));
        assertEquals("recipe-edge-cmd", cfg.edge());
        assertEquals(0, NcmdOpcUaBridgeMain.rulesForEdge(legacy, cfg.group(), cfg.edge()));
        var e = assertThrows(IllegalStateException.class,
                () -> NcmdOpcUaBridgeMain.assertRuleForEdge(legacy, cfg, true));
        assertTrue(e.getMessage().startsWith("policy.no-rule-for-edge:"), e.getMessage());
    }

    /** The intended deny-all deployment keeps starting when the check is off. */
    @Test void aDenyAllDeploymentStillStarts() {
        CommandPolicy legacy = NcmdOpcUaBridgeMain.loadPolicy(LEGACY);
        assertDoesNotThrow(() -> NcmdOpcUaBridgeMain.assertRuleForEdge(legacy, config(Map.of()), false));
    }

    @Test void theCommandPolicyHasRulesForTheCommandEdgeOnly() {
        CommandPolicy policy = NcmdOpcUaBridgeMain.loadPolicy(COMMAND);
        assertEquals(3, NcmdOpcUaBridgeMain.rulesForEdge(policy, "Bifrost:Line1", "recipe-edge-cmd"));
        assertEquals(0, NcmdOpcUaBridgeMain.rulesForEdge(policy, "Bifrost:Line1", "recipe-edge"));
        assertDoesNotThrow(() -> NcmdOpcUaBridgeMain.assertRuleForEdge(policy,
                config(Map.of("POLICY_PATH", COMMAND)), true));
        policy.rules().forEach(r -> {
            assertEquals("recipe-writer", r.principal());
            assertEquals("Bifrost:Line1", r.target().group());
            assertEquals("recipe-edge-cmd", r.target().edge());
        });
    }

    /** B1-02 at the authorizer: write and call on the command edge, for the signed principal. */
    @Test void theCommandPolicyAllowsTheWriteAndTheCall() {
        CommandPolicy policy = NcmdOpcUaBridgeMain.loadPolicy(COMMAND);
        CommandAuthorizer a = new CommandAuthorizer();
        var rpm = a.authorize(policy, new CommandRequest(CMD_EDGE, "ns=2;s=Recipe/Rpm", 1500.0, "Double",
                "recipe-writer"));
        assertTrue(rpm.allowed());
        assertEquals("cmd-rpm", rpm.ruleId());
        assertTrue(a.authorize(policy, new CommandRequest(CMD_EDGE, "ns=2;s=Recipe/ApplyRecipe", true, "Boolean",
                "recipe-writer")).allowed());
        assertFalse(a.authorize(policy, new CommandRequest(CMD_EDGE, "ns=2;s=Recipe/Rpm", 1500.0, "Double",
                "intruder")).allowed());
        assertFalse(a.authorize(policy, new CommandRequest(new Target("Bifrost:Line1", "recipe-edge", null),
                "ns=2;s=Recipe/Rpm", 1500.0, "Double", "recipe-writer")).allowed());
    }

    @Test void theStartLineNamesTheConfigurationAndNoSecret(@TempDir Path ledger) {
        var cfg = config(Map.of("POLICY_PATH", COMMAND, "COMMAND_LEDGER_PATH", ledger.toString(),
                "REQUIRE_COMMAND_LEDGER", "true"));
        String line = NcmdOpcUaBridgeMain.startupLine(cfg, true);
        assertTrue(line.contains("group=Bifrost:Line1"), line);
        assertTrue(line.contains("edge=recipe-edge-cmd"), line);
        assertTrue(line.contains("policy=" + COMMAND), line);
        assertTrue(line.contains("requireSignedCommand=true"), line);
        assertTrue(line.contains("requireSignedActivation=true"), line);
        assertTrue(line.contains("logOnly=false"), line);
        assertTrue(line.contains("requireMatchingRule=true"), line);
        assertTrue(line.contains("commandLedger=present " + ledger + " (required)"), line);
        assertTrue(NcmdOpcUaBridgeMain.startupLine(config(Map.of()), false).contains("commandLedger=unset"));
        assertTrue(NcmdOpcUaBridgeMain.startupLine(config(Map.of("COMMAND_LEDGER_PATH",
                ledger.resolve("later").toString())), false).contains("commandLedger=to-create "));
    }
}
