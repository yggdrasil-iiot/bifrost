package yggdrasil.bifrost.heimdall;
import static org.junit.jupiter.api.Assertions.*;
import java.util.Map;
import org.junit.jupiter.api.Test;

class NcmdOpcUaBridgeMainConfigTest {

    // ----- R3: OPC-UA identity -----

    @Test
    void identityDirDefaultsToUnset() {
        assertNull(NcmdOpcUaBridgeMain.resolve(k -> null).identityDir());
    }

    @Test
    void identityDirIsReadFromTheEnvironment() {
        assertEquals("/etc/heimdall/pki", NcmdOpcUaBridgeMain.resolve(
                k -> "HEIMDALL_IDENTITY_DIR".equals(k) ? "/etc/heimdall/pki" : null).identityDir());
    }

    @Test
    void serverTrustDirIsReadFromTheEnvironmentAndDefaultsToUnset() {
        assertNull(NcmdOpcUaBridgeMain.resolve(k -> null).serverTrustDir());
        assertEquals("/etc/heimdall/server-trust", NcmdOpcUaBridgeMain.resolve(
                k -> "HEIMDALL_SERVER_TRUST_DIR".equals(k) ? "/etc/heimdall/server-trust" : null).serverTrustDir());
    }

    /** An identity presented to an unauthenticated server is the defect, so the pair is all or nothing. */
    @Test
    void anIdentityWithoutAServerTrustListRefusesToStart() {
        var cfg = NcmdOpcUaBridgeMain.resolve(Map.of("HEIMDALL_IDENTITY_DIR", "/pki")::get);
        var e = assertThrows(IllegalStateException.class, () -> NcmdOpcUaBridgeMain.loadServerTrust(cfg));
        assertTrue(e.getMessage().contains("HEIMDALL_SERVER_TRUST_DIR"), e.getMessage());
    }

    /** The anonymous None path checks no server certificate, so a trust list there would only look applied. */
    @Test
    void aServerTrustListWithoutAnIdentityRefusesToStart() {
        var cfg = NcmdOpcUaBridgeMain.resolve(Map.of("HEIMDALL_SERVER_TRUST_DIR", "/trust")::get);
        var e = assertThrows(IllegalStateException.class, () -> NcmdOpcUaBridgeMain.loadServerTrust(cfg));
        assertTrue(e.getMessage().contains("HEIMDALL_IDENTITY_DIR"), e.getMessage());
    }

    @Test
    void neitherIsTheAnonymousPathUnchanged() throws Exception {
        assertNull(NcmdOpcUaBridgeMain.loadServerTrust(NcmdOpcUaBridgeMain.resolve(k -> null)));
    }

    /**
     * Derived, and per-edge: two edges must be two principals to the server, or a per-edge write
     * permission cannot mean anything.
     */
    @Test
    void applicationUriIsDerivedFromGroupAndEdge() {
        assertEquals("urn:bifrost:heimdall:Bifrost-Line1:recipe-edge",
                NcmdOpcUaBridgeMain.applicationUri("Bifrost:Line1", "recipe-edge"));
        assertNotEquals(NcmdOpcUaBridgeMain.applicationUri("Bifrost:Line1", "recipe-edge"),
                        NcmdOpcUaBridgeMain.applicationUri("Bifrost:Line1", "mixer-edge"));
    }

    // ----- R0: health endpoint + apply stripes -----

    @Test
    void healthPortDefaultsTo9090AndZeroDisables() {
        assertEquals(9090, NcmdOpcUaBridgeMain.resolve(k -> null).healthPort());
        assertEquals(0, NcmdOpcUaBridgeMain.resolve(k -> "HEALTH_PORT".equals(k) ? "0" : null).healthPort());
    }

    @Test
    void healthPortIsReadFromTheEnvironment() {
        assertEquals(9091, NcmdOpcUaBridgeMain.resolve(k -> "HEALTH_PORT".equals(k) ? "9091" : null).healthPort());
    }

    /** A garbled port must not silently pick a different one — fall to the default and say so. */
    @Test
    void anUnparseableHealthPortFallsToTheDefault() {
        assertEquals(9090, NcmdOpcUaBridgeMain.resolve(k -> "HEALTH_PORT".equals(k) ? "banana" : null).healthPort());
    }

    @Test
    void applyThreadsDefaultToFour() {
        assertEquals(4, NcmdOpcUaBridgeMain.resolve(k -> null).applyThreads());
    }

    /** The default alone is satisfied by a hard-coded 4 — prove the variable is actually read. */
    @Test
    void applyThreadsAreReadFromTheEnvironment() {
        assertEquals(8, NcmdOpcUaBridgeMain.resolve(
                k -> "HEIMDALL_APPLY_THREADS".equals(k) ? "8" : null).applyThreads());
    }
    @Test void activationEnvResolved() {
        var cfg = NcmdOpcUaBridgeMain.resolve(Map.of(
            "ACTIVATION_TARGET","Line1", "ACTIVATION_PATH","/reg")::get);
        assertEquals("Line1", cfg.activationTarget());
        assertEquals("/reg", cfg.activationPath());
    }
    @Test void activationDefaultsNull() {
        var cfg = NcmdOpcUaBridgeMain.resolve(Map.<String,String>of()::get);
        assertNull(cfg.activationTarget());
        assertNull(cfg.activationPath());
    }

    // ENFORCEMENT_LOG_ONLY — the one flag whose OFF is the STRICT setting, so an absent or
    // unparseable value must land on full enforcement rather than on the permissive side.
    @Test void logOnlyDefaultsOff() {
        assertFalse(NcmdOpcUaBridgeMain.resolve(Map.<String,String>of()::get).enforcementLogOnly());
    }

    @Test void logOnlyAcceptsTrueOnOne() {
        for (String v : new String[]{"true", "TRUE", "on", "1"}) {
            assertTrue(NcmdOpcUaBridgeMain.resolve(Map.of("ENFORCEMENT_LOG_ONLY", v)::get).enforcementLogOnly(), v);
        }
    }

    @Test void logOnlyUnrecognizedFallsToEnforcing() {
        for (String v : new String[]{"yes", "shadow", "0.5"}) {
            assertFalse(NcmdOpcUaBridgeMain.resolve(Map.of("ENFORCEMENT_LOG_ONLY", v)::get).enforcementLogOnly(), v);
        }
    }

    // The shared flag parser must not have changed how the REQUIRE_* bars resolve.
    @Test void requireFlagsStillParseOnAndAnchoredImpliesSigned() {
        var signed = NcmdOpcUaBridgeMain.resolve(Map.of("REQUIRE_SIGNED_ACTIVATION", "on")::get);
        assertTrue(signed.requireSignedActivation());
        assertFalse(signed.requireAnchoredActivation());
        var anchored = NcmdOpcUaBridgeMain.resolve(Map.of("REQUIRE_ANCHORED_ACTIVATION", "1")::get);
        assertTrue(anchored.requireAnchoredActivation());
        assertTrue(anchored.requireSignedActivation(), "anchored presupposes authN");
        var garbage = NcmdOpcUaBridgeMain.resolve(Map.of("REQUIRE_SIGNED_ACTIVATION", "maybe")::get);
        assertTrue(garbage.requireSignedActivation(), "an unrecognized value falls to the default, ON");
        var off = NcmdOpcUaBridgeMain.resolve(Map.of("REQUIRE_SIGNED_ACTIVATION", "off")::get);
        assertFalse(off.requireSignedActivation());
    }

    // The signing bars are on unless a deployment names them off; unset and blank both mean the default.
    @Test void signingBarsAreOnByDefault() {
        var unset = NcmdOpcUaBridgeMain.resolve(Map.<String, String>of()::get);
        assertTrue(unset.requireSignedActivation());
        assertTrue(unset.requireSignedCommand());
        assertFalse(unset.requireAnchoredActivation(), "anchoring needs an anchor store and stays opt-in");
        var blank = NcmdOpcUaBridgeMain.resolve(
                Map.of("REQUIRE_SIGNED_ACTIVATION", " ", "REQUIRE_SIGNED_COMMAND", "")::get);
        assertTrue(blank.requireSignedActivation());
        assertTrue(blank.requireSignedCommand());
        for (String v : new String[]{"false", "OFF", "0"}) {
            var off = NcmdOpcUaBridgeMain.resolve(
                    Map.of("REQUIRE_SIGNED_ACTIVATION", v, "REQUIRE_SIGNED_COMMAND", v)::get);
            assertFalse(off.requireSignedActivation(), v);
            assertFalse(off.requireSignedCommand(), v);
        }
        assertTrue(NcmdOpcUaBridgeMain.resolve(Map.of("REQUIRE_SIGNED_COMMAND", "maybe")::get).requireSignedCommand());
    }

    // Off by default so an edge upgraded under a ledger with unpublished entries keeps binding them, with a WARN.
    @Test void requirePublishedActivationIsOffByDefaultAndParsesOn() {
        assertFalse(NcmdOpcUaBridgeMain.resolve(Map.<String, String>of()::get).requirePublishedActivation());
        assertTrue(NcmdOpcUaBridgeMain.resolve(Map.of("REQUIRE_PUBLISHED_ACTIVATION", "on")::get).requirePublishedActivation());
    }

    @Test void aRequiredLedgerHeadNeedsItsKeyAndIsOffByDefault(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.util.function.Function<Map<String, String>, yggdrasil.bifrost.core.command.LedgerKey> key = e -> {
            try {
                return NcmdOpcUaBridgeMain.ledgerKey(e::get, NcmdOpcUaBridgeMain.resolve(e::get));
            } catch (java.io.IOException x) {
                throw new java.io.UncheckedIOException(x);
            }
        };
        assertNull(key.apply(Map.of()));
        assertThrows(IllegalStateException.class, () -> key.apply(Map.of("REQUIRE_COMMAND_LEDGER_HEAD", "on")));
        Map<String, String> on = Map.of("REQUIRE_COMMAND_LEDGER_HEAD", "on", "HEIMDALL_LEDGER_KEY_DIR", dir.toString(), "SPB_GROUP", "g", "SPB_EDGE", "e");
        assertThrows(java.io.UncheckedIOException.class, () -> key.apply(on));
        assertEquals(0, EdgeLedger.run(new String[]{"seal", dir.toString(), dir.resolve("ledger").toString(), "g", "e"}));
        assertNotNull(key.apply(on));
        assertEquals(1, EdgeLedger.run(new String[]{"seal", dir.toString(), dir.resolve("ledger").toString(), "g", "e"}), "not over an existing head");
        assertEquals(2, EdgeLedger.run(new String[]{"seal", dir.toString()}));
    }
}
