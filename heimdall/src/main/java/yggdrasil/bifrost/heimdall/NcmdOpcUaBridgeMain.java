package yggdrasil.bifrost.heimdall;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Function;

import com.fasterxml.jackson.databind.ObjectMapper;

import yggdrasil.bifrost.core.acl.AclMapperFactory;
import yggdrasil.bifrost.core.acl.CommandPolicy;
import yggdrasil.bifrost.core.activation.ActivationEvent;
import yggdrasil.bifrost.core.activation.ArtifactResolver;
import yggdrasil.bifrost.core.activation.LineEndings;
import yggdrasil.bifrost.core.activation.PublicationRef;
import yggdrasil.bifrost.core.activation.PublishedRecipe;
import yggdrasil.bifrost.core.activation.Sha256;
import yggdrasil.bifrost.core.conformance.ConformancePolicy;
import yggdrasil.bifrost.core.conformance.MasterSpecStore;
import yggdrasil.bifrost.core.schema.DefinitionStore;
import yggdrasil.bifrost.core.schema.JsonMapperFactory;
import yggdrasil.bifrost.core.schema.MasterSpec;
import yggdrasil.bifrost.core.schema.UdtDefinition;

/**
 * Runnable self-bridge. Wires the broker, the OPC-UA endpoint, the Sparkplug identity, and the edge
 * policy from env/args (with demo defaults), then connects and prints {@code [BRIDGE] ready} — the
 * line the Chunk-3 gate waits on.
 *
 * <pre>
 *   MQTT_URL     tcp://localhost:1883            (broker)
 *   OPCUA_URL    opc.tcp://localhost:48400       (OPC-UA server / sim)
 *   SPB_GROUP    Bifrost:Line1
 *   SPB_EDGE     recipe-edge
 *   POLICY_PATH  registry/policy.json
 *   REQUIRE_MATCHING_RULE false  (on: refuse to start when the policy has no rule for SPB_GROUP/SPB_EDGE)
 *
 *   ENFORCEMENT_LOG_ONLY  false      (rollout mode: log what would be denied, apply it anyway)
 *
 *   HEALTH_PORT            9090      (/healthz; 0 disables the endpoint)
 *   HEIMDALL_APPLY_THREADS 4         (per-node ordering stripes for the apply path)
 *
 *   HEIMDALL_IDENTITY_DIR  (unset)   (OPC-UA keypair + certificate dir; unset = anonymous/None)
 *   HEIMDALL_SERVER_TRUST_DIR (unset) (trusted OPC-UA server certificates, PKI layout; required with
 *                                      an identity, refused without one)
 *
 *   REQUIRE_SIGNED_COMMAND true      (every NCMD write must carry a verified sub/sig; not shadowed by log-only)
 *   REQUIRE_SIGNED_ACTIVATION true   (a governed activation binds only from a signed ledger)
 *   HEIMDALL_REPLAY_WINDOW 1024      (recently-seen command ids kept for replay refusal)
 *
 *   COMMAND_LEDGER_PATH    (unset)   (root of the chained command record; unset = no record)
 *   REQUIRE_COMMAND_LEDGER false     (an unwritable INTENT entry refuses the command)
 *   REQUIRE_COMMAND_LEDGER_HEAD false (the ledger is sealed: its signed head says where it ends, and a ledger that does
 *                                    not match refuses every command; implies REQUIRE_COMMAND_LEDGER)
 *   HEIMDALL_LEDGER_KEY_DIR (HEIMDALL_IDENTITY_DIR) (where EdgeLedger put the key that signs the head)
 *
 *   REQUIRE_PUBLISHED_ACTIVATION false (an active entry that names no publication refuses to bind)
 * </pre>
 *
 * Run: {@code mvn -q compile exec:java -Dexec.mainClass=yggdrasil.bifrost.heimdall.NcmdOpcUaBridgeMain}
 */
public final class NcmdOpcUaBridgeMain {

    /**
     * Resolved runtime configuration — a testable seam around the env lookups below.
     * {@code requireSignedActivation} (env {@code REQUIRE_SIGNED_ACTIVATION}, default ON) selects the
     * edge's ledger-trust check: off → T4 structural chain (verifyChain); on → full
     * {@link yggdrasil.bifrost.core.identity.SignedLedgerVerifier} (structural + dual-sig + signed head).
     * {@code requireAnchoredActivation} (env {@code REQUIRE_ANCHORED_ACTIVATION}, default OFF) raises the bar
     * one tier further to {@link yggdrasil.bifrost.core.identity.TrustLevel#ANCHORED} (adds the external
     * anchor cross-check + four-eyes head); it IMPLIES signed (anchored presupposes authN). {@code anchorStore}
     * ({@code ANCHOR_STORE}, file|git) and {@code anchorDir} ({@code ANCHOR_DIR}) pick the anchor witness.
     * {@code requirePublishedActivation} (env {@code REQUIRE_PUBLISHED_ACTIVATION}, default OFF) refuses an active
     * entry written before activation named its publication; off, such an entry binds spec/ with a WARN.
     */
    record Config(String broker, String opcua, String group, String edge, String policyPath,
                  String registryPath, String conformancePath, String activationPath, String activationTarget,
                  boolean requireSignedActivation, boolean requireAnchoredActivation, String anchorStore,
                  String anchorDir, boolean enforcementLogOnly, int healthPort, int applyThreads, String identityDir,
                  boolean requireSignedCommand, int replayWindow,
                  String commandLedgerPath, boolean requireCommandLedger, int certWarnDays,
                  boolean requirePublishedActivation, String serverTrustDir, String applicationUriOverride) {}

    /**
     * Whether the two signing bars, {@code REQUIRE_SIGNED_ACTIVATION} and {@code REQUIRE_SIGNED_COMMAND},
     * are on when unset: they are. A deployment that runs without signing says so with {@code off}.
     */
    static final boolean REQUIRE_SIGNED_BY_DEFAULT = true;

    /**
     * Tri-state flag parse shared by every boolean env toggle. {@code true/on/1} and {@code false/off/0}
     * are recognized; unset or blank is the flag's default; anything else falls to that default with a
     * loud WARN, because a mis-set security toggle that silently changes enforcement is worse than either
     * setting.
     *
     * <p>The default is the safe fall for every flag: ON for the signing bars, OFF for
     * {@code ENFORCEMENT_LOG_ONLY} (full enforcement), and OFF for the remaining {@code REQUIRE_*} bars,
     * where OFF is the weaker setting and the WARN is the whole protection.
     */
    private static boolean flag(Function<String, String> getenv, String key, boolean dflt, String offNote) {
        String v = env(getenv, key, "").strip();
        if (v.isEmpty()) return dflt;
        if ("true".equalsIgnoreCase(v) || "on".equalsIgnoreCase(v) || "1".equals(v)) return true;
        if ("false".equalsIgnoreCase(v) || "off".equalsIgnoreCase(v) || "0".equals(v)) return false;
        System.err.println("[BRIDGE] WARN: " + key + "='" + v + "' not recognized - treating as "
                + (dflt ? "ON" : "OFF" + offNote) + " (the default). Use true/on/1 or false/off/0.");
        return dflt;
    }

    static Config resolve(Function<String, String> getenv) {
        String broker = env(getenv, "MQTT_URL", "tcp://localhost:1883");
        String opcua = env(getenv, "OPCUA_URL", "opc.tcp://localhost:48400");
        String group = env(getenv, "SPB_GROUP", "Bifrost:Line1");
        // The command edge, never the data edge: an unconfigured Heimdall must not birth Muninn's node.
        String edge = env(getenv, "SPB_EDGE", DEFAULT_COMMAND_EDGE);
        String policyPath = env(getenv, "POLICY_PATH", "registry/policy.json");
        String registryPath = env(getenv, "REGISTRY_PATH", "registry");
        String conformancePath = env(getenv, "CONFORMANCE_PATH", null);
        String activationPath = env(getenv, "ACTIVATION_PATH", null);
        String activationTarget = env(getenv, "ACTIVATION_TARGET", null);
        // NB: Boolean.parseBoolean("on") is FALSE — accept on/1/true so the gate's =on and =true both work.
        boolean requireSigned = flag(getenv, "REQUIRE_SIGNED_ACTIVATION", REQUIRE_SIGNED_BY_DEFAULT, " (structural-only)");
        boolean requireAnchored = flag(getenv, "REQUIRE_ANCHORED_ACTIVATION", false, "");
        boolean requireSignedEffective = requireSigned || requireAnchored;   // anchored presupposes authN
        // Deliberately NOT warned about: log-only together with a REQUIRE_*_ACTIVATION bar. The two are
        // orthogonal -- the bars decide which ledger the edge will trust before it binds, log-only decides
        // whether commands are refused -- so raising the ladder while still in log-only is an ordinary
        // rollout state. The startup line below already says in plain words that nothing is being blocked.
        boolean logOnly = flag(getenv, "ENFORCEMENT_LOG_ONLY", false, "");
        String anchorStore = env(getenv, "ANCHOR_STORE", "file");
        String anchorDir = env(getenv, "ANCHOR_DIR", null);
        int healthPort = intEnv(getenv, "HEALTH_PORT", 9090);
        int applyThreads = intEnv(getenv, "HEIMDALL_APPLY_THREADS", 4);
        int certWarnDays = intEnv(getenv, "HEIMDALL_CERT_WARN_DAYS", 30);
        String identityDir = env(getenv, "HEIMDALL_IDENTITY_DIR", null);
        String serverTrustDir = env(getenv, "HEIMDALL_SERVER_TRUST_DIR", null);
        boolean requireSignedCommand = flag(getenv, "REQUIRE_SIGNED_COMMAND", REQUIRE_SIGNED_BY_DEFAULT, "");
        int replayWindow = intEnv(getenv, "HEIMDALL_REPLAY_WINDOW", 1024);
        String commandLedgerPath = env(getenv, "COMMAND_LEDGER_PATH", null);
        boolean requireCommandLedger = flag(getenv, "REQUIRE_COMMAND_LEDGER", false, "");
        boolean requirePublished = flag(getenv, "REQUIRE_PUBLISHED_ACTIVATION", false, "");
        String applicationUriOverride = env(getenv, "HEIMDALL_APPLICATION_URI", null);
        return new Config(broker, opcua, group, edge, policyPath, registryPath, conformancePath, activationPath,
                activationTarget, requireSignedEffective, requireAnchored, anchorStore, anchorDir, logOnly,
                healthPort, applyThreads, identityDir, requireSignedCommand, replayWindow,
                commandLedgerPath, requireCommandLedger, certWarnDays, requirePublished, serverTrustDir,
                applicationUriOverride);
    }

    /**
     * {@code REQUIRE_MATCHING_RULE} (default OFF): a deployment that exists to write turns it on, and the edge then
     * refuses to start when its policy has no rule for its own group and edge. Off, a policy with no such rule is
     * the intended deny-all deployment and starts as before.
     */
    static boolean requireMatchingRule(Function<String, String> getenv) {
        return flag(getenv, "REQUIRE_MATCHING_RULE", false, "");
    }

    /**
     * The start configuration in one line, before the ledger, policy or device is touched: group, command edge,
     * policy path, the signing bars, log-only, and whether the command ledger directory is set and present.
     * Paths only, never key material.
     */
    static String startupLine(Config config, boolean requireMatchingRule) {
        String ledger;
        if (config.commandLedgerPath() == null || config.commandLedgerPath().isBlank()) ledger = "unset";
        else ledger = (Files.isDirectory(Path.of(config.commandLedgerPath())) ? "present " : "to-create ")
                + config.commandLedgerPath();
        return "[BRIDGE] start group=" + config.group() + " edge=" + config.edge()
                + " policy=" + config.policyPath() + " registry=" + config.registryPath()
                + " requireSignedCommand=" + config.requireSignedCommand()
                + " requireSignedActivation=" + config.requireSignedActivation()
                + " logOnly=" + config.enforcementLogOnly()
                + " requireMatchingRule=" + requireMatchingRule
                + " commandLedger=" + ledger
                + (config.requireCommandLedger() ? " (required)" : "");
    }

    /**
     * Read the command policy or stop with a coded reason: {@code policy.unreadable} for a missing or unreadable
     * file, {@code policy.invalid} for one that does not parse or has no rules array or default.
     */
    static CommandPolicy loadPolicy(String policyPath) {
        Path p = Path.of(policyPath);
        if (!Files.isRegularFile(p) || !Files.isReadable(p)) {
            throw new IllegalStateException("policy.unreadable: " + policyPath);
        }
        CommandPolicy policy;
        try {
            policy = AclMapperFactory.create().readValue(p.toFile(), CommandPolicy.class);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("policy.invalid: " + policyPath + ": " + e.getMessage(), e);
        }
        if (policy == null || policy.rules() == null || policy.defaultEffect() == null) {
            throw new IllegalStateException("policy.invalid: " + policyPath + " has no rules array or no default");
        }
        return policy;
    }

    /** Rules whose target can match this edge: the same field rules {@code CommandAuthorizer} applies. */
    static long rulesForEdge(CommandPolicy policy, String group, String edge) {
        return policy.rules().stream()
                .filter(r -> r.target() != null && fieldMatches(r.target().group(), group)
                        && fieldMatches(r.target().edge(), edge))
                .count();
    }

    private static boolean fieldMatches(String rule, String actual) {
        return rule == null || "*".equals(rule) || rule.equals(actual);
    }

    /** With {@code REQUIRE_MATCHING_RULE} on, a policy that grants nothing on this edge stops the start. */
    static void assertRuleForEdge(CommandPolicy policy, Config config, boolean requireMatchingRule) {
        if (requireMatchingRule && rulesForEdge(policy, config.group(), config.edge()) == 0) {
            throw new IllegalStateException("policy.no-rule-for-edge: " + config.policyPath() + " has no rule for "
                    + config.group() + "/" + config.edge() + " and REQUIRE_MATCHING_RULE is on");
        }
    }

    /** Heimdall's default Sparkplug edge id: its own command edge, next to Muninn's data edge. */
    static final String DEFAULT_COMMAND_EDGE = "recipe-edge-cmd";

    /**
     * The command ledger's directory, which stage A makes required: the command node's bdSeq is
     * persisted under it, and without a durable bdSeq a restart could reuse a number a broker still
     * holds in a Will.
     */
    static Path requireCommandLedgerPath(Config config) {
        if (config.commandLedgerPath() == null || config.commandLedgerPath().isBlank()) {
            throw new IllegalStateException("command.node: COMMAND_LEDGER_PATH is required"
                    + " (the Sparkplug bdSeq of " + config.edge() + " is persisted under it)");
        }
        return Path.of(config.commandLedgerPath());
    }

    /**
     * The applicationUri the edge announces: {@code HEIMDALL_APPLICATION_URI} when set, otherwise
     * {@link #applicationUri(String, String)}.
     */
    static String effectiveApplicationUri(Config config) {
        return config.applicationUriOverride() != null
                ? config.applicationUriOverride() : applicationUri(config.group(), config.edge());
    }

    /**
     * Load the edge's OPC-UA identity, or null on the anonymous path, refusing two states before any
     * MQTT CONNECT and any OPC-UA connect (the OPC-UA connect failure is swallowed at startup, so a
     * mismatch found there would read as a server fault and the edge would run on):
     *
     * <ul>
     *   <li>{@code identity.uri.override-without-certificate}: the override set with no existing
     *       certificate. The override only carries an existing certificate across a Sparkplug rename,
     *       keeping its thumbprint and the server's trust; a new identity is created only under the
     *       derived URI, so two edges stay two principals.
     *   <li>{@code identity.uri.mismatch}: an existing certificate whose subjectAltName URI is not the
     *       effective URI, or that carries no URI or more than one. OPC UA Part 6 requires the
     *       certificate's URI to equal the announced applicationUri.
     * </ul>
     */
    static EdgeIdentity loadIdentity(Config config) throws Exception {
        String uri = effectiveApplicationUri(config);
        boolean overridden = config.applicationUriOverride() != null;
        if (config.identityDir() == null) {
            if (overridden) {
                throw new IllegalStateException("identity.uri.override-without-certificate:"
                        + " HEIMDALL_APPLICATION_URI is set but HEIMDALL_IDENTITY_DIR is not");
            }
            return null;
        }
        Path dir = Path.of(config.identityDir());
        if (overridden && !EdgeIdentity.exists(dir)) {
            throw new IllegalStateException("identity.uri.override-without-certificate: " + dir
                    + " holds no identity; a new identity is created only under the derived URI "
                    + applicationUri(config.group(), config.edge()) + " (unset HEIMDALL_APPLICATION_URI)");
        }
        EdgeIdentity identity = EdgeIdentity.loadOrCreate(dir, uri);
        java.util.List<String> sans = EdgeIdentity.subjectAltNameUris(identity.certificate());
        if (sans.size() != 1 || !sans.get(0).equals(uri)) {
            throw new IllegalStateException("identity.uri.mismatch: certificate in " + dir + " carries "
                    + sans + " but the effective applicationUri is " + uri + "; run EdgeIdentity renew "
                    + dir + " " + uri + ", or set HEIMDALL_APPLICATION_URI to the certificate's URI to keep it");
        }
        return identity;
    }

    /**
     * The OPC-UA servers the edge will present its identity to, or null on the anonymous path.
     *
     * <p>The two settings are all or nothing. An identity without a trust list would sign into any
     * server answering at {@code OPCUA_URL}, which is Milo's default and the defect this closes; a
     * trust list without an identity would look applied while the anonymous {@code None} path checks
     * no server certificate at all. Both refuse to start rather than run with the weaker meaning.
     */
    static ServerTrust loadServerTrust(Config config) throws java.io.IOException {
        boolean identity = config.identityDir() != null;
        boolean trust = config.serverTrustDir() != null;
        if (identity && !trust) {
            throw new IllegalStateException("HEIMDALL_IDENTITY_DIR is set but HEIMDALL_SERVER_TRUST_DIR is not:"
                    + " the edge would present its identity to any OPC-UA server");
        }
        if (trust && !identity) {
            throw new IllegalStateException("HEIMDALL_SERVER_TRUST_DIR is set but HEIMDALL_IDENTITY_DIR is not:"
                    + " the anonymous None path checks no server certificate");
        }
        return trust ? ServerTrust.load(Path.of(config.serverTrustDir())) : null;
    }

    /**
     * The OPC-UA application URI this edge announces, derived rather than configured.
     *
     * <p>Per-edge on purpose: two edges must be two principals to the server, or a per-edge write
     * permission cannot mean anything. Separators are folded for the same reason they are in
     * {@code NcmdOpcUaBridge.clientId}.
     *
     * <p>It is derived in exactly one place because the same value has to reach BOTH the
     * certificate's subjectAltName and the announced application URI. A mismatch between the two is
     * rejected at connect time with an error that reads like a server fault.
     */
    static String applicationUri(String group, String edge) {
        return yggdrasil.bifrost.core.command.EdgeKit.applicationUri(group, edge);
    }

    /**
     * Integer env parse sharing the {@link #flag} idiom: an unparseable value falls to the default
     * with a loud WARN rather than silently becoming something else. A health port that quietly
     * moves is the same class of bug as a mis-set security toggle — you find out from the symptom.
     */
    private static int intEnv(Function<String, String> getenv, String key, int dflt) {
        String v = env(getenv, key, null);
        if (v == null || v.isBlank()) {
            return dflt;
        }
        try {
            return Integer.parseInt(v.strip());
        } catch (NumberFormatException e) {
            System.err.println("[BRIDGE] WARN: " + key + "='" + v + "' is not a number - using " + dflt);
            return dflt;
        }
    }

    /**
     * The optionally-loaded conformance trio. When {@code conformancePath} is null/blank all three are
     * null and the bridge runs pure-authz (② off), exactly as before this feature existed.
     */
    record Conformance(UdtDefinition def, ConformancePolicy policy, MasterSpec recipe) {
        static final Conformance OFF = new Conformance(null, null, null);
    }

    /**
     * Loads the governed {@link ConformancePolicy} from {@code conformancePath}, resolves its equipment
     * {@link UdtDefinition} from the registry, and (recipe-mode only) the active {@link MasterSpec}.
     * Returns {@link Conformance#OFF} when {@code conformancePath} is null/blank.
     */
    static Conformance loadConformance(Config config) throws Exception {
        if (config.conformancePath() == null || config.conformancePath().isBlank()) {
            return Conformance.OFF;
        }
        ObjectMapper cmapper = JsonMapperFactory.create();
        ConformancePolicy cp = cmapper.readValue(Path.of(config.conformancePath()).toFile(), ConformancePolicy.class);
        Path registryDir = Path.of(config.registryPath());
        UdtDefinition cdef = new DefinitionStore(registryDir)
                .load(cp.equipmentRef(), cp.equipmentVersion())
                .orElseThrow(() -> new IllegalStateException("conformance equipment def not in registry: "
                        + cp.equipmentRef() + "@" + cp.equipmentVersion()));
        MasterSpec recipe = null;
        if (cp.dial() != null && "recipe".equals(cp.dial().mode())) {
            String ref = cp.dial().activeRecipeRef();
            if (config.activationTarget() != null && !config.activationTarget().isBlank()) {
                // governed activation: the ledger's active pointer (not the dial) picks the version; verify-then-trust.
                java.nio.file.Path ledgerDir = (config.activationPath() != null && !config.activationPath().isBlank())
                        ? java.nio.file.Path.of(config.activationPath()) : registryDir;
                yggdrasil.bifrost.core.activation.ActivationLedger ledger =
                        new yggdrasil.bifrost.core.activation.ActivationLedger(ledgerDir);
                assertLedgerTrustworthy(ledgerDir, config.activationTarget(), config.requireSignedActivation(),
                        config.requireAnchoredActivation(), config.anchorStore(), config.anchorDir());
                var active = ledger
                        .active(config.activationTarget(), "recipe", ref)
                        .orElseThrow(() -> new IllegalStateException("activation.edge.no-active-pointer: no active recipe for target "
                                + config.activationTarget() + " ref " + ref));
                // kind is "recipe" here because this bind path is recipe-only; the gate authorizes the same
                // (target, "recipe", ref) tuple, so a legitimate activation admitted at the gate is not spuriously
                // denied at the edge. (A non-recipe activation never reaches this bind — it fails at no-active-pointer.)
                assertActivationAuthorized(ledgerDir, config.activationTarget(), "recipe", ref,
                        active.activatedBy(), active.approvedBy(), config.requireSignedActivation());
                if (active.publication() == null) {
                    recipe = bindUnpublished(registryDir, ref, active, config.requirePublishedActivation(), cmapper);
                } else {
                    recipe = bindPublished(registryDir, ref, active, config.requireSignedActivation());
                }
            } else {
                recipe = new MasterSpecStore()
                        .load(registryDir, ref, cp.dial().activeRecipeVersion())
                        .orElseThrow(() -> new IllegalStateException("conformance active recipe not in registry: "
                                + ref + "@" + cp.dial().activeRecipeVersion()));
            }
        }
        System.out.println("[BRIDGE] conformance loaded " + cp.equipmentRef() + "@" + cp.equipmentVersion()
                + " dial=" + (cp.dial() == null ? "none" : cp.dial().mode()));
        return new Conformance(cdef, cp, recipe);
    }

    /**
     * Binds an active entry that names its publication. The publication files are read once; then, in order: the
     * canonical bytes must be the approved bytes, the manifest and envelope must be the ones the entry recorded, the
     * publication must check (manifest, kind, envelope signature and publisher grant, MasterSpec for this ref and
     * version), and a signed-activation edge must not bind an unsigned publication. The MasterSpec bound is the one
     * parsed from the checked bytes. Throws {@link IllegalStateException} with the reason-coded message.
     */
    static MasterSpec bindPublished(Path registryDir, String ref, ActivationEvent active, boolean requireSigned)
            throws java.io.IOException {
        PublicationRef pinned = active.publication();
        java.util.Optional<PublishedRecipe.Snapshot> read;
        try { read = PublishedRecipe.read(registryDir, ref, active.version()); }
        catch (ArtifactResolver.Unresolvable u) {
            throw new IllegalStateException("activation.edge.publication-invalid:" + u.rule() + ": " + u.getMessage());
        }
        PublishedRecipe.Snapshot s = read.orElseThrow(() ->
                new IllegalStateException("activation.edge.publication-missing: recipe/" + ref + "/" + active.version()
                        + " is not in the registry"));
        String sha = Sha256.hex(s.canonicalBytes());
        if (!sha.equals(active.contentSha256()))
            throw new IllegalStateException("activation.edge.content-mismatch"
                    + (LineEndings.explainMismatch(s.canonicalBytes(), active.contentSha256()) ? ":line-endings" : "")
                    + ": ref " + ref + "@" + active.version() + " edge sha " + sha + " != approved " + active.contentSha256());
        String manifestSha = Sha256.hex(s.manifestBytes());
        if (!manifestSha.equals(pinned.manifestSha256()))
            throw new IllegalStateException("activation.edge.publication-manifest-mismatch"
                    + (LineEndings.explainMismatch(s.manifestBytes(), pinned.manifestSha256()) ? ":line-endings" : "")
                    + ": manifest.json sha " + manifestSha + " != activated " + pinned.manifestSha256());
        String envelopeSha = s.envelope() == null ? null : Sha256.hex(s.envelope());
        if (!java.util.Objects.equals(envelopeSha, pinned.attestationSha256()))
            throw new IllegalStateException("activation.edge.publication-attestation-mismatch: manifest.dsse.json sha "
                    + envelopeSha + " != activated " + pinned.attestationSha256());
        PublishedRecipe.Checked c;
        try { c = PublishedRecipe.check(registryDir, ref, active.version(), s); }
        catch (ArtifactResolver.Unresolvable u) {
            throw new IllegalStateException("activation.edge.publication-invalid:" + u.rule() + ": " + u.getMessage());
        }
        if (requireSigned && envelopeSha == null)
            throw new IllegalStateException("activation.edge.publication-unsigned: " + ref + "@" + active.version()
                    + " was published unsigned and REQUIRE_SIGNED_ACTIVATION is on");
        System.out.println("[BRIDGE] activation bound " + ref + "@" + active.version()
                + " (approved by " + active.approvedBy() + ", sha256 " + sha + ", published from " + pinned.defRef()
                + (envelopeSha == null ? ", unsigned" : ", signed") + ")");
        return c.spec();
    }

    /**
     * Binds an active entry written before activation named its publication: spec/&lt;ref&gt;/&lt;version&gt;.json,
     * hashed against the approved bytes before it is parsed. With {@code requirePublished} it refuses instead.
     */
    static MasterSpec bindUnpublished(Path registryDir, String ref, ActivationEvent active, boolean requirePublished,
                                      ObjectMapper cmapper) throws java.io.IOException {
        if (requirePublished)
            throw new IllegalStateException("activation.edge.publication-missing: the active entry for " + ref + "@"
                    + active.version() + " names no publication and REQUIRE_PUBLISHED_ACTIVATION is on");
        System.err.println("[BRIDGE] WARN activation.edge.legacy-unpublished: " + ref + "@" + active.version()
                + " was activated without a publication; binding spec/. Publish it and activate again, then set"
                + " REQUIRE_PUBLISHED_ACTIVATION=on.");
        Path specFile = new MasterSpecStore().file(registryDir, ref, active.version());
        if (!java.nio.file.Files.isRegularFile(specFile))
            throw new IllegalStateException("activation.edge.artifact-missing: " + specFile);
        byte[] bytes = java.nio.file.Files.readAllBytes(specFile);      // verify BEFORE parse
        String sha = Sha256.hex(bytes);
        if (!sha.equals(active.contentSha256()))
            throw new IllegalStateException("activation.edge.content-mismatch"
                    + (LineEndings.explainMismatch(bytes, active.contentSha256()) ? ":line-endings" : "")
                    + ": ref " + ref + "@" + active.version()
                    + " edge sha " + sha + " != approved " + active.contentSha256());
        MasterSpec recipe = cmapper.readValue(bytes, MasterSpec.class);
        System.out.println("[BRIDGE] activation bound " + ref + "@" + active.version()
                + " (approved by " + active.approvedBy() + ", sha256 " + sha + ", unpublished)");
        return recipe;
    }

    /**
     * Fail-closed ledger trust check before binding the active version. Three opt-in tiers, highest first:
     * {@code requireAnchored=true} → full {@link yggdrasil.bifrost.core.identity.SignedLedgerVerifier} at
     * {@link yggdrasil.bifrost.core.identity.TrustLevel#ANCHORED} (structural + dual-sig + external anchor
     * cross-check + four-eyes head), fail-closing {@code activation.edge.anchor-denied} on a rollback/behind
     * anchor fault; else {@code requireSigned=true} → {@code SignedLedgerVerifier.verify} (structural +
     * dual-sig + signed head); else T4 structural chain ({@code verifyChain}). {@code SignedLedgerVerifier}
     * runs {@code LedgerChain.verify} first, so structural breaks are still caught in the higher tiers.
     * Throws {@link IllegalStateException} with the reason-coded message on a break.
     */
    static void assertLedgerTrustworthy(java.nio.file.Path ledgerDir, String target, boolean requireSigned,
                                        boolean requireAnchored, String anchorStoreKind, String anchorDir)
            throws java.io.IOException {
        // Audit line: prove from the log which trust check actually ran before binding (a security toggle
        // must be observable — otherwise a mis-set flag silently downgrades enforcement with no signal).
        System.out.println("[BRIDGE] activation trust = "
                + (requireAnchored ? "anchored" : requireSigned ? "signed" : "structural")
                + " (target " + target + ")");
        if (requireAnchored) {
            java.nio.file.Path anchorRepo = (anchorDir != null && !anchorDir.isBlank())
                    ? java.nio.file.Path.of(anchorDir) : ledgerDir;
            if ("git".equals(anchorStoreKind)
                    && yggdrasil.bifrost.core.identity.GitAnchorStore.isColocatedWith(anchorRepo, ledgerDir))
                System.err.println("[BRIDGE] WARN: git anchor repo " + anchorRepo + " is inside the registry "
                        + ledgerDir + " - a registry rollback rolls back this witness too; the co-rollback (#2)"
                        + " guarantee is NOT in force. Set ANCHOR_DIR to a separate off-box protected repo.");
            yggdrasil.bifrost.core.activation.AnchorStore anchors = "git".equals(anchorStoreKind)
                    ? new yggdrasil.bifrost.core.identity.GitAnchorStore(anchorRepo)
                    : new yggdrasil.bifrost.core.activation.FileAnchorStore(anchorRepo);
            var v = yggdrasil.bifrost.core.identity.SignedLedgerVerifier.forRegistry(ledgerDir)
                    .verify(target, yggdrasil.bifrost.core.identity.TrustLevel.ANCHORED, anchors);
            if (!v.intact())
                throw new IllegalStateException("activation.edge.anchor-denied reason=" + v.rule()
                        + " (target " + target + " index " + v.brokenIndex() + ")");
            return;
        }
        if (requireSigned) {
            var v = yggdrasil.bifrost.core.identity.SignedLedgerVerifier.forRegistry(ledgerDir).verify(target);
            if (!v.intact())
                throw new IllegalStateException("activation.edge.signed-ledger-broken: target " + target
                        + " index " + v.brokenIndex() + " rule " + v.rule());
            return;
        }
        var chain = new yggdrasil.bifrost.core.activation.ActivationLedger(ledgerDir).verifyChain(target);
        if (!chain.intact())
            throw new IllegalStateException("activation.edge.ledger-chain-broken: target " + target
                    + " index " + chain.brokenIndex() + " rule " + chain.rule());
    }

    /**
     * Fail-closed activation authZ re-check at the edge (only meaningful with an authenticated subject, i.e.
     * requireSigned). Throws activation.edge.authz-denied on a deny; prints an audit line on pass. No-op when
     * requireSigned is false (authZ presupposes authN).
     *
     * <p>The approver leg accepts APPROVE or, failing that, BREAK_GLASS_APPROVE, and says which -- see the
     * comment at that fallback for why an emergency entry would otherwise stop the edge it was meant to
     * restore. The activator leg is unchanged: a break-glass moves the four-eyes to mint time, it does not
     * relax who may activate.
     */
    static void assertActivationAuthorized(java.nio.file.Path ledgerDir, String target, String kind, String ref,
                                           String activatedBy, String approvedBy, boolean requireSigned) {
        if (!requireSigned) return;
        var policy = yggdrasil.bifrost.core.activation.ActivationPolicyStore.load(ledgerDir);
        var authz = new yggdrasil.bifrost.core.activation.ActivationAuthorizer();
        var a = authz.authorize(policy, activatedBy, yggdrasil.bifrost.core.activation.ActivationAction.ACTIVATE, target, kind, ref);
        if (!a.allowed())
            throw new IllegalStateException("activation.edge.authz-denied: " + activatedBy + " activate [" + a.reason() + "]");
        var p = authz.authorize(policy, approvedBy, yggdrasil.bifrost.core.activation.ActivationAction.APPROVE, target, kind, ref);
        boolean breakGlass = false;
        if (!p.allowed()) {
            // A break-glass approver holds BREAK_GLASS_APPROVE and -- by ActivationPolicyStore's dual-role
            // rule -- never APPROVE. Asking only for APPROVE would therefore fail-close on exactly the entry
            // written during an emergency, and the edge that the emergency was meant to restore would not
            // start. This is a second grant, not a hole: a principal holding neither role is still denied,
            // and the scope on the duty rule binds the same way.
            var bg = authz.authorize(policy, approvedBy,
                    yggdrasil.bifrost.core.activation.ActivationAction.BREAK_GLASS_APPROVE, target, kind, ref);
            if (!bg.allowed())
                throw new IllegalStateException("activation.edge.authz-denied: " + approvedBy + " approve ["
                        + p.reason() + "]");
            breakGlass = true;
        }
        if (breakGlass)
            // Loud at the edge, for the same reason it is loud at the gate: the marking is derived from which
            // role authorized the approval, so this line cannot be omitted by whoever ran the emergency.
            System.out.println("[BRIDGE] BREAK-GLASS activation bound: " + target + " " + kind + "/" + ref
                    + " approved by duty principal " + approvedBy + " (activated by " + activatedBy + ")");
        System.out.println("[BRIDGE] activation authz = ok (by " + activatedBy + "/" + approvedBy
                + (breakGlass ? ", BREAK-GLASS" : "") + ")");
    }

    /**
     * Say how long the edge's certificate has left, and say it in plain words when it is short or gone.
     *
     * <p>THE DECISION THIS RECORDS: an expired certificate does NOT stop the edge. The startup
     * ledger-trust checks above still fail closed and deliberately so -- an untrustworthy model is a
     * governance fault. A lapsed transport credential is an operational one, the same class as the
     * unreachable plant R0 already decided not to die on, and refusing to start here would turn a
     * missed renewal into a stopped line. ENTERPRISE.md 6 asks for exactly this to be decided in
     * advance rather than discovered; this is the decision.
     *
     * <p>What the edge owes instead is a precise diagnosis. Without it the symptom is a Milo connect
     * failure that reads like a server fault, and an operator goes looking at the wrong machine.
     */
    static void reportCertificateLifetime(EdgeIdentity identity, EdgeHealth health, int warnDays,
                                          java.time.Clock clock) {
        long days = identity.daysUntilExpiry(clock);
        health.certDaysRemaining(days);
        if (identity.expired(clock)) {
            System.err.println("[BRIDGE] identity.cert.expired notAfter=" + identity.notAfter()
                    + " daysAgo=" + (-days) + " - the OPC-UA server will refuse this certificate."
                    + " Renew with: java -cp bifrost-heimdall.jar"
                    + " yggdrasil.bifrost.heimdall.EdgeIdentity renew <dir> <applicationUri>");
        } else if (days <= warnDays) {
            System.err.println("[BRIDGE] WARN identity.cert.expiring days=" + days
                    + " notAfter=" + identity.notAfter()
                    + " - renew, add the new thumbprint to the server trust list, then restart");
        } else {
            // Printed on every healthy boot too, so the number is in the log before anyone needs it.
            System.out.println("[BRIDGE] identity.cert.ok days=" + days
                    + " notAfter=" + identity.notAfter());
        }
    }

    public static void main(String[] args) throws Exception {
        Config config = resolve(System::getenv);
        boolean requireMatchingRule = requireMatchingRule(System::getenv);
        System.out.println(startupLine(config, requireMatchingRule));
        Path commandLedgerDir = requireCommandLedgerPath(config);

        CommandPolicy policy = loadPolicy(config.policyPath());
        System.out.println("[BRIDGE] policy loaded " + config.policyPath() + " (rules=" + policy.rules().size()
                + ", default=" + policy.defaultEffect() + ", rules for this edge="
                + rulesForEdge(policy, config.group(), config.edge()) + ")");
        assertRuleForEdge(policy, config, requireMatchingRule);
        // Same rule as the activation-trust audit line: a toggle that changes enforcement must be
        // readable from the log. This is the most consequential one in the system, so it prints in
        // both states rather than only when it is on.
        System.out.println("[BRIDGE] enforcement = " + (config.enforcementLogOnly()
                ? "LOG-ONLY: commands that would be denied are APPLIED (rollout mode, see docs/ADOPTION.md)"
                : "enforcing"));

        Conformance conformance = loadConformance(config);

        EdgeHealth health = new EdgeHealth();

        // Connect eagerly so a healthy start is still reported as one, but do NOT die if the plant
        // is down: a site power event restarts the OPC-UA server and this edge together, and an
        // edge that exits here crash-loops under a restart policy instead of waiting. The applier keeps
        // trying, and the first command that needs the session tries too.
        //
        // This does not weaken the startup ledger-trust checks above. Those still fail closed, and
        // deliberately so: an invisible machine is transient, an untrustworthy model is not.
        // The edge's OPC-UA identity, when one is configured. Derived URI, so the certificate's
        // subjectAltName and the announced application URI can never disagree.
        EdgeIdentity identity = null;
        ServerTrust serverTrust = loadServerTrust(config);
        if (serverTrust != null) {
            System.out.println("[BRIDGE] OPC-UA server trust list " + config.serverTrustDir() + " ("
                    + serverTrust.trustedCount() + " trusted certificate(s); any other server is refused)");
        }
        identity = loadIdentity(config);
        if (identity != null) {
            // Printed so an operator can match this against what the server has been told to trust.
            // Without it, a thumbprint mismatch looks like an ordinary connection failure.
            System.out.println("[BRIDGE] OPC-UA identity " + identity.thumbprint()
                    + " (" + identity.applicationUri() + ")");
            reportCertificateLifetime(identity, health, config.certWarnDays(), java.time.Clock.systemUTC());
        }

        // Loaded ONCE, like the policy and the ledger above it: revocation latency is therefore the
        // next edge restart, which is the boundary ENTERPRISE.md §2 already documents rather than a
        // second, quieter rule invented here. Reading the file per command would also make the write
        // path depend on the filesystem at command time.
        final yggdrasil.bifrost.core.identity.AuthorizedKeys keys =
                yggdrasil.bifrost.core.identity.AuthorizedKeys.load(Path.of(config.registryPath()));
        // Every key the principal is registered with, not "its key": a rotation leaves a predecessor
        // and a successor in the anchor at once, and an envelope carries no key id to choose between them.
        java.util.function.Function<String, java.util.List<java.security.PublicKey>> trustAnchor =
                keys::allForPrincipal;
        if (config.requireSignedCommand()) {
            System.out.println("[BRIDGE] REQUIRE_SIGNED_COMMAND on - every command must carry a verified"
                    + " sub/sig (trust anchor: " + config.registryPath() + "/identity/authorized-keys.jsonl)");
        }

        yggdrasil.bifrost.core.command.LedgerKey sealed = ledgerKey(System::getenv, config);
        boolean requireLedger = config.requireCommandLedger() || sealed != null;
        yggdrasil.bifrost.core.command.CommandLedger commandLedger =
                new yggdrasil.bifrost.core.command.CommandLedger(commandLedgerDir, java.time.Clock.systemUTC(), sealed);
        if (sealed != null) {
            health.ledger(commandLedger::fault);
            // An untrusted ledger refuses commands, not the start: a supervisor would only restart the edge, and nobody who
            // sends a command would learn why. A second writer is another matter.
            try {
                commandLedger.open(config.group(), config.edge());
                System.out.println("[BRIDGE] command ledger head verified, tail " + commandLedger.tailHash(config.group(), config.edge()));
            } catch (yggdrasil.bifrost.core.command.LedgerUntrusted e) {
                System.out.println("[BRIDGE] command ledger UNTRUSTED: " + e.getMessage() + " - every command is refused");
            }
        } else {
            System.out.println("[BRIDGE] command ledger has no required head: entries lost at its end go unnoticed");
        }
        System.out.println("[BRIDGE] command ledger at " + commandLedgerDir
                + (requireLedger ? " (REQUIRED: an unwritable entry refuses)" : ""));
        CommandNode node = new CommandNode(config.group(), config.edge(), commandLedgerDir);
        System.out.println("[BRIDGE] command node " + node.birthTopic() + " (bdSeq in " + node.file() + ")");

        OpcUaApplier applier = new OpcUaApplier(config.opcua(), health, identity, serverTrust);
        try {
            applier.connect();
            System.out.println("[BRIDGE] OPC-UA connected " + config.opcua());
        } catch (Exception plantDown) {
            System.out.println("[BRIDGE] OPC-UA not reachable at start (" + plantDown.getMessage()
                    + ") - starting anyway, commands will answer plant-unreachable until it returns");
        }
        applier.keepTrying();

        NcmdOpcUaBridge bridge = new NcmdOpcUaBridge(config.group(), config.edge(), policy, applier,
                conformance.def(), conformance.policy(), conformance.recipe(), config.enforcementLogOnly(),
                health, config.applyThreads(), 64,
                config.requireSignedCommand(), config.replayWindow(), trustAnchor,
                commandLedger, requireLedger,
                // The governed Method path admits against the same registry, on the system clock. It
                // refuses every Method command while no command ledger or no OPC-UA identity is configured.
                new NcmdOpcUaBridge.MethodPath(Path.of(config.registryPath()),
                        new yggdrasil.bifrost.core.acl.opa.OpaMethodAuthorizer(), java.time.Clock.systemUTC(),
                        identity != null));
        bridge.commandNode(node);
        health.startHttp(config.healthPort());
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                bridge.close();
            } catch (Exception ignore) {
                // best-effort
            }
            applier.close();
            if (serverTrust != null) {
                try {
                    serverTrust.close();
                } catch (Exception ignore) {
                    // best-effort
                }
            }
            health.stopHttp();
        }));

        bridge.connect(config.broker());
        System.out.println("[BRIDGE] ready");
        // Keep the process alive until it is stopped. Without this, main returns here and the JVM lives
        // only as long as some non-daemon thread does: Paho's threads end on a broker loss and the
        // reconnect loop runs on a daemon thread, so with HEALTH_PORT=0 (no HTTP server thread) a broker
        // loss ended the process before the first reconnect attempt. The shutdown hook above still runs
        // on SIGTERM/SIGINT, and the JVM exits after it.
        new java.util.concurrent.CountDownLatch(1).await();
    }

    /** The key of a sealed command ledger, or null while REQUIRE_COMMAND_LEDGER_HEAD is off. On without its key does not start. */
    static yggdrasil.bifrost.core.command.LedgerKey ledgerKey(Function<String, String> getenv, Config config) throws java.io.IOException {
        if (!flag(getenv, "REQUIRE_COMMAND_LEDGER_HEAD", false, "")) return null;
        String dir = env(getenv, "HEIMDALL_LEDGER_KEY_DIR", config.identityDir());
        if (dir == null || dir.isBlank()) {
            throw new IllegalStateException("command.ledger.key-missing: REQUIRE_COMMAND_LEDGER_HEAD needs HEIMDALL_LEDGER_KEY_DIR or HEIMDALL_IDENTITY_DIR");
        }
        return yggdrasil.bifrost.core.command.LedgerKey.load(Path.of(dir), config.group(), config.edge());
    }

    private static String env(Function<String, String> getenv, String key, String dflt) {
        String v = getenv.apply(key);
        return v != null && !v.isBlank() ? v : dflt;
    }

    private NcmdOpcUaBridgeMain() {}
}
