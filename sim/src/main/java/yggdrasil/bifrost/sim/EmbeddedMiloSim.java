package yggdrasil.bifrost.sim;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Period;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.LongSupplier;

import org.eclipse.milo.opcua.sdk.core.Reference;
import org.eclipse.milo.opcua.sdk.server.AddressSpace;
import org.eclipse.milo.opcua.sdk.server.EndpointConfig;
import org.eclipse.milo.opcua.sdk.server.ManagedNamespaceWithLifecycle;
import org.eclipse.milo.opcua.sdk.server.OpcUaServer;
import org.eclipse.milo.opcua.sdk.server.OpcUaServerConfig;
import org.eclipse.milo.opcua.sdk.server.identity.AnonymousIdentityValidator;
import org.eclipse.milo.opcua.sdk.server.identity.CompositeValidator;
import org.eclipse.milo.opcua.sdk.server.identity.X509IdentityValidator;
import org.eclipse.milo.opcua.sdk.server.items.DataItem;
import org.eclipse.milo.opcua.sdk.server.items.MonitoredItem;
import org.eclipse.milo.opcua.sdk.server.nodes.UaFolderNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaMethodNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaObjectNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaObjectTypeNode;
import org.eclipse.milo.opcua.sdk.server.nodes.UaVariableNode;
import org.eclipse.milo.opcua.stack.core.AttributeId;
import org.eclipse.milo.opcua.stack.core.NodeIds;
import org.eclipse.milo.opcua.stack.core.StatusCodes;
import org.eclipse.milo.opcua.stack.core.security.CertificateGroup;
import org.eclipse.milo.opcua.stack.core.security.CertificateValidator;
import org.eclipse.milo.opcua.stack.core.security.DefaultApplicationGroup;
import org.eclipse.milo.opcua.stack.core.security.DefaultCertificateManager;
import org.eclipse.milo.opcua.stack.core.security.MemoryCertificateStore;
import org.eclipse.milo.opcua.stack.core.security.MemoryCertificateQuarantine;
import org.eclipse.milo.opcua.stack.core.security.MemoryTrustListManager;
import org.eclipse.milo.opcua.stack.core.security.RsaSha256CertificateFactory;
import org.eclipse.milo.opcua.stack.core.security.SecurityPolicy;
import org.eclipse.milo.opcua.stack.core.transport.TransportProfile;
import org.eclipse.milo.opcua.stack.core.util.SelfSignedCertificateBuilder;
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue;
import org.eclipse.milo.opcua.stack.core.types.builtin.DateTime;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExtensionObject;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.QualifiedName;
import org.eclipse.milo.opcua.stack.core.types.builtin.StatusCode;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.UInteger;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.UShort;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned;
import org.eclipse.milo.opcua.stack.core.types.enumerated.MessageSecurityMode;
import org.eclipse.milo.opcua.stack.core.types.enumerated.UserTokenType;
import org.eclipse.milo.opcua.stack.core.types.structured.Argument;
import org.eclipse.milo.opcua.stack.core.types.structured.BuildInfo;
import org.eclipse.milo.opcua.stack.core.types.structured.Range;
import org.eclipse.milo.opcua.stack.core.types.structured.UserTokenPolicy;
import org.eclipse.milo.opcua.stack.core.types.structured.WriteValue;
import org.eclipse.milo.opcua.stack.transport.server.tcp.OpcTcpServerTransport;
import org.eclipse.milo.opcua.stack.transport.server.tcp.OpcTcpServerTransportConfig;

/**
 * In-JVM embedded Milo OPC-UA server for the bifrost-local runtime gate: a minimal stand-in for
 * the D3/PLC endpoint Heimdall's {@code OpcUaApplier} writes to. Minimal by design — it exposes
 * writable Double setpoint nodes plus a single rising-edge activate handshake (a writable Boolean
 * trigger + a sim-owned done flag) matching {@code OpcUaApplier.call()}; no broader equipment model.
 * One scan thread re-stamps the Mixer1 members (see {@link SimNamespace#SCAN_MS}). Targets Milo
 * <b>1.0.0</b>'s server API directly (package layout, mandatory {@code OpcServerTransportFactory}, no bare {@code addUri} — a substantial
 * departure from the 0.6.12 server API), verified against the actual 1.0.0 jars.
 *
 * <p>Endpoint is configurable (default {@code opc.tcp://localhost:48400}), anonymous identity, {@code SecurityPolicy.None} —
 * matching exactly what {@code OpcUaApplier.connect()} (a bare {@code OpcUaClient.create(endpoint)}
 * + {@code connect()}) expects. Bind address/hostname are both {@code localhost} to avoid Milo's
 * endpoint-discovery hostname mismatch (the client re-resolves the advertised endpoint after
 * discovery; it must be reachable as exactly {@code localhost:48400}).
 *
 * <p><b>Line2</b> is the scenario-driven part, for forseti's plc-stamped attribution. A FolderType
 * {@code Line2} under Objects organizes three {@code StationType} instances
 * ({@code Running, UnitId, VisitId, VisitPresent}); two {@code ToolType} nutrunners
 * ({@code Torque, Running, UnitId, VisitId, VisitPresent}) hang under {@code Line2/Station1} by
 * Organizes. The 22 members are client-read-only and run no pattern of their own: each has a
 * {@code Sim/<member>.Value} and a {@code Sim/<member>.StatusCode} control, writable anonymously,
 * and every scan commits all controls to all members as one snapshot with one strictly increasing
 * timestamp. A Write request is never split across a scan. The scan period is the
 * {@code bifrost.sim.scanMs} system property (default 1000 ms) and also sets Mixer1's re-stamp
 * period. The pre-Line2 address space is unchanged node for node ({@code LegacySimCompatibilityTest}).
 * Each nutrunner also organizes a {@code JoiningProcessManagement} object with the OPC 40450-1
 * {@code SelectJoiningProcess} Method ({@link SelectJoiningProcessMethod}), an {@code OperationCounters}
 * object with the {@code OperationCycleCounter} of OPC 40001-1, its {@code MachineryItemState} and its
 * {@code Identification}.
 *
 * <p>With {@code -Dbifrost.sim.weldRobots=<n>} there is a weld cell as well: {@code Body/WeldCell/Cell} and
 * {@code Body/WeldCell/Robot1..n} of {@code StationType}, driven by the same controls and committed in the same snapshot as Line2.
 */
final class EmbeddedMiloSim implements AutoCloseable {

    static final String NAMESPACE_URI = "urn:bifrost:opcua:sim";
    /** Namespace of the OPC 10000-100 names that OPC 40001-1 counts operations with. */
    static final String DEVICES_NAMESPACE_URI = "http://opcfoundation.org/UA/DI/";
    /** Namespace of OPC 40001-1, which names the state of a machine. */
    static final String MACHINERY_NAMESPACE_URI = "http://opcfoundation.org/UA/Machinery/";
    static final int BIND_PORT = 48400;              // RETAINED default (existing tests reference this)
    static final String DEFAULT_BIND_HOST = "localhost";

    private final int bindPort;
    private final String bindHost;

    /**
     * R3: add a Basic256Sha256/SignAndEncrypt endpoint requiring the governed X.509 identity, and
     * make the controlled nodes read-only for every other session. Default OFF, so every gate that
     * predates this still exercises the anonymous endpoint it was written against.
     */
    private final boolean requireIdentity;
    private final String governedThumbprint;

    private OpcUaServer server;
    /** The secured endpoint's certificate, minted at start; null on the anonymous-only sim. */
    private X509Certificate serverCertificate;
    private SimNamespace namespace;
    private JoiningTypes joiningTypes;
    /** Null unless {@link JoiningResults#PERIOD_PROPERTY} asks for joining results. */
    private JoiningResults joiningResults;

    EmbeddedMiloSim() { this(BIND_PORT, DEFAULT_BIND_HOST); }

    EmbeddedMiloSim(int bindPort, String bindHost) { this(bindPort, bindHost, false, null); }

    EmbeddedMiloSim(int bindPort, String bindHost, boolean requireIdentity, String governedThumbprint) {
        this(bindPort, bindHost, requireIdentity, governedThumbprint, SimNamespace.SCAN_MS);
    }

    /**
     * @param scanMs the scan period in milliseconds, {@value #MIN_SCAN_MS}..{@value #MAX_SCAN_MS}.
     *               It drives the one shared scan thread, so it sets Mixer1's re-stamp period and
     *               Line2's commit boundary alike. Out of range is refused here as well as in
     *               {@link SimMain#resolveScanMs}, so no caller can start a sim with a period the
     *               property could not have produced.
     */
    EmbeddedMiloSim(int bindPort, String bindHost, boolean requireIdentity, String governedThumbprint,
                    long scanMs) {
        if (scanMs < MIN_SCAN_MS || scanMs > MAX_SCAN_MS) {
            throw new IllegalArgumentException("scan period " + scanMs + " ms is outside "
                    + MIN_SCAN_MS + ".." + MAX_SCAN_MS);
        }
        this.bindPort = bindPort;
        this.bindHost = bindHost;
        this.requireIdentity = requireIdentity;
        this.governedThumbprint = governedThumbprint;
        this.scanMs = scanMs;
    }

    static final long MIN_SCAN_MS = 1;
    /** One day: a longer period is a misconfiguration, not a slow line. */
    static final long MAX_SCAN_MS = 86_400_000L;

    private final long scanMs;

    long scanMs() { return scanMs; }
    /** The sim's namespace, for tests that look at the server side directly; null before start. */
    SimNamespace namespace() { return namespace; }
    /** Run one scan now, on the caller's thread: a deterministic scan boundary for tests. */
    void scanNow() { namespace.scan(); }
    int bindPort() { return bindPort; }
    X509Certificate serverCertificate() { return serverCertificate; }
    String bindHost() { return bindHost; }

    /**
     * The certificate group a Basic256Sha256 endpoint requires. The sim previously had none at all
     * — {@code DefaultCertificateManager} was built with an empty group list because
     * SecurityPolicy.None never consults it.
     *
     * <p><b>The validator here is deliberately insecure, and the reason matters.</b> It validates
     * INCOMING CLIENT APPLICATION certificates, before any user token is examined. A strict
     * validator over an empty trust list would reject the governed edge's secure channel before its
     * X.509 user token was ever looked at — the write-exclusivity gate would fail for a reason that
     * has nothing to do with identity, and its untrusted-certificate leg would pass for a reason
     * that has nothing to do with the thumbprint. Accepting the application certificate and letting
     * the thumbprint predicate be the decision keeps the gate measuring the thing it names.
     *
     * <p>It is also exactly axis 10's gap: real trust needs a populated trust list, which is the
     * same missing PKI that has no rotation and no revocation.
     */
    private CertificateGroup securityGroup() throws Exception {
        return DefaultApplicationGroup.createAndInitialize(
                new MemoryTrustListManager(),
                new MemoryCertificateStore(),
                new RsaSha256CertificateFactory() {
                    @Override
                    protected X509Certificate[] createRsaSha256CertificateChain(KeyPair keyPair) throws Exception {
                        return new X509Certificate[] {
                            new SelfSignedCertificateBuilder(keyPair)
                                    .setCommonName("Bifrost OPC-UA Sim")
                                    .setOrganization("yggdrasil-iiot")
                                    .setApplicationUri("urn:bifrost:opcua:sim-server")
                                    .setValidityPeriod(Period.ofYears(2))
                                    .setSignatureAlgorithm(SelfSignedCertificateBuilder.SA_SHA256_RSA)
                                    .build()
                        };
                    }
                },
                new CertificateValidator.InsecureCertificateValidator());
    }

    /** The server's own certificate out of the group, for the secured endpoint to present. */
    private static X509Certificate serverCertificate(CertificateGroup group) throws Exception {
        NodeId typeId = group.getSupportedCertificateTypeIds().get(0);
        X509Certificate[] chain = group.getCertificateChain(typeId)
                .orElseThrow(() -> new IllegalStateException(
                        "certificate group produced no chain for " + typeId));
        return chain[0];
    }

    EmbeddedMiloSim start() throws Exception {
        long joiningResultMs = JoiningResults.period(System.getProperty(JoiningResults.PERIOD_PROPERTY));
        EndpointConfig endpointConfig = EndpointConfig.newBuilder()
                .setTransportProfile(TransportProfile.TCP_UASC_UABINARY)
                .setBindAddress(bindHost)
                .setBindPort(bindPort)
                .setHostname(bindHost)
                .setPath("")
                .setSecurityPolicy(SecurityPolicy.None)
                .setSecurityMode(MessageSecurityMode.None)
                .addTokenPolicies(new UserTokenPolicy("anonymous", UserTokenType.Anonymous, null, null, null))
                .build();

        // The anonymous endpoint above stays even when identity is required: a plant needs
        // read-only clients (historians, HMIs) and locking them out is not what write-path
        // exclusivity means. Only the WRITE bit moves, via GovernedWriteFilter.
        Set<EndpointConfig> endpoints = new LinkedHashSet<>();
        endpoints.add(endpointConfig);

        // Built before the secured endpoint because the endpoint itself needs the certificate:
        // EndpointConfig.Builder.build() throws "security requires certificate" without it. Holding
        // it in the CertificateManager alone is not enough.
        CertificateGroup group = requireIdentity ? securityGroup() : null;

        // Without identity: an in-memory, NO-cert-groups manager is enough, because SecurityPolicy
        // .None never consults it. With identity: a Basic256Sha256 endpoint means the server must
        // hold its own key material, which needs a real certificate group.
        DefaultCertificateManager certificateManager = requireIdentity
                ? new DefaultCertificateManager(new MemoryCertificateQuarantine(), List.of(group))
                : new DefaultCertificateManager(new MemoryCertificateQuarantine(), List.of());

        if (requireIdentity) {
            endpoints.add(EndpointConfig.newBuilder()
                    .setTransportProfile(TransportProfile.TCP_UASC_UABINARY)
                    .setBindAddress(bindHost)
                    .setBindPort(bindPort)
                    .setHostname(bindHost)
                    .setPath("")
                    .setSecurityPolicy(SecurityPolicy.Basic256Sha256)
                    .setSecurityMode(MessageSecurityMode.SignAndEncrypt)
                    .setCertificate(serverCertificate = serverCertificate(group))
                    // A null securityPolicyUri makes AbstractX509IdentityValidator fall back to the
                    // channel's policy, which is what we want on a Basic256Sha256 endpoint.
                    .addTokenPolicies(new UserTokenPolicy("x509", UserTokenType.Certificate, null, null, null))
                    .build());
        }

        OpcUaServerConfig serverConfig = OpcUaServerConfig.builder()
                .setApplicationUri("urn:bifrost:opcua:sim-server")
                .setApplicationName(LocalizedText.english("Bifrost OPC-UA Sim"))
                .setProductUri("urn:bifrost:opcua:sim-server")
                .setEndpoints(endpoints)
                .setBuildInfo(new BuildInfo(
                        "urn:bifrost:opcua:sim-server", "yggdrasil", "bifrost opc-ua sim",
                        "0.1.0", "", DateTime.now()))
                .setCertificateManager(certificateManager)
                // The thumbprint predicate is the whole authorization decision for the secured
                // endpoint. It fails closed on an unconfigured thumbprint, matching
                // GovernedWriteFilter: "require an identity" with no identity named must mean
                // nobody, never everybody.
                // COMPOSITE, not a replacement. Swapping the anonymous validator out entirely
                // would refuse anonymous sessions at ACTIVATION - a total lockout rather than
                // read-only, which is a stronger claim than §12 makes and a worse model of a plant:
                // historians and HMIs must still be able to read. Anonymous stays valid; presenting
                // the governed certificate is what unlocks the WRITE bit, via GovernedWriteFilter.
                .setIdentityValidator(requireIdentity
                        ? new CompositeValidator(
                                AnonymousIdentityValidator.INSTANCE,
                                // Same trust list the write filter uses -- one source of truth, so a
                                // certificate that may write can also open a session.
                                new X509IdentityValidator(cert -> GovernedWriteFilter.isTrusted(
                                        GovernedWriteFilter.thumbprintOf(cert), governedThumbprint)))
                        : AnonymousIdentityValidator.INSTANCE)
                .build();

        server = new OpcUaServer(serverConfig, transportProfile -> {
            assert transportProfile == TransportProfile.TCP_UASC_UABINARY;
            return new OpcTcpServerTransport(OpcTcpServerTransportConfig.newBuilder().build());
        });

        // Pre-register the namespace URI so the custom namespace gets index 2 deterministically
        // (index 0 = OPC-UA foundation, index 1 = server application URI).
        server.getNamespaceTable().add(NAMESPACE_URI);
        joiningTypes = new JoiningTypes(server);
        joiningTypes.startup();
        server.getNamespaceTable().add(DEVICES_NAMESPACE_URI);
        server.getNamespaceTable().add(MACHINERY_NAMESPACE_URI);
        namespace = new SimNamespace(server, requireIdentity ? new GovernedWriteFilter(governedThumbprint) : null,
                scanMs, joiningTypes);
        namespace.startup();
        joiningTypes.registerCodec();
        if (joiningResultMs > 0) {
            joiningResults = new JoiningResults(server, joiningTypes);
            joiningResults.startup();
            namespace.sendResults(joiningResults, joiningResultMs);
        }
        server.startup().get(30, TimeUnit.SECONDS);

        if (requireIdentity) {
            // Printed only AFTER startup succeeds. OpcUaServer logs a failed endpoint bind as a
            // WARN and carries on, so without this line the sim would announce itself as listening
            // while offering no secured endpoint at all, and the gate would test nothing.
            System.out.println("[SIM] secured endpoint Basic256Sha256/SignAndEncrypt, governed thumbprint "
                    + governedThumbprint);
        }
        return this;
    }

    @Override
    public void close() {
        if (server != null) {
            try {
                namespace.shutdown();
                if (joiningResults != null) {
                    joiningResults.shutdown();
                }
                joiningTypes.shutdown();
            } catch (Exception ignore) {
                // best-effort
            }
            try {
                server.shutdown().get(10, TimeUnit.SECONDS);
            } catch (Exception ignore) {
                // best-effort
            }
        }
    }

    /**
     * Internal namespace: exposes ns=2;s=Recipe/Rpm (and Recipe/Temp) as writable Doubles, plus the
     * ns=2;s=Recipe/ApplyRecipe trigger + ns=2;s=Recipe/ApplyDone rising-edge activate handshake.
     */
    static final class SimNamespace extends ManagedNamespaceWithLifecycle {

        static final String STATUS_PREFIX = "Sim/";
        static final String STATUS_SUFFIX = ".StatusCode";

        /**
         * Scan period. Every SCAN_MS the Mixer1 members are re-set with their current value and
         * StatusCode and fresh timestamps, as a PLC re-samples a sensor whose reading has not
         * changed. Without it a member's source timestamp would stay at the last write, and a
         * reader with a max-age policy on source time would refuse a steady value as stale.
         *
         * <p>This is the DEFAULT; {@code bifrost.sim.scanMs} overrides it (see
         * {@link SimMain#resolveScanMs}). At the default the schedule is exactly the
         * {@code scheduleAtFixedRate(1000, 1000)} it always was.
         */
        static final long SCAN_MS = 1000;

        private final List<UaVariableNode> scanned = new ArrayList<>();
        private final ScheduledExecutorService scanner = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "bifrost-sim-scan");
            t.setDaemon(true);
            return t;
        });

        /** Null when identity is not required, in which case the nodes keep UserAccessLevel 3. */
        private final GovernedWriteFilter writeFilter;

        private final JoiningTypes joiningTypes;

        SimNamespace(OpcUaServer server, GovernedWriteFilter writeFilter, long scanMs, JoiningTypes joiningTypes) {
            super(server, NAMESPACE_URI);
            this.joiningTypes = joiningTypes;
            this.writeFilter = writeFilter;
            getLifecycleManager().addStartupTask(this::createNodes);
            getLifecycleManager().addStartupTask(() -> scanner.scheduleAtFixedRate(
                    this::scan, scanMs, scanMs, TimeUnit.MILLISECONDS));
            getLifecycleManager().addShutdownTask(scanner::shutdownNow);
        }

        /**
         * Put the controlled nodes behind the governed-write filter.
         *
         * <p>The set is every node a client can WRITE and that matters to the governed model:
         * Rpm and Temp are the setpoints, ApplyRecipe is the activate trigger
         * {@code OpcUaApplier.call()} fires, ApplyDone is the equipment's confirmation, and
         * WeldCurrent is the second line's setpoint. <b>ApplyRecipe is the one that is easy to
         * forget and the worst to miss</b>: an anonymous client able to fire a recipe apply, while
         * the project claims write-path exclusivity, is a hole in the claim itself. ApplyDone is
         * included for the mirror-image reason — writing it fakes a confirmation.
         *
         * <p>Running needs nothing: {@code typeMember} already builds it at access level 1.
         */
        private void govern(UaVariableNode... nodes) {
            if (writeFilter == null) {
                return;
            }
            for (UaVariableNode n : nodes) {
                n.getFilterChain().addFirst(writeFilter);
            }
        }

        private void createNodes() {
            UaVariableNode rpm = makeDoubleNode("Recipe/Rpm", "Rpm", 0.0);
            rpm.addAttributeObserver((node, attributeId, value) -> {
                if (attributeId == AttributeId.Value) {
                    Object v = value instanceof DataValue dv && dv.getValue() != null
                            ? dv.getValue().getValue()
                            : value;
                    System.out.println("[SIM] SET ns=2;s=Recipe/Rpm = " + v);
                    transferToInstance("Line1/Mixer1.Rpm", v);
                }
            });

            UaVariableNode temp = makeDoubleNode("Recipe/Temp", "Temp", 0.0);
            temp.addAttributeObserver((node, attributeId, value) -> {
                if (attributeId == AttributeId.Value) {
                    Object v = value instanceof DataValue dv && dv.getValue() != null
                            ? dv.getValue().getValue()
                            : value;
                    System.out.println("[SIM] SET ns=2;s=Recipe/Temp = " + v);
                    transferToInstance("Line1/Mixer1.Temp", v);
                }
            });

            // Rising-edge activate handshake: ApplyRecipe is the writable Boolean TRIGGER, ApplyDone
            // is the DONE flag the sim owns. Heimdall's OpcUaApplier.call() writes ApplyRecipe=true,
            // polls ApplyDone until true (confirm), then writes ApplyRecipe=false to release/rearm.
            UaVariableNode applyDone = makeBooleanNode("Recipe/ApplyDone", "ApplyDone", false);
            UaVariableNode applyRecipe = makeBooleanNode("Recipe/ApplyRecipe", "ApplyRecipe", false);
            applyRecipe
                    .addAttributeObserver((node, attributeId, value) -> {
                        if (attributeId == AttributeId.Value) {
                            Object v = value instanceof DataValue dv && dv.getValue() != null
                                    ? dv.getValue().getValue()
                                    : value;
                            System.out.println("[SIM] SET ns=2;s=Recipe/ApplyRecipe = " + v);
                            // Rising edge (trigger -> true) sets done; release (trigger -> false) rearms done.
                            applyDone.setValue(new DataValue(new Variant(Boolean.TRUE.equals(v))));
                        }
                    });

            createMixerType();
            createMixerInstance();
            createSecondMixer();

            UaVariableNode weldCurrent = makeDoubleNode("Weld/WeldCurrent", "WeldCurrent", 0.0);
            // Every client-writable node that matters to the governed model. See govern()'s javadoc
            // for why ApplyRecipe and ApplyDone are in this list and Running is not.
            govern(rpm, temp, applyRecipe, applyDone, weldCurrent);
            weldCurrent.addAttributeObserver((node, attributeId, value) -> {
                if (attributeId == AttributeId.Value) {
                    Object v = value instanceof DataValue dv && dv.getValue() != null
                            ? dv.getValue().getValue()
                            : value;
                    System.out.println("[SIM] SET ns=2;s=Weld/WeldCurrent = " + v);
                    transferToInstance("BodyShop/Weld1.WeldCurrent", v);
                }
            });

            createWeldType();
            createWeldInstance();

            createLine2();
            createWeldCell(weldRobots(System.getProperty(WELD_ROBOTS_PROPERTY)));
        }

        // ----- Line2: three stations and two nutrunners, driven entirely by the Sim/ controls -----

        /** StationType's members, in browse and scan order: name, DataType, neutral default. */
        static final List<Line2Member> STATION_MEMBERS = List.of(
                new Line2Member("Running", NodeIds.Boolean, Boolean.FALSE),
                new Line2Member("UnitId", NodeIds.String, ""),
                new Line2Member("VisitId", NodeIds.String, ""),
                new Line2Member("VisitPresent", NodeIds.Boolean, Boolean.FALSE));

        /** ToolType's members, in browse and scan order. */
        static final List<Line2Member> TOOL_MEMBERS = List.of(
                new Line2Member("Torque", NodeIds.Double, 0.0),
                new Line2Member("Running", NodeIds.Boolean, Boolean.FALSE),
                new Line2Member("UnitId", NodeIds.String, ""),
                new Line2Member("VisitId", NodeIds.String, ""),
                new Line2Member("VisitPresent", NodeIds.Boolean, Boolean.FALSE));

        /**
         * One member of a Line2 type. The defaults are neutral on purpose: the sim runs no pattern
         * of its own, the step-5 scenario driver sets every value, and the empty string (never null)
         * keeps a typed String read valid before the driver has written anything.
         */
        record Line2Member(String name, NodeId dataType, Object initial) {}

        /** A live Line2 member and its two controls, {@code Sim/<member>.Value} and {@code .StatusCode}. */
        record Line2Slot(UaVariableNode member, UaVariableNode value, UaVariableNode status) {}

        /**
         * The Line2 slots (22 with the default two tools) in the scan's fixed order: the three stations' four members, then each
         * tool's five members contiguously, so a tool's snapshot is set in one run.
         */
        private final List<Line2Slot> line2Slots = new ArrayList<>();

        /** UtcTime (100 ns ticks) of the last committed Line2 snapshot; guarded by {@code this}. */
        private long line2SnapshotTicks;

        /**
         * {@code Line2}: a FolderType organized by Objects (inverse Organizes, the pattern Mixer1
         * uses) organizing Station1..3 of {@code StationType}; Nutrunner1 and Nutrunner2 of
         * {@code ToolType} hang under Station1 by Organizes, not HasComponent.
         *
         * <p>Why Organizes for the tools: an instance's components stay exactly its type's members,
         * so a browser deriving a definition from an instance sees the type, and the ISA-95
         * hierarchy forseti and Muninn use comes from the published hierarchy fixture, not from this
         * address space. Nothing here adds a reference or member to MixerType or Line1. Torque has
         * no EURange; its unit (N.m) lives in the mapping fixture.
         *
         * <p>The startup values are one snapshot: every member carries the same source and server
         * timestamp, the one later scans advance from.
         */
        private void createLine2() {
            int line2Tools = line2Tools(System.getProperty(LINE2_TOOLS_PROPERTY));
            createLine2Type("StationType", STATION_MEMBERS);
            createLine2Type("ToolType", TOOL_MEMBERS);

            UaFolderNode line2 = new UaFolderNode(getNodeContext(), newNodeId("Line2"),
                    newQualifiedName("Line2"), LocalizedText.english("Line2"));
            getNodeManager().addNode(line2);
            line2.addReference(new Reference(line2.getNodeId(), NodeIds.Organizes,
                    NodeIds.ObjectsFolder.expanded(), false));

            DateTime initial = DateTime.now();
            line2SnapshotTicks = initial.getUtcTime();
            UaObjectNode station1 = null;
            for (int i = 1; i <= 3; i++) {
                UaObjectNode station = createLine2Instance("Line2/Station" + i, "Station" + i,
                        "StationType", STATION_MEMBERS, initial);
                line2.addOrganizes(station);
                if (i == 1) {
                    station1 = station;
                }
            }
            for (int i = 1; i <= line2Tools; i++) {
                UaObjectNode tool = createLine2Instance("Line2/Station1/Nutrunner" + i, "Nutrunner" + i,
                        "ToolType", TOOL_MEMBERS, initial);
                station1.addReference(new Reference(station1.getNodeId(), NodeIds.Organizes,
                        tool.getNodeId().expanded(), true));
                String torque = tool.getNodeId().getIdentifier() + ".Torque";
                work.put(tool, new Work(createOperationCounters(tool, initial), createMachineryItemState(tool, initial), program -> List.of(JoiningResults.Value.torque((Double) current(torque)))));
                createIdentification(tool, i != 2, initial);
                createJoiningProcessManagement(tool, JOINING_PROCESSES.get((i - 1) % JOINING_PROCESSES.size()));
            }
        }

        /** {@code -Dbifrost.sim.weldRobots=<n>}: how many robots the weld cell has, 1 to 4; without it there is no weld cell. */
        static final String WELD_ROBOTS_PROPERTY = "bifrost.sim.weldRobots";

        static int weldRobots(String raw) {
            if (raw == null) {
                return 0;
            }
            if (!raw.trim().matches("[1-4]")) {
                throw new IllegalArgumentException(WELD_ROBOTS_PROPERTY + "='" + raw + "' is not 1, 2, 3 or 4");
            }
            return Integer.parseInt(raw.trim());
        }

        /** The weld programs of Robot1..4 and what each asks for. The first of a robot is selected at start. */
        static final List<Map<String, JoiningResults.WeldProgram>> WELD_PROGRAMS = List.of(
                weldPrograms("BW-10", 8.0, 160, 2.6, "BW-20", 9.5, 220, 3.2),
                weldPrograms("BW-11", 8.5, 180, 2.8, "BW-12", 9.0, 170, 2.9),
                weldPrograms("BW-21", 9.8, 240, 3.4),
                weldPrograms("BW-22", 10.2, 260, 3.6));

        private static Map<String, JoiningResults.WeldProgram> weldPrograms(Object... rows) {
            Map<String, JoiningResults.WeldProgram> programs = new LinkedHashMap<>();
            for (int i = 0; i < rows.length; i += 4) {
                programs.put((String) rows[i], new JoiningResults.WeldProgram(((Number) rows[i + 1]).doubleValue(),
                        ((Number) rows[i + 2]).doubleValue(), ((Number) rows[i + 3]).doubleValue()));
            }
            return programs;
        }

        /**
         * {@code Body/WeldCell}: the cell and its robots. The robots have no measured value of their own: current, time and
         * force belong to one weld and are sent with its result.
         */
        private void createWeldCell(int robots) {
            if (robots == 0) {
                return;
            }
            UaFolderNode cell = new UaFolderNode(getNodeContext(), newNodeId("Body/WeldCell"),
                    newQualifiedName("WeldCell"), LocalizedText.english("WeldCell"));
            getNodeManager().addNode(cell);
            cell.addReference(new Reference(cell.getNodeId(), NodeIds.Organizes, NodeIds.ObjectsFolder.expanded(), false));
            DateTime initial = new DateTime(line2SnapshotTicks);
            cell.addOrganizes(createLine2Instance("Body/WeldCell/Cell", "Cell", "StationType", STATION_MEMBERS, initial));
            for (int i = 1; i <= robots; i++) {
                UaObjectNode robot = createLine2Instance("Body/WeldCell/Robot" + i, "Robot" + i, "StationType", STATION_MEMBERS, initial);
                cell.addOrganizes(robot);
                Map<String, JoiningResults.WeldProgram> programs = WELD_PROGRAMS.get(i - 1);
                work.put(robot, new Work(createOperationCounters(robot, initial), createMachineryItemState(robot, initial), program -> programs.get(program).weld(weldError(work.get(robot).joints))));
                createIdentification(robot, true, initial);
                createJoiningProcessManagement(robot, List.copyOf(programs.keySet()));
            }
        }

        /** How far the n-th weld of a visit is off: between three percent below and three above, the same in every run. */
        private static double weldError(int joint) {
            return (joint * 37 % 7 - 3) / 100.0;
        }

        /** {@code -Dbifrost.sim.line2Tools=<n>}: how many nutrunners Station1 has, 2 (the default) to 1000, for scale runs. */
        static final String LINE2_TOOLS_PROPERTY = "bifrost.sim.line2Tools";

        static int line2Tools(String raw) {
            int n = 2;
            if (raw != null) {
                try {
                    n = Integer.parseInt(raw.trim());
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(LINE2_TOOLS_PROPERTY + "='" + raw + "' is not an integer", e);
                }
            }
            if (n < 2 || n > 1000) {
                throw new IllegalArgumentException(LINE2_TOOLS_PROPERTY + "=" + n + " is outside 2..1000");
            }
            return n;
        }

        /** The joining processes of Nutrunner1 and Nutrunner2; further tools repeat them. The first is selected at start. */
        static final List<List<String>> JOINING_PROCESSES = List.of(List.of("TP-10", "TP-17"), List.of("TP-20", "TP-27"));

        /**
         * {@code <tool>/JoiningProcessManagement}: the tool's {@code SelectJoiningProcess} Method (OPC
         * 40450-1) and what came of it, {@code SelectedJoiningProcessId} and {@code SelectionCount}.
         *
         * <p>Organized by the tool, not its component: the tool's components stay exactly the members
         * of the approved ToolType. The two Variables are the simulator's own, client-read-only and
         * without a {@code Sim/} control, so only a successful call changes them. The count tells
         * "never called" from "called and set back", which the selected id alone cannot. The Method is
         * behind the same filter as {@link #setTemperatureMethod}.
         */
        private void createJoiningProcessManagement(UaObjectNode tool, List<String> processes) {
            String id = tool.getNodeId().getIdentifier() + "/JoiningProcessManagement";
            UaObjectNode management = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id))
                    .setBrowseName(joiningTypes.name("JoiningProcessManagement"))
                    .setDisplayName(LocalizedText.english("JoiningProcessManagement"))
                    .setTypeDefinition(NodeIds.BaseObjectType)
                    .buildAndAdd();
            tool.addReference(new Reference(tool.getNodeId(), NodeIds.Organizes, management.getNodeId().expanded(), true));
            UaVariableNode selected = typeMember(id + ".SelectedJoiningProcessId", "SelectedJoiningProcessId",
                    NodeIds.String, processes.get(0));
            UaVariableNode count = typeMember(id + ".SelectionCount", "SelectionCount", NodeIds.UInt32, Unsigned.uint(0));
            management.addComponent(selected);
            management.addComponent(count);

            UaMethodNode.UaMethodNodeBuilder builder = new UaMethodNode.UaMethodNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id + "." + SelectJoiningProcessMethod.NAME))
                    .setBrowseName(joiningTypes.name(SelectJoiningProcessMethod.NAME))
                    .setDisplayName(LocalizedText.english(SelectJoiningProcessMethod.NAME))
                    .setExecutable(true)
                    .setUserExecutable(true);
            if (writeFilter != null) {
                builder.addAttributeFilter(writeFilter);
            }
            UaMethodNode method = builder.build();
            SelectJoiningProcessMethod handler = new SelectJoiningProcessMethod(method, joiningTypes.identification(),
                    Set.copyOf(processes), process -> {
                        synchronized (this) {
                            DateTime now = DateTime.now();
                            UInteger next = ((UInteger) count.getValue().getValue().getValue()).add(1);
                            selected.setValue(new DataValue(new Variant(process), StatusCode.GOOD, now, now));
                            count.setValue(new DataValue(new Variant(next), StatusCode.GOOD, now, now));
                        }
                        System.out.println("[SIM] select " + id + " = " + process);
                    });
            method.setInputArguments(handler.getInputArguments());
            method.setOutputArguments(handler.getOutputArguments());
            method.setInvocationHandler(handler);
            getNodeManager().addNode(method);
            management.addComponent(method);
        }

        /**
         * {@code <tool>/OperationCounters}: how often the tool switched from standing still to running
         * ({@code OperationCycleCounter}, OPC 40001-1 clause 14.2, optional there). It counts the run, not
         * the joints made in it, and it counts whether or not a result is sent or a unit stands at the
         * tool. The specification keeps the count over restarts; here the tool lives as long as the
         * simulator. Organized by the tool like {@link #createJoiningProcessManagement}, client-read-only
         * and without a {@code Sim/} control, so only {@code Running} moves it.
         */
        private UaVariableNode createOperationCounters(UaObjectNode tool, DateTime initial) {
            String id = tool.getNodeId().getIdentifier() + "/OperationCounters";
            UShort devices = getServer().getNamespaceTable().getIndex(DEVICES_NAMESPACE_URI);
            UaObjectNode counters = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id))
                    .setBrowseName(new QualifiedName(devices, "OperationCounters"))
                    .setDisplayName(LocalizedText.english("OperationCounters"))
                    .setTypeDefinition(NodeIds.BaseObjectType)
                    .buildAndAdd();
            tool.addReference(new Reference(tool.getNodeId(), NodeIds.Organizes, counters.getNodeId().expanded(), true));
            UaVariableNode cycles = new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id + ".OperationCycleCounter"))
                    .setBrowseName(new QualifiedName(devices, "OperationCycleCounter"))
                    .setDisplayName(LocalizedText.english("OperationCycleCounter"))
                    .setDataType(NodeIds.UInt32)
                    .setTypeDefinition(NodeIds.PropertyType)
                    .setAccessLevel(Unsigned.ubyte(1))
                    .setUserAccessLevel(Unsigned.ubyte(1))
                    .setValue(new DataValue(new Variant(Unsigned.uint(0)), StatusCode.GOOD, initial, initial))
                    .buildAndAdd();
            counters.addReference(new Reference(counters.getNodeId(), NodeIds.HasProperty, cycles.getNodeId().expanded(), true));
            return cycles;
        }

        /**
         * {@code <tool>/MachineryItemState}: the state OPC 40001-1 clause 12.2 names, as {@code CurrentState} and its
         * {@code Number}. A tool here is Executing while it runs and NotExecuting while it stands still; the simulator has
         * nothing that would make it OutOfService or NotAvailable. Client-read-only and without a {@code Sim/} control, like
         * {@link #createOperationCounters}.
         */
        private ItemState createMachineryItemState(UaObjectNode tool, DateTime initial) {
            String id = tool.getNodeId().getIdentifier() + "/MachineryItemState";
            UaObjectNode machine = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id))
                    .setBrowseName(new QualifiedName(getServer().getNamespaceTable().getIndex(MACHINERY_NAMESPACE_URI), "MachineryItemState"))
                    .setDisplayName(LocalizedText.english("MachineryItemState"))
                    .setTypeDefinition(NodeIds.BaseObjectType)
                    .buildAndAdd();
            tool.addReference(new Reference(tool.getNodeId(), NodeIds.Organizes, machine.getNodeId().expanded(), true));
            UaVariableNode current = new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id + ".CurrentState"))
                    .setBrowseName(new QualifiedName(0, "CurrentState"))
                    .setDisplayName(LocalizedText.english("CurrentState"))
                    .setDataType(NodeIds.LocalizedText)
                    .setTypeDefinition(NodeIds.BaseDataVariableType)
                    .setAccessLevel(Unsigned.ubyte(1))
                    .setUserAccessLevel(Unsigned.ubyte(1))
                    .buildAndAdd();
            machine.addComponent(current);
            UaVariableNode number = new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id + ".CurrentState.Number"))
                    .setBrowseName(new QualifiedName(0, "Number"))
                    .setDisplayName(LocalizedText.english("Number"))
                    .setDataType(NodeIds.UInt32)
                    .setTypeDefinition(NodeIds.PropertyType)
                    .setAccessLevel(Unsigned.ubyte(1))
                    .setUserAccessLevel(Unsigned.ubyte(1))
                    .buildAndAdd();
            current.addReference(new Reference(current.getNodeId(), NodeIds.HasProperty, number.getNodeId().expanded(), true));
            ItemState state = new ItemState(current, number);
            state.set(false, initial);
            return state;
        }

        /**
         * {@code <tool>/Identification}: which component counted the cycles of {@link #createOperationCounters}, with the names of
         * OPC 10000-100 that OPC 40001-1 clause 8 uses. The count starts at 0 with every simulator, so every start makes
         * new tools: the serial number and the URI are new each time and stay as they are until the simulator stops.
         * optional: whether the maker gives Model and ProductInstanceUri, which the specification leaves to the maker. Nutrunner2 has
         * neither node. Client-read-only and without a {@code Sim/} control.
         */
        private void createIdentification(UaObjectNode tool, boolean optional, DateTime initial) {
            String id = tool.getNodeId().getIdentifier() + "/Identification";
            UShort devices = getServer().getNamespaceTable().getIndex(DEVICES_NAMESPACE_URI);
            UaObjectNode identification = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id))
                    .setBrowseName(new QualifiedName(devices, "Identification"))
                    .setDisplayName(LocalizedText.english("Identification"))
                    .setTypeDefinition(NodeIds.BaseObjectType)
                    .buildAndAdd();
            tool.addReference(new Reference(tool.getNodeId(), NodeIds.Organizes, identification.getNodeId().expanded(), true));
            UUID made = UUID.randomUUID();
            Map<String, Object> plate = new LinkedHashMap<>();
            plate.put("Manufacturer", LocalizedText.english("Bifrost simulator"));
            plate.put("SerialNumber", made.toString());
            if (optional) {
                plate.put("Model", LocalizedText.english("Simulated tool"));
                plate.put("ProductInstanceUri", "urn:bifrost:sim:tool:" + made);
            }
            plate.forEach((name, value) -> {
                UaVariableNode property = new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                        .setNodeId(newNodeId(id + "." + name))
                        .setBrowseName(new QualifiedName(devices, name))
                        .setDisplayName(LocalizedText.english(name))
                        .setDataType(value instanceof LocalizedText ? NodeIds.LocalizedText : NodeIds.String)
                        .setTypeDefinition(NodeIds.PropertyType)
                        .setAccessLevel(Unsigned.ubyte(1))
                        .setUserAccessLevel(Unsigned.ubyte(1))
                        .setValue(new DataValue(new Variant(value), StatusCode.GOOD, initial, initial))
                        .buildAndAdd();
                identification.addReference(new Reference(identification.getNodeId(), NodeIds.HasProperty, property.getNodeId().expanded(), true));
            });
        }

        /** A non-abstract ObjectType, subtype of BaseObjectType, with one HasComponent per member. */
        private void createLine2Type(String typeName, List<Line2Member> members) {
            UaObjectTypeNode type = new UaObjectTypeNode.UaObjectTypeNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(typeName))
                    .setBrowseName(newQualifiedName(typeName))
                    .setDisplayName(LocalizedText.english(typeName))
                    .setIsAbstract(false)
                    .buildAndAdd();
            type.addReference(new Reference(type.getNodeId(), NodeIds.HasSubtype,
                    NodeIds.BaseObjectType.expanded(), false));
            for (Line2Member m : members) {
                type.addComponent(typeMember(typeName + "." + m.name(), m.name(), m.dataType(), m.initial()));
            }
        }

        /**
         * One Line2 instance. Its members are client-read-only (access level 1, as
         * {@link #typeMember} builds them) and carry no {@code govern()}: they change only through
         * their {@code Sim/} controls, at a scan. A tool's Method lives in a separate object, see
         * {@link #createJoiningProcessManagement}.
         */
        private UaObjectNode createLine2Instance(String id, String browseName, String typeName,
                                                 List<Line2Member> members, DateTime initial) {
            UaObjectNode instance = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id))
                    .setBrowseName(newQualifiedName(browseName))
                    .setDisplayName(LocalizedText.english(browseName))
                    .setTypeDefinition(newNodeId(typeName))
                    .buildAndAdd();
            for (Line2Member m : members) {
                UaVariableNode member = typeMember(id + "." + m.name(), m.name(), m.dataType(), m.initial());
                member.setValue(new DataValue(new Variant(m.initial()), StatusCode.GOOD, initial, initial));
                instance.addComponent(member);
                line2Slots.add(new Line2Slot(member,
                        line2Control(id + "." + m.name() + VALUE_SUFFIX, m.dataType(), m.initial()),
                        line2Control(id + "." + m.name() + STATUS_SUFFIX, NodeIds.UInt32, Unsigned.uint(0))));
            }
            return instance;
        }

        static final String VALUE_SUFFIX = ".Value";

        /** The one Java type a scalar of each Line2 control DataType decodes to. */
        private static final Map<NodeId, Class<?>> LINE2_JAVA_TYPES = Map.of(
                NodeIds.Boolean, Boolean.class,
                NodeIds.String, String.class,
                NodeIds.Double, Double.class,
                NodeIds.UInt32, UInteger.class);

        /** Every Line2 control and the Java type its Value must carry; filled at startup, then read-only. */
        private final Map<NodeId, Class<?>> line2ControlTypes = new HashMap<>();

        /**
         * Write dispatch for the whole namespace, under the scan's lock.
         *
         * <p><b>Why the lock.</b> The step-5 scenario driver writes one equipment snapshot - every
         * value and status of one station or tool - per Write request, and that snapshot must reach
         * the members in one scan. Holding the lock the scan takes means the accepted items of one
         * request are all in the controls before a scan reads them, or all after; separate requests
         * can still straddle a scan, which is the driver's unit of atomicity. Read is not serialized:
         * a Read straddling a scan shows unequal source timestamps, which forseti's
         * {@code incoherent-snapshot} rule already detects.
         *
         * <p><b>Why the validation.</b> A Line2 control item is checked before anything changes: a
         * value of the wrong DataType, a null or an array is refused with Bad_TypeMismatch, with no
         * numeric coercion, and a refused item never reaches the node, so neither the requested
         * setting nor what the next scan commits moves. Milo's own checks are not relied on: they
         * refuse some of these and accept others (a Double[] into a scalar Double control), and the
         * contract with the driver must not depend on them. Every other item - Mixer1's controls,
         * the Recipe setpoints, the live members - goes to Milo exactly as before.
         *
         * <p>Signature checked against milo-sdk-server 1.1.8 (the version this build resolves):
         * {@code ManagedAddressSpace.write(AddressSpace.WriteContext, List<WriteValue>)}, synchronous,
         * called once per Write request with that request's items for this namespace.
         */
        @Override
        public synchronized List<StatusCode> write(AddressSpace.WriteContext context, List<WriteValue> writeValues) {
            StatusCode[] results = new StatusCode[writeValues.size()];
            List<WriteValue> accepted = new ArrayList<>(writeValues.size());
            List<Integer> acceptedAt = new ArrayList<>(writeValues.size());
            for (int i = 0; i < writeValues.size(); i++) {
                WriteValue wv = writeValues.get(i);
                if (isRejectedLine2ControlWrite(wv)) {
                    results[i] = new StatusCode(StatusCodes.Bad_TypeMismatch);
                } else {
                    accepted.add(wv);
                    acceptedAt.add(i);
                }
            }
            if (!accepted.isEmpty()) {
                List<StatusCode> written = super.write(context, accepted);
                for (int j = 0; j < written.size(); j++) {
                    results[acceptedAt.get(j)] = written.get(j);
                }
            }
            return List.of(results);
        }

        /** True for a Value write to a Line2 control whose value is null, an array, or of another type. */
        private boolean isRejectedLine2ControlWrite(WriteValue wv) {
            Class<?> expected = line2ControlTypes.get(wv.getNodeId());
            if (expected == null || !AttributeId.Value.uid().equals(wv.getAttributeId())) {
                return false;
            }
            DataValue dv = wv.getValue();
            Object v = dv == null || dv.getValue() == null ? null : dv.getValue().getValue();
            return v == null || v.getClass().isArray() || v.getClass() != expected;
        }

        /**
         * One Line2 control, {@code Sim/<member>.Value} or {@code Sim/<member>.StatusCode}: access
         * level 3, not a component of anything, and NOT behind the governed-write filter, so it is
         * writable anonymously even when identity is required - it models the equipment and its
         * sensor, not a governed setpoint.
         *
         * <p>Unlike Mixer1's status controls it has no observer. A write only replaces the
         * requested setting the control holds (and reads back); the live member keeps its committed
         * snapshot until {@link #scanLine2} commits every control together. Applying a write at
         * once would let a reader see a station half-updated between scans.
         */
        private UaVariableNode line2Control(String memberSuffixedId, NodeId dataType, Object initial) {
            String id = STATUS_PREFIX + memberSuffixedId;
            line2ControlTypes.put(newNodeId(id), LINE2_JAVA_TYPES.get(dataType));
            return new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id))
                    .setBrowseName(newQualifiedName(memberSuffixedId))
                    .setDisplayName(LocalizedText.english(memberSuffixedId))
                    .setDataType(dataType)
                    .setTypeDefinition(NodeIds.BaseDataVariableType)
                    .setAccessLevel(Unsigned.ubyte(3))
                    .setUserAccessLevel(Unsigned.ubyte(3))
                    .setValue(new DataValue(new Variant(initial)))
                    .buildAndAdd();
        }

        /**
         * Internal setpoint -> PV transfer (models "command applied, PV settles to setpoint",
         * instant/no-dynamics). Resolves the instance node lazily at write-time (it is created
         * after the Recipe observers are wired) and sets it server-side, bypassing the instance's
         * client-read-only access level (same mechanism as the ApplyDone handshake).
         */
        private void transferToInstance(String instanceIdentifier, Object value) {
            getNodeManager().getNode(newNodeId(instanceIdentifier)).ifPresent(n -> {
                if (n instanceof UaVariableNode v) {
                    synchronized (this) {
                        v.setValue(stamped(instanceIdentifier, new Variant(value)));
                    }
                    System.out.println("[SIM] transfer " + instanceIdentifier + " = " + value);
                }
            });
        }

        /**
         * One scan: re-set each member with its current value and StatusCode. Read and set happen
         * under the same lock as a transfer or a status write, so a scan never puts back a value
         * that a concurrent write has just replaced.
         *
         * <p>The five pre-Line2 members keep their own {@code stamped()} loop, one clock read per
         * member, exactly as before; the Line2 snapshot follows in the same locked scan.
         */
        synchronized void scan() {
            for (UaVariableNode member : scanned) {
                member.setValue(stamped(member.getNodeId().getIdentifier().toString(),
                        member.getValue().getValue()));
            }
            scanLine2();
        }

        /**
         * Commit one Line2 snapshot: read every control's current setting (the last accepted
         * request, so settings not written persist and repeated writes are last-write-wins), take
         * ONE timestamp, build all 22 DataValues, then set them in the fixed order with
         * SourceTimestamp = ServerTimestamp = that time.
         *
         * <p>Why one timestamp: OPC UA monitoring is per variable, so a subscriber can only see a
         * snapshot as members that share a source timestamp. Building every DataValue before the
         * first set keeps the values read and the values set from the same instant, and the lock
         * (shared with {@link #write}) keeps a Write request from landing half before and half after.
         *
         * <p>Note that Milo's {@code UaVariableNode} answers every Value read with its own
         * ServerTimestamp (the time of that read), so a client sees the shared time as the source
         * timestamp; the server timestamp set here is what the node holds.
         */
        private void scanLine2() {
            long ticks = nextSnapshotTicks(line2SnapshotTicks, line2Clock.getAsLong());
            DateTime t = new DateTime(ticks);
            List<DataValue> snapshot = new ArrayList<>(line2Slots.size());
            for (Line2Slot slot : line2Slots) {
                long code = ((UInteger) slot.status().getValue().getValue().getValue()).longValue();
                snapshot.add(new DataValue(slot.value().getValue().getValue(), new StatusCode(code), t, t));
            }
            for (int i = 0; i < line2Slots.size(); i++) {
                line2Slots.get(i).member().setValue(snapshot.get(i));
            }
            line2SnapshotTicks = ticks;
            countCyclesAndStates(t);
            if (joiningResults != null) {
                sendResults(t);
            }
        }

        /** One more cycle for every tool that began to run in the snapshot just committed, and the state of every tool, all with its time. */
        private void countCyclesAndStates(DateTime t) {
            work.forEach((tool, w) -> {
                boolean running = (Boolean) current(tool.getNodeId().getIdentifier() + ".Running");
                UInteger cycles = (UInteger) w.cycles.getValue().getValue().getValue();
                w.cycles.setValue(new DataValue(new Variant(running && !w.running ? cycles.add(1) : cycles), StatusCode.GOOD, t, t));
                w.state.set(running, t);
                w.running = running;
            });
        }

        /** The two nodes of a tool's state, always set together with one time. */
        private record ItemState(UaVariableNode current, UaVariableNode number) {
            void set(boolean running, DateTime t) {
                current.setValue(new DataValue(new Variant(LocalizedText.english(running ? "Executing" : "NotExecuting")), StatusCode.GOOD, t, t));
                number.setValue(new DataValue(new Variant(Unsigned.uint(running ? 3 : 2)), StatusCode.GOOD, t, t));
            }
        }

        // ----- joining results, one event per finished tightening or weld ({@link JoiningResults}) -----

        /** What a tool is doing: whether it runs and how often it began to, the visit it works in, its joints there, and when the running one ends. */
        private static final class Work {
            final UaVariableNode cycles;
            final ItemState state;
            final Function<String, List<JoiningResults.Value>> measure;    // the values of the joint just made, by its program
            boolean running;
            String visit = "";
            int joints;
            long endsAt;    // UtcTime ticks, 0 while the tool stands still

            Work(UaVariableNode cycles, ItemState state, Function<String, List<JoiningResults.Value>> measure) {
                this.cycles = cycles;
                this.state = state;
                this.measure = measure;
            }
        }

        private final Map<UaNode, Work> work = new LinkedHashMap<>();
        private JoiningResults joiningResults;
        private long joiningResultTicks;

        synchronized void sendResults(JoiningResults to, long periodMs) {
            joiningResults = to;
            joiningResultTicks = periodMs * 10_000;
        }

        /**
         * While a tool runs on a unit that is present, a tightening or a weld ends every
         * {@code joiningResultMs}, the first one that long after the tool started. Its result carries the
         * torque, the unit and the time of the snapshot just committed, and the process selected at that
         * moment, so a result never disagrees with the variables a client reads. The forced StatusCodes
         * of the {@code Sim/} controls belong to the variables: they change no result.
         */
        private void sendResults(DateTime t) {
            work.forEach((tool, w) -> {
                String id = tool.getNodeId().getIdentifier() + ".";
                if (!(Boolean) current(id + "Running") || !(Boolean) current(id + "VisitPresent")) {
                    w.endsAt = 0;
                    return;
                }
                String visit = (String) current(id + "VisitId");
                if (!visit.equals(w.visit)) {
                    w.visit = visit;
                    w.joints = 0;
                    w.endsAt = 0;
                }
                if (w.endsAt == 0) {
                    w.endsAt = t.getUtcTime() + joiningResultTicks;
                } else if (t.getUtcTime() >= w.endsAt) {
                    w.endsAt += joiningResultTicks;
                    w.joints++;
                    try {
                        String program = (String) current(tool.getNodeId().getIdentifier() + "/JoiningProcessManagement.SelectedJoiningProcessId");
                        joiningResults.send(new JoiningResults.Joint(tool.getNodeId(), tool.getBrowseName().getName(),
                                (String) current(id + "UnitId"), "J" + w.joints, program, w.measure.apply(program), t));
                    } catch (Exception e) {
                        System.err.println("[SIM] a joining result was not sent: " + e);
                    }
                }
            });
        }

        private Object current(String id) {
            return ((UaVariableNode) getNodeManager().getNode(newNodeId(id)).orElseThrow()).getValue().getValue().getValue();
        }

        /**
         * The next snapshot's time: the clock, unless it is not after the previous snapshot, in
         * which case one tick (100 ns) after it. Successive snapshots are then strictly ordered even
         * across a clock step back or two scans inside one clock tick, so "same source timestamp"
         * means "same snapshot" and nothing else.
         */
        static long nextSnapshotTicks(long previousTicks, long clockTicks) {
            return clockTicks > previousTicks ? clockTicks : previousTicks + 1;
        }

        /** The Line2 snapshot clock in UtcTime ticks; replaceable so a test can stop it. */
        private volatile LongSupplier line2Clock = () -> DateTime.now().getUtcTime();

        void setLine2Clock(LongSupplier clock) {
            this.line2Clock = clock;
        }

        /**
         * A member value carrying the StatusCode its status-control node currently holds (Good when
         * the member has none) and fresh source and server timestamps. A forced Bad survives a
         * setpoint transfer: the code says what the sensor is, not what was last written.
         */
        private DataValue stamped(String instanceIdentifier, Variant value) {
            long code = getNodeManager().getNode(newNodeId(STATUS_PREFIX + instanceIdentifier + STATUS_SUFFIX))
                    .filter(UaVariableNode.class::isInstance)
                    .map(c -> ((UaVariableNode) c).getValue().getValue().getValue())
                    .map(o -> ((UInteger) o).longValue())
                    .orElse(0L);
            DateTime now = DateTime.now();
            return new DataValue(value, new StatusCode(code), now, now);
        }

        /**
         * Sim-only fault injection for a governed member: a writable UInt32
         * {@code Sim/<member>.StatusCode} (default 0 = Good). Writing it re-sets the member with that
         * raw 32-bit StatusCode and fresh timestamps, so a downstream reader can be shown a Bad or
         * Uncertain sample on demand. Deliberately NOT a component of the instance: a client browsing
         * Mixer1 (Muninn) must still see exactly its four members, and NOT behind the governed-write
         * filter, because it models the sensor, not a governed setpoint.
         */
        private void addStatusControl(UaVariableNode member) {
            String memberId = member.getNodeId().getIdentifier().toString();
            UaVariableNode control = new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(STATUS_PREFIX + memberId + STATUS_SUFFIX))
                    .setBrowseName(newQualifiedName(memberId + STATUS_SUFFIX))
                    .setDisplayName(LocalizedText.english(memberId + STATUS_SUFFIX))
                    .setDataType(NodeIds.UInt32)
                    .setTypeDefinition(NodeIds.BaseDataVariableType)
                    .setAccessLevel(Unsigned.ubyte(3))
                    .setUserAccessLevel(Unsigned.ubyte(3))
                    .setValue(new DataValue(new Variant(Unsigned.uint(0))))
                    .buildAndAdd();
            control.addAttributeObserver((node, attributeId, value) -> {
                if (attributeId == AttributeId.Value) {
                    synchronized (this) {
                        member.setValue(stamped(memberId, member.getValue().getValue()));
                    }
                    System.out.println("[SIM] status " + memberId + " = "
                            + member.getValue().getStatusCode());
                }
            });
        }

        private UaVariableNode makeBooleanNode(String identifier, String browseName, boolean initial) {
            return new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(identifier))
                    .setBrowseName(newQualifiedName(browseName))
                    .setDisplayName(LocalizedText.english(browseName))
                    .setDataType(NodeIds.Boolean)
                    .setTypeDefinition(NodeIds.BaseDataVariableType)
                    .setAccessLevel(Unsigned.ubyte(3))
                    .setUserAccessLevel(Unsigned.ubyte(3))
                    .setValue(new DataValue(new Variant(initial)))
                    .buildAndAdd();
        }

        private UaVariableNode makeDoubleNode(String identifier, String browseName, double initial) {
            return new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(identifier))
                    .setBrowseName(newQualifiedName(browseName))
                    .setDisplayName(LocalizedText.english(browseName))
                    .setDataType(NodeIds.Double)
                    .setTypeDefinition(NodeIds.BaseDataVariableType)
                    .setAccessLevel(Unsigned.ubyte(3))
                    .setUserAccessLevel(Unsigned.ubyte(3))
                    .setValue(new DataValue(new Variant(initial)))
                    .buildAndAdd();
        }

        /**
         * MixerType ObjectType (ns=2;s=MixerType): a Mixer's members (Rpm, Temp, Running, Secret)
         * plus EURange engineering-range properties on the numeric members (Rpm, Temp). Exposed so a
         * future northbound "Mimir" app can browse the TYPE (not an instance) to derive a canonical
         * spec definition.
         */
        private void createMixerType() {
            UaObjectTypeNode mixerType = new UaObjectTypeNode.UaObjectTypeNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId("MixerType"))
                    .setBrowseName(newQualifiedName("MixerType"))
                    .setDisplayName(LocalizedText.english("MixerType"))
                    .setIsAbstract(false)
                    .buildAndAdd();
            // MixerType is-subtype-of BaseObjectType (inverse HasSubtype); a browser walks this up.
            mixerType.addReference(new Reference(mixerType.getNodeId(), NodeIds.HasSubtype,
                    NodeIds.BaseObjectType.expanded(), false));

            UaVariableNode rpm = typeMember("MixerType.Rpm", "Rpm", NodeIds.Double, 0.0);
            UaVariableNode temp = typeMember("MixerType.Temp", "Temp", NodeIds.Double, 0.0);
            UaVariableNode run = typeMember("MixerType.Running", "Running", NodeIds.Boolean, false);
            UaVariableNode sec = typeMember("MixerType.Secret", "Secret", NodeIds.Double, 0.0);
            mixerType.addComponent(rpm);
            mixerType.addComponent(temp);
            mixerType.addComponent(run);
            mixerType.addComponent(sec);
            attachEuRange(rpm, "MixerType.Rpm.EURange", 0.0, 3000.0);
            attachEuRange(temp, "MixerType.Temp.EURange", 0.0, 450.0);
        }

        /**
         * Line1/Mixer1: a concrete Mixer instance typed by MixerType, browsable under the Objects
         * folder, with its four members seeded to static values (no polling/update thread — the
         * static seed is intentional and in scope for this gate).
         */
        private void createMixerInstance() {
            UaObjectNode mixer1 = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId("Line1/Mixer1"))
                    .setBrowseName(newQualifiedName("Mixer1"))
                    .setDisplayName(LocalizedText.english("Mixer1"))
                    .setTypeDefinition(newNodeId("MixerType"))
                    .buildAndAdd();
            // Browsable under the Objects folder (inverse Organizes).
            mixer1.addReference(new Reference(mixer1.getNodeId(), NodeIds.Organizes,
                    NodeIds.ObjectsFolder.expanded(), false));
            UaVariableNode iRpm = typeMember("Line1/Mixer1.Rpm", "Rpm", NodeIds.Double, 1535.0);
            UaVariableNode iTemp = typeMember("Line1/Mixer1.Temp", "Temp", NodeIds.Double, 200.0);
            UaVariableNode iRun = typeMember("Line1/Mixer1.Running", "Running", NodeIds.Boolean, true);
            UaVariableNode iSec = typeMember("Line1/Mixer1.Secret", "Secret", NodeIds.Double, 42.0);
            mixer1.addComponent(iRpm);
            mixer1.addComponent(iTemp);
            mixer1.addComponent(iRun);
            mixer1.addComponent(iSec);
            for (UaVariableNode member : List.of(iRpm, iTemp, iRun, iSec)) {
                addStatusControl(member);
                scanned.add(member);
            }
            mixer1.addComponent(setTemperatureMethod("Line1/Mixer1"));
        }

        /**
         * Line1/Mixer2: a second piece of equipment on the same line with its own Temp and its own
         * SetTemperature Method, so a command bound to one mixer can be shown never to reach the
         * other. Typed BaseObjectType, not MixerType, so a browser deriving definitions from the type
         * (Mimir) and Muninn's Mixer1 read path see the namespace they saw before.
         */
        private void createSecondMixer() {
            UaObjectNode mixer2 = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId("Line1/Mixer2"))
                    .setBrowseName(newQualifiedName("Mixer2"))
                    .setDisplayName(LocalizedText.english("Mixer2"))
                    .setTypeDefinition(NodeIds.BaseObjectType)
                    .buildAndAdd();
            mixer2.addReference(new Reference(mixer2.getNodeId(), NodeIds.Organizes,
                    NodeIds.ObjectsFolder.expanded(), false));
            UaVariableNode temp = typeMember("Line1/Mixer2.Temp", "Temp", NodeIds.Double, 180.0);
            mixer2.addComponent(temp);
            scanned.add(temp);
            mixer2.addComponent(setTemperatureMethod("Line1/Mixer2"));
        }

        /**
         * {@code <instance>.SetTemperature}, the governed write path's OPC UA Method. It is a
         * component of the instance only, not of MixerType, so a browser that derives definitions
         * from the type (Mimir) is unaffected; Muninn takes Variable members only.
         *
         * <p>It sits behind the same filter as the setpoints, through {@code UserExecutable} instead
         * of {@code UserAccessLevel}: Milo's default access controller reads {@code UserExecutable}
         * per session before a Call, so without the filter any anonymous session could invoke a
         * Method that changes the plant, while a write to the same member is refused.
         */
        private UaMethodNode setTemperatureMethod(String instance) {
            UaMethodNode.UaMethodNodeBuilder builder = new UaMethodNode.UaMethodNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(instance + ".SetTemperature"))
                    .setBrowseName(newQualifiedName("SetTemperature"))
                    .setDisplayName(LocalizedText.english("SetTemperature"))
                    .setExecutable(true)
                    .setUserExecutable(true);
            if (writeFilter != null) {
                builder.addAttributeFilter(writeFilter);
            }
            UaMethodNode method = builder.build();
            method.setInputArguments(new Argument[] {SetTemperatureMethod.INPUT});
            method.setOutputArguments(new Argument[] {SetTemperatureMethod.OUTPUT});
            method.setInvocationHandler(new SetTemperatureMethod(method,
                    v -> transferToInstance(instance + ".Temp", v)));
            getNodeManager().addNode(method);
            return method;
        }

        /**
         * WeldControllerType ObjectType (ns=2;s=WeldControllerType): a weld controller's members
         * (WeldCurrent, WeldTime, ElectrodeForce), each with an EURange engineering-range property.
         * Mirrors {@link #createMixerType()} — exposed so the northbound app can browse the TYPE to
         * derive a canonical spec definition for the downstream runtime conformance gate.
         */
        private void createWeldType() {
            UaObjectTypeNode weldType = new UaObjectTypeNode.UaObjectTypeNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId("WeldControllerType"))
                    .setBrowseName(newQualifiedName("WeldControllerType"))
                    .setDisplayName(LocalizedText.english("WeldControllerType"))
                    .setIsAbstract(false)
                    .buildAndAdd();
            // WeldControllerType is-subtype-of BaseObjectType (inverse HasSubtype); a browser walks this up.
            weldType.addReference(new Reference(weldType.getNodeId(), NodeIds.HasSubtype,
                    NodeIds.BaseObjectType.expanded(), false));

            UaVariableNode current = typeMember("WeldControllerType.WeldCurrent", "WeldCurrent", NodeIds.Double, 0.0);
            UaVariableNode time = typeMember("WeldControllerType.WeldTime", "WeldTime", NodeIds.Double, 0.0);
            UaVariableNode force = typeMember("WeldControllerType.ElectrodeForce", "ElectrodeForce", NodeIds.Double, 0.0);
            weldType.addComponent(current);
            weldType.addComponent(time);
            weldType.addComponent(force);
            attachEuRange(current, "WeldControllerType.WeldCurrent.EURange", 0.0, 12.0);
            attachEuRange(time, "WeldControllerType.WeldTime.EURange", 0.0, 500.0);
            attachEuRange(force, "WeldControllerType.ElectrodeForce.EURange", 0.0, 6.0);
        }

        /**
         * BodyShop/Weld1: a concrete weld controller instance typed by WeldControllerType, browsable
         * under the Objects folder, with its three members seeded to static values. ElectrodeForce
         * seeds to 2.5 (below the 3.0 weld-lobe threshold) so the downstream runtime gate's
         * composition case triggers. Mirrors {@link #createMixerInstance()}.
         */
        private void createWeldInstance() {
            UaObjectNode weld1 = new UaObjectNode.UaObjectNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId("BodyShop/Weld1"))
                    .setBrowseName(newQualifiedName("Weld1"))
                    .setDisplayName(LocalizedText.english("Weld1"))
                    .setTypeDefinition(newNodeId("WeldControllerType"))
                    .buildAndAdd();
            // Browsable under the Objects folder (inverse Organizes).
            weld1.addReference(new Reference(weld1.getNodeId(), NodeIds.Organizes,
                    NodeIds.ObjectsFolder.expanded(), false));
            UaVariableNode iCurrent = typeMember("BodyShop/Weld1.WeldCurrent", "WeldCurrent", NodeIds.Double, 6.0);
            UaVariableNode iTime = typeMember("BodyShop/Weld1.WeldTime", "WeldTime", NodeIds.Double, 200.0);
            UaVariableNode iForce = typeMember("BodyShop/Weld1.ElectrodeForce", "ElectrodeForce", NodeIds.Double, 2.5);
            weld1.addComponent(iCurrent);
            weld1.addComponent(iTime);
            weld1.addComponent(iForce);
        }

        private UaVariableNode typeMember(String id, String name, NodeId dataType, Object initial) {
            return new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id)).setBrowseName(newQualifiedName(name))
                    .setDisplayName(LocalizedText.english(name))
                    .setDataType(dataType).setTypeDefinition(NodeIds.BaseDataVariableType)
                    .setAccessLevel(Unsigned.ubyte(1)).setUserAccessLevel(Unsigned.ubyte(1))
                    .setValue(new DataValue(new Variant(initial))).buildAndAdd();
        }

        private void attachEuRange(UaVariableNode member, String id, double low, double high) {
            ExtensionObject eu = ExtensionObject.encode(
                    getNodeContext().getServer().getStaticEncodingContext(), new Range(low, high));
            UaVariableNode euRange = new UaVariableNode.UaVariableNodeBuilder(getNodeContext())
                    .setNodeId(newNodeId(id)).setBrowseName(newQualifiedName("EURange"))
                    .setDisplayName(LocalizedText.english("EURange"))
                    .setDataType(NodeIds.Range).setTypeDefinition(NodeIds.PropertyType)
                    .setValue(new DataValue(new Variant(eu))).buildAndAdd();
            // NB: UaNode.addProperty(...) is PACKAGE-PRIVATE (uncallable from this package) — wire
            // HasProperty explicitly.
            member.addReference(new Reference(member.getNodeId(), NodeIds.HasProperty,
                    euRange.getNodeId().expanded(), /* forward */ true));
        }

        @Override
        public void onDataItemsCreated(List<DataItem> dataItems) {
        }

        @Override
        public void onDataItemsModified(List<DataItem> dataItems) {
        }

        @Override
        public void onDataItemsDeleted(List<DataItem> dataItems) {
        }

        @Override
        public void onMonitoringModeChanged(List<MonitoredItem> monitoredItems) {
        }
    }
}
