package yggdrasil.bifrost.heimdall;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.sdk.client.identity.X509IdentityProvider;
import org.eclipse.milo.opcua.stack.core.OpcUaDataType;
import org.eclipse.milo.opcua.stack.core.StatusCodes;
import org.eclipse.milo.opcua.stack.core.UaException;
import org.eclipse.milo.opcua.stack.core.security.SecurityPolicy;
import org.eclipse.milo.opcua.stack.core.types.builtin.ByteString;
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExpandedNodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.StatusCode;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.enumerated.MessageSecurityMode;
import org.eclipse.milo.opcua.stack.core.types.enumerated.TimestampsToReturn;
import org.eclipse.milo.opcua.stack.core.types.structured.CallMethodRequest;
import org.eclipse.milo.opcua.stack.core.types.structured.CallMethodResult;
import org.eclipse.milo.opcua.stack.core.types.structured.EndpointDescription;

import yggdrasil.bifrost.core.command.ObservedValue;

/**
 * Milo 1.1.8 OPC-UA client implementation of {@link Applier} — the write leg the lab lacked.
 *
 * <p>The Milo 1.1.8 Java client's read/write/connect are <b>synchronous</b> and throw the
 * checked {@link UaException} — there is no singular {@code writeValue} and no
 * {@code CompletableFuture.get(...)}: writes go through the batch {@code writeValues(List,List)}.
 *
 * <ul>
 *   <li>{@link #write}: write a Double {@link Variant}, then confirm by numeric read-back equality.</li>
 *   <li>{@link #call}: Boolean-trigger rising edge (write {@code true}, then poll the done node for a
 *       confirmed false→true transition). Never {@code ok} on "accepted" alone; a stale done=true is
 *       rejected as "no rising edge".</li>
 * </ul>
 *
 * <p><b>The session re-establishes itself.</b> The client used to be built once at startup and never
 * rebuilt, so a single OPC-UA server restart turned every subsequent command into a fail-closed
 * DENY until a human restarted the bridge. Now a transport fault marks the session dead and the
 * next command reconnects, behind a backoff so a down server is not hammered once per command. With
 * {@link #keepTrying} it does not take a command: an edge that nobody commands gets its session too.
 */
public final class OpcUaApplier implements Applier {

    /** How long to wait before retrying a failed connect. Bounds the cost of a down server. */
    private static final long BACKOFF_MS = 5_000L;

    private final String endpoint;

    /** Nullable: tests construct the applier without one. */
    private final EdgeHealth health;

    /**
     * Written by {@link #ensureConnected()} under this object's lock and read by every apply
     * stripe, so it must be volatile. Before the striped executor existed this field was written
     * exactly once, at startup, and plain access was safe.
     */
    private volatile OpcUaClient client;
    private volatile boolean connected;
    private volatile long nextRetryAt;
    private final ScheduledExecutorService retries = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "heimdall-opcua-retry");
        t.setDaemon(true);
        return t;
    });

    /**
     * The edge's OPC-UA identity, or null for the anonymous {@code SecurityPolicy.None} path.
     *
     * <p>Null is the default and every gate written before R3 runs that way, which is what keeps
     * those gates meaningful: this round adds a capability, it does not change the posture.
     */
    private final EdgeIdentity identity;

    /** The servers the identity may be presented to; never null when {@link #identity} is set. */
    private final ServerTrust serverTrust;

    public OpcUaApplier(String endpoint) {
        this(endpoint, null, null, null);
    }

    public OpcUaApplier(String endpoint, EdgeHealth health) {
        this(endpoint, health, null, null);
    }

    public OpcUaApplier(String endpoint, EdgeHealth health, EdgeIdentity identity, ServerTrust serverTrust) {
        if (identity != null && serverTrust == null) {
            throw new IllegalArgumentException("an OPC-UA identity needs a server trust list");
        }
        this.endpoint = endpoint;
        this.health = health;
        this.identity = identity;
        this.serverTrust = serverTrust;
    }

    /** Connect — anonymous on SecurityPolicy.None, or with the edge's certificate if one is set. */
    public OpcUaApplier connect() throws Exception {
        ensureConnected();
        return this;
    }

    /**
     * While there is no session, tries to get one after each backoff. Without this an edge whose first
     * connect was refused would say on {@code /healthz} that the plant is away until the first command,
     * and a supervisor that waits for the edge to be ready before anybody commands it waits for ever.
     */
    public void keepTrying() {
        retries.scheduleWithFixedDelay(() -> {
            try {
                if (!connected) {
                    ensureConnected();
                }
            } catch (Exception stillAway) {
                // The next round tries again; whoever sends a command meanwhile is told why it is refused.
            }
        }, BACKOFF_MS, BACKOFF_MS, TimeUnit.MILLISECONDS);
    }

    /**
     * Is this status a transport/session fault rather than a verdict about a value? Only the former
     * means "the plant is not visible"; classifying {@code Bad_OutOfRange} as a connection fault
     * would hide a real refusal behind a retry.
     *
     * <p>{@code Bad_Timeout} is included as a judgement call: a server slow enough to time out is
     * one the edge cannot confirm a write against, and the backoff bounds the cost of being wrong.
     * If a site sees healthy-but-slow servers flapping into plant-unreachable, this is the line to
     * revisit.
     */
    static boolean isConnectionFault(StatusCode sc) {
        if (sc == null) {
            return false;
        }
        long v = sc.getValue();
        return v == StatusCodes.Bad_ConnectionClosed
                || v == StatusCodes.Bad_SessionIdInvalid
                || v == StatusCodes.Bad_SessionClosed
                || v == StatusCodes.Bad_ServerNotConnected
                || v == StatusCodes.Bad_NotConnected
                || v == StatusCodes.Bad_SecureChannelClosed
                || v == StatusCodes.Bad_Timeout;
    }

    /**
     * Is this endpoint one the edge may present its identity on?
     *
     * <p>The failure this guards is a <b>silent downgrade</b>. If an anonymous {@code None}
     * endpoint were acceptable, an edge configured with an identity would connect happily without
     * presenting it, and row 12's whole claim would be lost behind a green log line. So the answer
     * is yes only for {@code Basic256Sha256} with {@code SignAndEncrypt}: signing alone leaves the
     * command values on the wire in clear, which is not what this round claims to establish.
     */
    static boolean isSecure(String securityPolicyUri, MessageSecurityMode mode) {
        return SecurityPolicy.Basic256Sha256.getUri().equals(securityPolicyUri)
                && MessageSecurityMode.SignAndEncrypt.equals(mode);
    }

    static boolean isSecure(EndpointDescription e) {
        return e != null && isSecure(e.getSecurityPolicyUri(), e.getSecurityMode());
    }

    /**
     * Did this throwable come from the transport failing, rather than from the server rendering a
     * verdict about a value?
     *
     * <p>{@link #isConnectionFault(StatusCode)} alone is not enough, which the resilience gate
     * proved: when the server dies mid-session, Milo attempts its own reconnect and the failure
     * arrives as a Netty {@code AnnotatedConnectException} ("Connection refused") wrapped in the
     * thrown exception — carrying no OPC-UA StatusCode at all. That was being reported to the
     * operator as {@code apply error: io.netty.channel...}, which is the same defect as reporting
     * it as a conformance error: a transport failure dressed up as something about the command.
     *
     * <p>Every Netty/JDK connect and reset failure is an {@link java.io.IOException} somewhere in
     * the cause chain, and a value-level refusal never is, so the chain is the honest test.
     */
    private static boolean hasTransportCause(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (c instanceof java.io.IOException) {
                return true;
            }
            if (c.getCause() == c) {
                break;   // defensive: never loop on a self-referencing cause
            }
        }
        return false;
    }

    /** True when a failure out of a Milo call means "the plant is not visible". */
    private static boolean isUnreachable(Exception e) {
        if (e instanceof UaException ua && isConnectionFault(ua.getStatusCode())) {
            return true;
        }
        return hasTransportCause(e);
    }

    /**
     * Ensure a usable session, or say the plant is unreachable.
     *
     * <p>{@code synchronized} because the apply path is striped: without it two stripes can both
     * enter, both call {@code OpcUaClient.create(...).connect()}, and one client leaks while other
     * threads observe a half-published reference. The backoff guard is the second point — a dead
     * server must not be hammered once per command, and a command arriving inside the window is
     * answered immediately rather than made to wait out a connect timeout.
     */
    private synchronized void ensureConnected() throws PlantUnreachableException {
        if (connected && client != null) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now < nextRetryAt) {
            throw new PlantUnreachableException(
                    "OPC-UA disconnected; next retry in " + (nextRetryAt - now) + "ms");
        }
        try {
            if (client != null) {
                try {
                    client.disconnect();
                } catch (Exception ignore) {
                    // best-effort: we are replacing it regardless
                }
            }
            client = identity == null ? createAnonymous() : createGoverned();
            client.connect();
            connected = true;
            if (health != null) {
                health.plantReachable();
            }
            System.out.println("[BRIDGE] OPC-UA session re-established to " + endpoint);
        } catch (Exception e) {
            connected = false;
            nextRetryAt = now + BACKOFF_MS;
            throw new PlantUnreachableException(
                    "OPC-UA connect to " + endpoint + " failed: " + e.getMessage(), e);
        }
    }

    /** The pre-R3 path, unchanged: anonymous, {@code SecurityPolicy.None}. */
    private OpcUaClient createAnonymous() throws UaException {
        return OpcUaClient.create(endpoint);
    }

    /**
     * Connect presenting the edge's certificate, on a {@code Basic256Sha256}/{@code SignAndEncrypt}
     * endpoint, with an X.509 user identity token.
     *
     * <p>The endpoint selector is deliberately strict and the empty case is turned into a message
     * that names the cause. Milo's own failure for "no endpoint matched" is opaque, and the reading
     * an operator would take from it — that the server is down — is precisely wrong: the server is
     * up and is not offering a secured endpoint. An edge that quietly fell back to the anonymous
     * endpoint instead would defeat the entire round.
     */
    private OpcUaClient createGoverned() throws Exception {
        try {
            return OpcUaClient.create(
                    endpoint,
                    endpoints -> endpoints.stream().filter(OpcUaApplier::isSecure).findFirst(),
                    transport -> { },
                    cfg -> cfg
                            // Milo's default accepts any server certificate; this refuses every
                            // server outside the operator's trust list before the session opens.
                            .setCertificateValidator(serverTrust.validator())
                            .setApplicationUri(identity.applicationUri())
                            .setCertificate(identity.certificate())
                            // The CHAIN as well as the certificate. Milo's UASC handler asks for the
                            // chain and fails the secure channel with "no certificate chain
                            // configured" if only setCertificate was called - a message that names
                            // neither the client nor the setter that is missing.
                            .setCertificateChain(new X509Certificate[] { identity.certificate() })
                            .setKeyPair(identity.keyPair())
                            .setIdentityProvider(new X509IdentityProvider(
                                    identity.certificate(), identity.keyPair().getPrivate())));
        } catch (Exception e) {
            // Decided behaviour, not a fallback. When no secure endpoint is offered, the edge
            // REFUSES rather than quietly using the anonymous one: an edge holding an identity and
            // not presenting it is the exact defect this round exists to remove, and it would look
            // green in every log. Milo's own message for "no endpoint matched" is opaque and reads
            // like the server is down, when in fact the server is up and offering nothing secure.
            throw new PlantUnreachableException(
                    "no Basic256Sha256/SignAndEncrypt endpoint at " + endpoint
                            + "; an identity is configured so the anonymous endpoint is deliberately"
                            + " not used (" + e.getMessage() + ")", e);
        }
    }

    /** Mark the session dead so the next command reconnects instead of inheriting a dead client. */
    private synchronized PlantUnreachableException fault(String what, Throwable cause) {
        connected = false;
        nextRetryAt = System.currentTimeMillis() + BACKOFF_MS;
        if (health != null) {
            health.plantUnreachable();
        }
        return new PlantUnreachableException(what, cause);
    }

    @Override
    public ReadBack read(String nodeId) throws Exception {
        ensureConnected();
        DataValue dv;
        try {
            dv = client.readValue(0.0, TimestampsToReturn.Neither, NodeId.parse(nodeId));
        } catch (Exception e) {
            if (isUnreachable(e)) {
                throw fault("read " + nodeId + ": " + e.getMessage(), e);
            }
            throw e;
        }
        if (isConnectionFault(dv.getStatusCode())) {
            throw fault("read " + nodeId + ": " + dv.getStatusCode(), null);
        }
        Object v = dv.getValue() != null ? dv.getValue().getValue() : null;
        boolean good = dv.getStatusCode() != null && dv.getStatusCode().isGood();
        return new ReadBack(v != null ? v.toString() : null, good);
    }

    @Override
    public double readDouble(String nodeId) throws Exception {
        // Reuse the existing stringified read and parse — fail-closed on bad/uncertain quality or a
        // null/non-numeric value. ② trusts this live antecedent read as authoritative, so a stale value
        // carried by a bad StatusCode must be rejected (mirrors write's read-back good() guard), not trusted.
        // A PlantUnreachableException from read() propagates: not being able to see the node is a
        // different event from the node answering badly, and only the latter is a conformance verdict.
        ReadBack rb = read(nodeId);
        if (!rb.good()) {
            throw new UaException(StatusCode.BAD, "readDouble from " + nodeId + " returned bad status");
        }
        if (rb.value() == null) {
            throw new UaException(StatusCode.BAD, "readDouble from " + nodeId + " returned null value");
        }
        try {
            return Double.parseDouble(rb.value().trim());
        } catch (NumberFormatException e) {
            throw new UaException(StatusCode.BAD, "readDouble from " + nodeId + " non-numeric: " + rb.value());
        }
    }

    @Override
    public Result write(String nodeId, double value) throws Exception {
        ensureConnected();
        StatusCode sc;
        try {
            sc = client.writeValues(
                    List.of(NodeId.parse(nodeId)),
                    List.of(new DataValue(new Variant(value)))).get(0);
        } catch (Exception e) {
            if (isUnreachable(e)) {
                throw fault("write " + nodeId + ": " + e.getMessage(), e);
            }
            throw e;
        }
        if (isConnectionFault(sc)) {
            throw fault("write " + nodeId + ": " + sc, null);
        }
        if (!sc.isGood()) {
            return new Result(false, "write to " + nodeId + " failed: " + sc);
        }
        List<ObservedValue> observed = observe(List.of(nodeId));
        ObservedValue rb = observed.get(0);
        if (!new StatusCode(rb.statusCode()).isGood()) {
            return new Result(false, "read-back from " + nodeId + " returned bad status", observed);
        }
        boolean match = numericallyEqual(value, rb.value());
        return new Result(match, match
                ? "written+confirmed " + value + " to " + nodeId + " (read-back: " + rb.value() + ")"
                : "read-back mismatch on " + nodeId + ": wrote " + value + ", got " + rb.value(), observed);
    }

    @Override
    public Result call(String triggerNodeId, String doneNodeId, long timeoutMs) throws Exception {
        ensureConnected();
        // Capture the baseline FIRST: a rising-edge confirm requires observing a false→true transition,
        // not merely "done is true now". A stale done=true (un-reset prior run) must NOT count.
        ReadBack baseline = read(doneNodeId);
        if (isTrue(baseline.value())) {
            return new Result(false,
                    "doneNode " + doneNodeId + " already true before call - reset required (no rising edge)");
        }

        StatusCode trigger;
        try {
            trigger = client.writeValues(
                    List.of(NodeId.parse(triggerNodeId)),
                    List.of(new DataValue(new Variant(Boolean.TRUE)))).get(0);
        } catch (Exception e) {
            if (isUnreachable(e)) {
                throw fault("trigger write " + triggerNodeId + ": " + e.getMessage(), e);
            }
            throw e;
        }
        if (isConnectionFault(trigger)) {
            throw fault("trigger write " + triggerNodeId + ": " + trigger, null);
        }
        if (!trigger.isGood()) {
            return new Result(false, "trigger write to " + triggerNodeId + " failed: " + trigger);
        }

        // Poll for the rising edge; swallow transient read errors — the deadline governs give-up.
        // A PlantUnreachableException is NOT swallowed here: it is not a UaException, so it
        // propagates out of this method. A closed session is not a transient read, and burning the
        // full timeout against a server that is gone would report a timeout instead of an outage.
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try {
                if (isTrue(read(doneNodeId).value())) {
                    // Complete the handshake: release our own trigger output so the equipment rearms
                    // `done` for the next activate. Best-effort — the activation is already confirmed;
                    // a failed de-assert only annotates detail and is surfaced by the next call's
                    // baseline guard. We write only the trigger (our output), never the equipment's
                    // done bit (often read-only): apply the command value, then release the trigger.
                    String note;
                    try {
                        StatusCode dc = client.writeValues(
                                List.of(NodeId.parse(triggerNodeId)),
                                List.of(new DataValue(new Variant(Boolean.FALSE)))).get(0);
                        note = dc.isGood() ? "" : " (warning: trigger de-assert not confirmed: " + dc + ")";
                    } catch (Exception e) {
                        // Catch broadly: a de-assert must NEVER fail an already-confirmed activation,
                        // including on an unchecked throwable or a lost session.
                        note = " (warning: trigger de-assert failed: " + e.getMessage() + ")";
                    }
                    return new Result(true, "rising-edge confirmed on " + doneNodeId + note,
                            observeAfter(triggerNodeId, doneNodeId));
                }
            } catch (UaException transientRead) {
                // keep polling until deadline
            }
            try {
                Thread.sleep(100);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return new Result(false, "timeout (" + timeoutMs + "ms) waiting for rising edge on " + doneNodeId,
                observeAfter(triggerNodeId, doneNodeId));
    }

    /** The trigger and the done node after a call. The call is already decided, so a failed read leaves the record empty. */
    private List<ObservedValue> observeAfter(String triggerNodeId, String doneNodeId) {
        try {
            return observe(List.of(triggerNodeId, doneNodeId));
        } catch (Exception e) {
            return List.of();
        }
    }

    @Override
    public List<ObservedValue> observe(List<String> nodeIds) throws Exception {
        List<DataValue> values = readTogether(nodeIds);
        String readAt = java.time.Instant.now().toString();
        List<ObservedValue> observed = new java.util.ArrayList<>();
        for (int i = 0; i < nodeIds.size(); i++) {
            DataValue dv = values.get(i);
            Object v = dv.getValue() == null ? null : dv.getValue().getValue();
            observed.add(new ObservedValue(byNamespaceUri(nodeIds.get(i)), text(v), typeOf(v),
                    dv.getStatusCode() == null ? StatusCode.GOOD.getValue() : dv.getStatusCode().getValue(),
                    instant(dv.getSourceTime()), instant(dv.getServerTime()), readAt));
        }
        return observed;
    }

    /** {@code nsu=<uri>;<identifier>}: the form a mapping release names a node in. */
    private String byNamespaceUri(String id) throws UaException {
        NodeId node = node(id);
        String uri = client.getNamespaceTable().get(node.getNamespaceIndex());
        String text = node.toParseableString();
        return uri == null ? id : "nsu=" + uri + ";" + (text.startsWith("ns=") ? text.substring(text.indexOf(';') + 1) : text);
    }

    private static String text(Object v) {
        if (v == null) {
            return null;
        }
        if (v instanceof LocalizedText l) {
            return l.getText();
        }
        return v instanceof Object[] a ? java.util.Arrays.deepToString(a) : v.toString();
    }

    private static String typeOf(Object v) {
        Class<?> c = v == null ? null : v.getClass();
        while (c != null && c.isArray()) {
            c = c.getComponentType();
        }
        OpcUaDataType type = c == null ? null : OpcUaDataType.fromBackingClass(c);
        return type == null ? null : type.name();
    }

    private static String instant(org.eclipse.milo.opcua.stack.core.types.builtin.DateTime t) {
        return t == null || t.isNull() ? null : t.getJavaInstant().toString();
    }

    /**
     * A node id in either form: {@code ns=<index>;...} or {@code nsu=<uri>;...}. The governed write
     * path names nodes by namespace URI, because an index is the server's to assign.
     */
    private NodeId node(String id) throws UaException {
        return node(client, id);
    }

    private static NodeId node(OpcUaClient client, String id) throws UaException {
        if (!id.startsWith("nsu=")) {
            return NodeId.parse(id);
        }
        return ExpandedNodeId.parse(id).toNodeId(client.getNamespaceTable())
                .orElseThrow(() -> new UaException(StatusCodes.Bad_NodeIdUnknown, "namespace not on server: " + id));
    }

    @Override
    public Sample sample(String nodeId) throws Exception {
        ensureConnected();
        DataValue dv;
        try {
            dv = client.readValue(0.0, TimestampsToReturn.Both, node(nodeId));
        } catch (Exception e) {
            if (isUnreachable(e)) {
                throw fault("read " + nodeId + ": " + e.getMessage(), e);
            }
            throw e;
        }
        if (isConnectionFault(dv.getStatusCode())) {
            throw fault("read " + nodeId + ": " + dv.getStatusCode(), null);
        }
        return sample(dv);
    }

    private static Sample sample(DataValue dv) {
        boolean good = dv.getStatusCode() != null && dv.getStatusCode().isGood();
        java.time.Instant source = dv.getSourceTime() == null || dv.getSourceTime().isNull()
                ? null : dv.getSourceTime().getJavaInstant();
        return new Sample(dv.getValue() != null ? dv.getValue().getValue() : null, good, source);
    }

    @Override
    public List<Sample> samples(List<String> nodeIds) throws Exception {
        return readTogether(nodeIds).stream().map(OpcUaApplier::sample).toList();
    }

    /** One Read of several nodes, in order. */
    private List<DataValue> readTogether(List<String> nodeIds) throws Exception {
        ensureConnected();
        List<DataValue> values;
        try {
            List<NodeId> nodes = new java.util.ArrayList<>();
            for (String id : nodeIds) {
                nodes.add(node(id));
            }
            values = client.readValues(0.0, TimestampsToReturn.Both, nodes);
        } catch (Exception e) {
            if (isUnreachable(e)) {
                throw fault("read " + nodeIds + ": " + e.getMessage(), e);
            }
            throw e;
        }
        for (DataValue dv : values) {
            if (isConnectionFault(dv.getStatusCode())) {
                throw fault("read " + nodeIds + ": " + dv.getStatusCode(), null);
            }
        }
        return values;
    }

    @Override
    public MethodResult method(String objectNodeId, String methodNodeId, double input, Function<Peer, String> endpoint)
            throws Exception {
        CallMethodResult r = call(objectNodeId, methodNodeId, c -> new Variant[] {new Variant(input)}, endpoint);
        Variant[] out = r.getOutputArguments();
        String output = out != null && out.length > 0 && out[0].getValue() != null ? out[0].getValue().toString() : null;
        boolean ok = good(r);
        return new MethodResult(ok, output, ok
                ? "called " + methodNodeId + "(" + input + ") -> " + output
                : failed(methodNodeId, r));
    }

    @Override
    public MethodResult selectJoiningProcess(String objectNodeId, String methodNodeId, String joiningProcessId,
            Function<Peer, String> endpoint) throws Exception {
        CallMethodResult r = call(objectNodeId, methodNodeId,
                c -> new Variant[] {new Variant(""), JoiningProcess.identification(c, joiningProcessId)}, endpoint);
        Variant[] out = r.getOutputArguments();
        Object status = out != null && out.length > 0 ? out[0].getValue() : null;
        if (!good(r)) {
            return new MethodResult(false, null, failed(methodNodeId, r));
        }
        Object message = out != null && out.length > 1 && out[1].getValue() instanceof LocalizedText l ? l.getText() : null;
        boolean ok = status instanceof Long s && s == 0;
        return new MethodResult(ok, String.valueOf(status), (ok ? "called " : "refused by the equipment: ")
                + methodNodeId + "(" + joiningProcessId + ") -> status " + status + (message == null ? "" : " " + message));
    }

    private static boolean good(CallMethodResult r) {
        StatusCode[] args = r.getInputArgumentResults();
        return r.getStatusCode().isGood() && (args == null || java.util.Arrays.stream(args).allMatch(StatusCode::isGood));
    }

    private static String failed(String methodNodeId, CallMethodResult r) {
        StatusCode[] args = r.getInputArgumentResults();
        return "call " + methodNodeId + " failed: " + r.getStatusCode()
                + (args == null ? "" : " inputs=" + java.util.Arrays.toString(args));
    }

    /** Builds a call's arguments with the client that makes it: a structure is encoded from that server's own definition. */
    private interface Arguments {
        Variant[] of(OpcUaClient client) throws Exception;
    }

    private CallMethodResult call(String objectNodeId, String methodNodeId, Arguments arguments, Function<Peer, String> endpoint)
            throws Exception {
        ensureConnected();
        // One client for the comparison and the call: a reconnect replaces the field, never this local.
        OpcUaClient c = client;
        String refused = endpoint.apply(peer(c));
        if (refused != null) {
            throw new EndpointRefused(refused);
        }
        CallMethodResult r;
        try {
            r = c.call(List.of(new CallMethodRequest(node(c, objectNodeId), node(c, methodNodeId),
                    arguments.of(c)))).getResults()[0];
        } catch (Exception e) {
            if (isUnreachable(e)) {
                throw fault("call " + methodNodeId + ": " + e.getMessage(), e);
            }
            throw e;
        }
        if (isConnectionFault(r.getStatusCode())) {
            throw fault("call " + methodNodeId + ": " + r.getStatusCode(), null);
        }
        return r;
    }

    @Override
    public Peer peer() throws Exception {
        ensureConnected();
        return peer(client);
    }

    /** The session's server certificate and the endpoint description the client created that session on. */
    private Peer peer(OpcUaClient c) throws Exception {
        ByteString cert;
        try {
            cert = c.getSession().getServerCertificate();
        } catch (Exception e) {
            if (isUnreachable(e)) {
                throw fault("session: " + e.getMessage(), e);
            }
            throw e;
        }
        EndpointDescription e = c.getConfig().getEndpoint();
        return new Peer(cert == null || cert.isNull() ? null : cert.bytesOrEmpty(),
                e == null || e.getServer() == null ? null : e.getServer().getApplicationUri());
    }

    public void close() {
        retries.shutdownNow();
        OpcUaClient c = client;
        if (c != null) {
            try {
                c.disconnect();
            } catch (Exception ignore) {
                // best-effort
            }
        }
        connected = false;
    }

    private static boolean isTrue(String v) {
        return v != null && v.equalsIgnoreCase("true");
    }

    /** Numeric equality tolerant of "1500" vs "1500.0"; falls back to false if read-back is non-numeric. */
    private static boolean numericallyEqual(double written, String readBack) {
        if (readBack == null) {
            return false;
        }
        try {
            return Math.abs(written - Double.parseDouble(readBack)) < 1e-9;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
