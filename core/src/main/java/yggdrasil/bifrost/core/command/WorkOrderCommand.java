package yggdrasil.bifrost.core.command;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import yggdrasil.bifrost.core.acl.Target;
import yggdrasil.bifrost.core.activation.*;
import yggdrasil.bifrost.core.identity.*;
import yggdrasil.bifrost.core.mapping.MappingRegistry;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import static yggdrasil.bifrost.core.command.CommandProposal.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** A command that may be made only for a work order: command-proposal/v3, an in-toto Statement in a DSSE envelope signed
 *  by the proposer and co-signed by the execution system that issued the work permit it carries. The permit is that
 *  system's own CloudEvent, byte for byte; whether one is needed, who may issue it, how long the command may stay valid
 *  and which nodes say what stands at the equipment come from the released command binding (mapping contract 2.31.0 or 2.32.0),
 *  never from the statement. The one Method form is OPC 40450-1 SelectJoiningProcess, named by a JoiningProcessId.
 *  Refusals are IllegalArgumentExceptions whose message is the reason code. */
public final class WorkOrderCommand {
    public static final String PREDICATE = "https://github.com/yggdrasil-iiot/bifrost/attestation/command-proposal/v3";
    /** The command-binding version whose Method needs a work order. */
    static final Set<String> LINK_VERSIONS = Set.of("2.31.0", "2.32.0");
    /** The activation-policy target of an ATTEST_WORK_ORDER grant; its kind is the issuer, its ref the stream. */
    public static final String GRANT_TARGET = "work-order";
    public static final String PERMIT_MEDIA_TYPE = "application/cloudevents+json", PERMIT_SCHEMA = "urn:bifrost:schema:work-permit:1.0.0";
    private static final Set<String> FIELDS = Set.of("cmdId", "streamId", "target", "method", "visitId", "validity", "proposedBy", "approvedBy", "evidence");
    private static final Set<String> PERMIT_FIELDS = Set.of("orderId", "unitId", "equipment", "joiningProcessId", "arrivalEventId");

    private WorkOrderCommand() {}

    /** The checked predicate. {@code visitId} is what the proposer read from the controller; {@code evidence} is null when
     *  the statement carries none. */
    public record Command(byte[] payload, JsonNode statement, String cmdId, String streamId, Target target, String objectNodeId,
                          String methodNodeId, String joiningProcessId, String visitId, Instant notBefore, Instant notAfter,
                          String proposedBy, String approvedBy, byte[] evidence) {}

    /** What the execution system says it ordered: this unit, on this equipment, with this joining process. */
    public record Permit(String eventId, String source, String orderId, String unitId, String equipment, String joiningProcessId,
                         String arrivalEventId) {}

    /** The three live values that say which unit stands at the equipment, in which visit, and whether it still does. */
    public record Visit(CommandLink.Source unit, CommandLink.Source visit, CommandLink.Source present) {}

    /** The released link that needs the work order. {@code effects} are the nodes its Method changes, empty for a 2.31.0 link,
     *  which does not say. */
    public record Link(String id, String version, String group, String edge, String device, String objectNodeId, String methodNodeId,
                       String issuer, long maxValiditySeconds, Visit visit, List<CommandLink.Source> effects,
                       CommandLink.Endpoint endpoint) {}

    public record Admitted(Command command, JsonNode head, Link link, Permit permit) {}

    /** Whether a payload claims to be this statement; anything else is left to CommandProposal. */
    public static boolean is(byte[] payload) {
        try {return text(JSON.readTree(payload), "predicateType").equals(PREDICATE);} catch (Exception e) {return false;}
    }

    /** The signed proposal and what it names. */
    public record Proposed(ObjectNode envelope, Command command) {}

    /** A proposal by the line's controller for one released Method. The target and the Object come from the release's own
     *  link, so the proposer names only the Method, the joining process and the visit it read. {@code permit} is the work
     *  permit byte for byte, or null for a command without a work order; that one is refused at the edge, not here. */
    public static Proposed propose(Path registry, String stream, String methodNodeId, String joiningProcessId, String visitId, byte[] permit,
                                   String proposer, Path proposerKey, String approvedBy, Duration validity, Clock clock) throws Exception {
        JsonNode head = new MappingRegistry(registry, clock, () -> {}).verifyHead(stream).path("head");
        Link link = find(CommandLink.Release.of(registry, head), methodNodeId);
        ObjectNode s = object().put("_type", STATEMENT);
        ArrayNode subject = s.putArray("subject");
        subject(subject, "heads/" + stream + ".json", sha(registry.resolve("mappings/heads/" + stream + ".json")));
        subject(subject, "releases/" + text(head, "id") + "/" + text(head, "version") + "/release.json", text(head, "sha256"));
        if (permit != null) subject(subject, "evidence", sha(permit));
        ObjectNode p = s.put("predicateType", PREDICATE).putObject("predicate");
        p.put("cmdId", java.util.UUID.randomUUID().toString()).put("streamId", stream);
        p.putObject("target").put("group", link.group()).put("edge", link.edge()).put("device", link.device());
        p.putObject("method").put("objectNodeId", link.objectNodeId()).put("methodNodeId", link.methodNodeId()).put("joiningProcessId", joiningProcessId);
        Instant from = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        p.put("visitId", visitId).putObject("validity").put("notBefore", from.toString()).put("notAfter", from.plus(validity).toString());
        p.put("proposedBy", proposer).put("approvedBy", approvedBy);
        if (permit == null) p.putNull("evidence");
        else p.putObject("evidence").put("mediaType", PERMIT_MEDIA_TYPE).put("base64", Base64.getEncoder().encodeToString(permit));
        byte[] payload = JSON.writeValueAsBytes(s);
        Command command = parse(payload);
        KeyFileSigner signer = KeyFileSigner.create(proposer, proposerKey, AuthorizedKeys.load(registry), clock);
        require(signer.preflight().isEmpty(), "command.signature");
        return new Proposed(Dsse.envelope(Dsse.IN_TOTO, payload, List.of(new Dsse.Signature(proposer, signer.signRaw(Dsse.pae(Dsse.IN_TOTO, payload))))), command);
    }

    private static void subject(ArrayNode to, String name, String sha256) {
        to.addObject().put("name", name).putObject("digest").put("sha256", sha256);
    }

    /** The statement's shape, with no registry and no clock. */
    public static Command parse(byte[] payload) {
        JsonNode s;
        try {s = JSON.readTree(payload);} catch (Exception e) {throw new IllegalArgumentException("command.malformed");}
        require(s != null && s.isObject() && s.size() == 4 && text(s, "_type").equals(STATEMENT) && text(s, "predicateType").equals(PREDICATE), "command.malformed");
        JsonNode p = s.path("predicate"), t = p.path("target"), m = p.path("method"), w = p.path("validity"), ev = p.path("evidence");
        require(names(p).equals(FIELDS) && text(p, "cmdId").matches(UUID) && text(p, "streamId").matches("[a-zA-Z0-9._-]+")
            && nonEmpty(p, "visitId") && nonEmpty(p, "proposedBy") && nonEmpty(p, "approvedBy"), "command.malformed");
        require(t.isObject() && t.size() == 3 && nonEmpty(t, "group") && nonEmpty(t, "edge") && nonEmpty(t, "device"), "command.malformed");
        require(m.isObject() && m.size() == 3 && text(m, "objectNodeId").matches(NODE_ID) && text(m, "methodNodeId").matches(NODE_ID)
            && nonEmpty(m, "joiningProcessId"), "command.malformed");
        require(!text(p, "proposedBy").equals(text(p, "approvedBy")), "identity.four-eyes.same-key");
        require(w.isObject() && w.size() == 2 && text(w, "notBefore").matches(INSTANT) && text(w, "notAfter").matches(INSTANT), "command.malformed");
        Instant notBefore = instant(w, "notBefore"), notAfter = instant(w, "notAfter");
        require(notBefore.isBefore(notAfter), "command.window");
        byte[] evidence = null;
        if (!ev.isNull()) {
            require(ev.isObject() && ev.size() == 2 && nonEmpty(ev, "mediaType") && ev.path("base64").isTextual(), "command.malformed");
            try {evidence = Base64.getDecoder().decode(text(ev, "base64"));} catch (IllegalArgumentException e) {throw new IllegalArgumentException("command.malformed");}
        }
        // Without evidence there is nothing to pin: the subjects are the head and the release alone.
        JsonNode subject = s.path("subject");
        require(subject.isArray() && subject.size() == (evidence == null ? 2 : 3), "command.malformed");
        String[] expected = {"heads/" + text(p, "streamId") + ".json", null, "evidence"};
        for (int i = 0; i < subject.size(); i++) {
            JsonNode x = subject.get(i);
            require(x.isObject() && x.size() == 2 && x.path("digest").size() == 1 && text(x.path("digest"), "sha256").matches("[0-9a-f]{64}")
                && (expected[i] == null ? text(x, "name").matches("releases/[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+/release\\.json") : text(x, "name").equals(expected[i])), "command.malformed");
        }
        if (evidence != null) {
            String digest;
            try {digest = sha(evidence);} catch (Exception e) {throw new IllegalStateException(e);}
            require(digest.equals(text(subject.get(2).path("digest"), "sha256")), "command.evidence.digest");
        }
        return new Command(payload, s, text(p, "cmdId"), text(p, "streamId"), new Target(text(t, "group"), text(t, "edge"), text(t, "device")),
            text(m, "objectNodeId"), text(m, "methodNodeId"), text(m, "joiningProcessId"), text(p, "visitId"), notBefore, notAfter,
            text(p, "proposedBy"), text(p, "approvedBy"), evidence);
    }

    /** The edge's admission, in order: the proposer's signature; the head and release this registry serves; the released
     *  link; a work permit; the permit against the command; the co-signature; the co-signer's right to speak for the issuer
     *  the link names; the validity window. A missing or different permit is named before a missing co-signature: the
     *  execution system does not co-sign a command its own work order contradicts, so the work order is the reason to
     *  give. What stands at the equipment now is the edge's to read. */
    public static Admitted admit(Path registry, JsonNode envelope, Clock clock) throws Exception {
        require(envelope != null && envelope.isObject() && envelope.path("signatures").isArray(), "command.signature");
        byte[] payload;
        try {payload = Base64.getDecoder().decode(text(envelope, "payload"));} catch (IllegalArgumentException e) {throw new IllegalArgumentException("command.malformed");}
        Command c = parse(payload);
        AuthorizedKeys keys = AuthorizedKeys.load(registry);
        verify(envelope, keys, List.of(c.proposedBy()));
        JsonNode head = CommandProposal.head(registry, c.streamId(), c.statement().path("subject"), clock);
        Link link = resolve(CommandLink.Release.of(registry, head), c);
        Permit permit = permit(c);
        if (!permit.equipment().equals(c.target().device())) throw new CommandLink.Refusal("command.workorder.mismatch", "equipment " + permit.equipment());
        if (!permit.joiningProcessId().equals(c.joiningProcessId()))
            throw new CommandLink.Refusal("command.workorder.mismatch", "joiningProcessId " + permit.joiningProcessId());
        require(envelope.path("signatures").size() == 2, "command.signature");
        verify(envelope, keys, List.of(c.proposedBy(), c.approvedBy()));
        if (!permit.source().equals(link.issuer())) throw new CommandLink.Refusal("command.workorder.issuer", "source " + permit.source());
        if (!mayAttest(ActivationPolicyStore.load(registry), c.approvedBy(), link.issuer(), c.streamId()))
            throw new CommandLink.Refusal("command.workorder.issuer", "approvedBy " + c.approvedBy());
        Instant now = clock.instant();
        if (Duration.between(c.notBefore(), c.notAfter()).compareTo(Duration.ofSeconds(link.maxValiditySeconds())) > 0)
            throw new CommandLink.Refusal("command.window", "longer than " + link.maxValiditySeconds() + "s");
        require(!now.isBefore(c.notBefore()) && now.isBefore(c.notAfter()), "command.window");
        return new Admitted(c, head, link, permit);
    }

    /** Whether a principal may co-sign work permits of this issuer for this stream. */
    public static boolean mayAttest(ActivationPolicy policy, String principal, String issuer, String stream) {
        return new ActivationAuthorizer().authorize(policy, principal, ActivationAction.ATTEST_WORK_ORDER, GRANT_TARGET, issuer, stream).allowed();
    }

    /** The evidence as a work permit. None, or evidence of any other form, is command.workorder.required. */
    private static Permit permit(Command c) {
        if (c.evidence() == null) throw new CommandLink.Refusal("command.workorder.required", "evidence");
        JsonNode e, d;
        try {e = JSON.readTree(c.evidence());} catch (Exception x) {throw new CommandLink.Refusal("command.workorder.required", "evidence");}
        if (e == null || !text(c.statement().path("predicate").path("evidence"), "mediaType").equals(PERMIT_MEDIA_TYPE)
            || !text(e, "specversion").equals("1.0") || !nonEmpty(e, "id") || !nonEmpty(e, "source") || !nonEmpty(e, "type")
            || !text(e, "dataschema").equals(PERMIT_SCHEMA) || !names(d = e.path("data")).equals(PERMIT_FIELDS)
            || !PERMIT_FIELDS.stream().allMatch(f -> nonEmpty(e.path("data"), f))) throw new CommandLink.Refusal("command.workorder.required", "evidence");
        return new Permit(text(e, "id"), text(e, "source"), text(d, "orderId"), text(d, "unitId"), text(d, "equipment"), text(d, "joiningProcessId"), text(d, "arrivalEventId"));
    }

    /** The release's one work-order link for the Method, and the command naming what that link names. */
    static Link resolve(CommandLink.Release r, Command c) throws Exception {
        Link l = find(r, c.methodNodeId());
        mismatch(c.target().device().equals(l.device()), "device");
        mismatch(c.target().group().equals(l.group()) && c.target().edge().equals(l.edge()), "command");
        mismatch(c.objectNodeId().equals(l.objectNodeId()), "method.objectNodeId");
        return l;
    }

    private static Link find(CommandLink.Release r, String methodNodeId) throws Exception {
        List<Link> hits = links(r, methodNodeId);
        if (hits.isEmpty()) throw new CommandLink.Refusal("command.link.missing", "methodNodeId");
        return hits.get(0);
    }

    /** Every work-order link of the release, resolved as a command would resolve it. */
    static List<Link> links(CommandLink.Release r) throws Exception {return links(r, null);}

    private static List<Link> links(CommandLink.Release r, String only) throws Exception {
        Map<String, JsonNode> evidence = new HashMap<>(), hierarchies = new HashMap<>();
        Map<String, String> sets = new HashMap<>();
        List<JsonNode> hits = new ArrayList<>();
        JsonNode listing = r.json("payload/proposal.json", "command.link.missing", "release");
        for (JsonNode e : listing.path("files")) {
            String key = text(e, "id") + "@" + text(e, "version"), path = "payload/" + text(e, "path");
            switch (text(e, "kind")) {
                case "evidence-artifact" -> evidence.put(key, r.json(path, "command.link.mismatch", "release-file"));
                case "equipment-hierarchy" -> hierarchies.put(key, r.json(path, "command.link.mismatch", "release-file"));
                case "mapping-set" -> sets.put(key, path);
                case CommandLink.KIND -> {
                    JsonNode l = r.json(path, "command.link.mismatch", "release-file");
                    if (LINK_VERSIONS.contains(text(l, "schemaVersion")) && (only == null || text(l.path("method"), "methodNodeId").equals(only))) hits.add(l);
                }
                default -> {}
            }
        }
        List<Link> links = new ArrayList<>();
        if (only != null && hits.size() > 1) throw new CommandLink.Refusal("command.link.ambiguous", "methodNodeId");
        for (JsonNode l : hits) links.add(link(r, listing, l, evidence, hierarchies, sets));
        return links;
    }

    private static Link link(CommandLink.Release r, JsonNode listing, JsonNode l, Map<String, JsonNode> evidence, Map<String, JsonNode> hierarchies,
                             Map<String, String> sets) throws Exception {
        JsonNode v = l.path("visit"), eq = l.path("equipmentRef"), set = v.path("mappingSetRef");
        String device = device(hierarchies.get(text(eq, "id") + "@" + text(eq, "version")), text(eq, "equipmentInstanceId"));
        String mappings = sets.get(text(set, "id") + "@" + text(set, "version"));
        mismatch(mappings != null, "visit.mappingSetRef");
        CommandLink.Source[] nodes = new CommandLink.Source[3];
        String[] ids = {"unitMappingId", "visitMappingId", "presentMappingId"};
        for (int i = 0; i < 3; i++) nodes[i] = r.source(listing, mappings, text(v, ids[i]), "command.link.mismatch");
        List<CommandLink.Source> effects = new ArrayList<>();
        if (l.has("effects")) {
            JsonNode ref = l.path("effects").path("mappingSetRef");
            String changed = sets.get(text(ref, "id") + "@" + text(ref, "version"));
            mismatch(changed != null, "effects.mappingSetRef");
            for (JsonNode id : l.path("effects").path("mappingIds")) effects.add(r.source(listing, changed, id.asText(), "command.link.mismatch"));
        }
        return new Link(text(l, "id"), text(l, "version"), text(l.path("command"), "group"), text(l.path("command"), "edge"), device,
            text(l.path("method"), "objectNodeId"), text(l.path("method"), "methodNodeId"),
            text(l.path("workOrder"), "issuer"), l.path("maxValiditySeconds").asLong(), new Visit(nodes[0], nodes[1], nodes[2]), List.copyOf(effects),
            CommandLink.endpoint(r, l.path("endpointRef"), evidence));
    }

    /** The equipment's path from the root of the released hierarchy, which is the device its data edge publishes. */
    private static String device(JsonNode hierarchy, String id) {
        Map<String, JsonNode> nodes = new HashMap<>();
        if (hierarchy != null) for (JsonNode n : hierarchy.path("nodes")) nodes.put(text(n, "equipmentInstanceId"), n);
        Deque<String> path = new ArrayDeque<>();
        for (JsonNode n = nodes.get(id); n != null && path.size() <= nodes.size(); n = nodes.get(text(n, "parentEquipmentInstanceId"))) path.addFirst(text(n, "equipmentInstanceId"));
        return String.join(":", path);
    }

    private static void verify(JsonNode envelope, AuthorizedKeys keys, List<String> principals) {
        try {Dsse.verify(envelope, Dsse.IN_TOTO, keys, principals);}
        catch (IdentityException e) {throw new IllegalArgumentException(e.rule().equals("identity.four-eyes.same-key") ? e.rule() : "command.signature");}
    }

    private static Set<String> names(JsonNode n) {Set<String> s = new HashSet<>(); n.fieldNames().forEachRemaining(s::add); return s;}
    private static void mismatch(boolean ok, String detail) {if (!ok) throw new CommandLink.Refusal("command.link.mismatch", detail);}
}
