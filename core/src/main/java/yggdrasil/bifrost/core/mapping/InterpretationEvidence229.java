package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** P4-F D2a and D2b: receiving Tyr's proposed wire 2.29.0, an interpretation-evidence manifest that carries one stage C
 *  candidate (an editor 2.16.0 conversion plan) for one endpoint. The first half checks capability, integrity and the
 *  references between the carried documents, and recomputes the plan's workspace SHA-256 from the manifest's plan inputs.
 *  The second half judges the content from the carried documents: the closure against the snapshot, the run records, the
 *  plan axes, the four separate statuses, and the generation contract against the wire mapping. The virtual cases are
 *  not run again. Rules: test resources mapping-fixtures/interpretation-d2a/RULES.md.
 *
 *  <p>Bifrost reads the carried files itself and shares no code with Tyr; the schemas are bundled data copies and the
 *  canonical JSON is its own restricted implementation. Only synthetic profiles are received: a PASS is never product
 *  support. The first violation refuses with one code. */
final class InterpretationEvidence229 {
    static final String PROPOSAL_VERSION = "2.29.0";
    static final String MIMIR = "1.1.0";
    static final Set<String> MANIFEST_FIELDS = Set.of("kind", "schemaVersion", "id", "version", "mimir", "inputManifest", "endpoint", "closure",
        "captureScope", "exclusions", "scope", "editor", "planInputs", "planBasis", "status", "equivalence", "unconfirmed", "targets", "adoption");
    /** Supported subjects: generation-contract version to the assembly shape and the virtual-run version it is run with. */
    static final Map<String, List<String>> SUBJECTS = Map.of("2.3.0", List.of("mapping", "2.10.0"), "2.11.0", List.of("source", "2.13.0"));
    /** Role to {document kind, media type}. */
    static final Map<String, List<String>> ROLES = Map.of(
        "snapshot", List.of("interpretation-snapshot", "application/vnd.yggdrasil.mimir.interpretation-snapshot+json"),
        "bundle", List.of("source-bundle", "application/vnd.yggdrasil.mimir.source-bundle+json"),
        "profile", List.of("interpretation-profile", "application/vnd.yggdrasil.mimir.interpretation-profile+json"),
        "semanticContext", List.of("semantic-context", "application/vnd.yggdrasil.tyr.semantic-context+json"),
        "decision", List.of("review-decision", "application/vnd.yggdrasil.tyr.review-decision+json"),
        "generationContract", List.of("generation-contract", "application/vnd.yggdrasil.tyr.generation-contract+json"),
        "virtualRun", List.of("virtual-run", "application/vnd.yggdrasil.tyr.virtual-run+json"),
        "conversionPlan", List.of("conversion-plan", "application/vnd.yggdrasil.tyr.conversion-plan+json"));
    static final Set<String> MIMIR_ROLES = Set.of("snapshot", "bundle", "profile");
    static final Set<String> NOT_WIRE = Set.of("evidence-artifact", InterpretationEvidence.KIND);

    private record Carried(String role, JsonNode pin, JsonNode artifact, Object tree, JsonNode json) {}

    private final JsonNode proposal, submission, m;
    private final Collection<JsonNode> docs;
    private final InterpretationEvidence.Bytes bytes;
    private final List<Carried> carried = new ArrayList<>();
    private Carried snapshot, bundle, profile, semanticContext, generationContract, run, plan;
    private final List<Carried> decisions = new ArrayList<>();
    private String subject;

    private InterpretationEvidence229(JsonNode proposal, JsonNode submission, JsonNode manifest, Collection<JsonNode> docs, InterpretationEvidence.Bytes bytes) {
        this.proposal = proposal; this.submission = submission; this.m = manifest; this.docs = docs; this.bytes = bytes;
    }

    /** Runs the stage for a 2.29.0 proposal; other proposal versions are not this stage's. */
    static void validate(JsonNode proposal, JsonNode submission, Collection<JsonNode> docs, InterpretationEvidence.Bytes bytes) throws Exception {
        if (!text(proposal, "schemaVersion").equals(PROPOSAL_VERSION)) return;
        List<JsonNode> manifests = docs.stream().filter(d -> text(d, "kind").equals(InterpretationEvidence.KIND)).toList();
        require(manifests.size() == 1, "interpretation.manifest-cardinality");
        new InterpretationEvidence229(proposal, submission, manifests.get(0), docs, bytes).run();
    }

    private void run() throws Exception {
        manifest();
        load();
        documents();
        integrity();
        references();
        wireTargets();
        planInputs();
        require(text(m.path("status"), "signedApproval").equals("not-requested") && text(m.path("status"), "runtimeConfirmation").equals("unknown")
            && m.path("inputManifest").path("bytesCarried").isBoolean() && !m.path("inputManifest").path("bytesCarried").asBoolean(), "interpretation.status-claim");
        require(m.path("adoption").path("workspaceSha256").isTextual() && text(m.path("adoption"), "workspaceSha256").equals(text(submission, "workspaceSha256")), "interpretation.workspace");
        closure();
        runRecord();
        planAxes();
        statuses();
        correspondence();
    }

    // ---- section 2: the manifest's own capability -----------------------------------------------------------------

    private void manifest() {
        Set<String> names = new HashSet<>();
        m.fieldNames().forEachRemaining(names::add);
        require(names.equals(MANIFEST_FIELDS), "capability.interpretation-manifest-field");
        require(text(m.path("mimir"), "contractVersion").equals(MIMIR), "capability.interpretation-contract-version");
        require(text(m.path("mimir"), "profileClass").equals("synthetic"), "capability.interpretation-profile-class");
        subject = text(m.path("editor").path("generationContract").path("document"), "contractVersion");
        require(SUBJECTS.containsKey(subject) && SUBJECTS.get(subject).get(0).equals(text(m.path("targets"), "shape")), "capability.interpretation-subject");
        require(text(m.path("scope"), "policy").equals("one-endpoint-closure"), "capability.interpretation-scope");
    }

    // ---- section 3: loading -----------------------------------------------------------------------------------

    private void load() throws Exception {
        JsonNode mi = m.path("mimir"), ed = m.path("editor");
        snapshot = carry("snapshot", mi.path("snapshot"));
        bundle = carry("bundle", mi.path("bundle"));
        profile = carry("profile", mi.path("profile"));
        semanticContext = carry("semanticContext", ed.path("semanticContext"));
        for (JsonNode d : ed.path("decisions")) decisions.add(carry("decision", d));
        generationContract = carry("generationContract", ed.path("generationContract"));
        run = carry("virtualRun", ed.path("virtualRun"));
        plan = carry("conversionPlan", ed.path("conversionPlan"));
    }

    private Carried carry(String role, JsonNode pin) throws Exception {
        String id = text(pin.path("evidence"), "id"), version = text(pin.path("evidence"), "version");
        List<JsonNode> found = docs.stream().filter(d -> text(d, "kind").equals("evidence-artifact") && text(d, "id").equals(id) && text(d, "version").equals(version)).toList();
        require(found.size() == 1, "interpretation.evidence-missing");
        JsonNode artifact = found.get(0);
        Object tree;
        JsonNode json;
        try {
            byte[] raw = bytes.read(text(artifact.path("file"), "path"));
            tree = RestrictedJcs.parse(raw);
            json = JSON.readTree(raw);
        } catch (Exception e) {
            throw new IllegalArgumentException("interpretation.document-invalid");
        }
        require(json != null && json.isObject() && tree instanceof Map, "interpretation.document-invalid");
        Carried c = new Carried(role, pin, artifact, tree, json);
        carried.add(c);
        return c;
    }

    // ---- section 4: capability of the documents ------------------------------------------------------------------

    private void documents() {
        for (Carried c : carried) {
            String expected = switch (c.role) {
                case "snapshot", "bundle", "profile" -> MIMIR;
                case "semanticContext" -> "2.3.0";
                case "decision" -> "2.0.0";
                case "generationContract" -> subject;
                case "virtualRun" -> SUBJECTS.get(subject).get(1);
                default -> "2.16.0";
            };
            require(c.json.path("contractVersion").isTextual() && text(c.json, "contractVersion").equals(expected),
                MIMIR_ROLES.contains(c.role) ? "capability.interpretation-contract-version" : "capability.interpretation-editor-version");
        }
        JsonNode supports = profile.json.path("body").path("supports");
        boolean synthetic = supports.isArray() && !supports.isEmpty();
        for (JsonNode s : supports) {
            JsonNode f = s.path("inputFormats");
            synthetic &= f.isArray() && f.size() == 1 && f.get(0).isTextual() && f.get(0).asText().equals("synthetic");
        }
        require(synthetic, "capability.interpretation-profile");
    }

    // ---- section 5: integrity -----------------------------------------------------------------------------------

    private void integrity() throws Exception {
        Set<String> named = new HashSet<>();
        for (Carried c : carried) require(named.add(text(c.pin.path("evidence"), "id") + "@" + text(c.pin.path("evidence"), "version")), "interpretation.evidence-duplicate");
        for (Carried c : carried) {
            JsonNode file = c.artifact.path("file");
            require(text(c.artifact, "schemaVersion").equals("1.1.0") && text(c.artifact, "id").startsWith("interp-")
                && text(file, "mediaType").equals(ROLES.get(c.role).get(1)), "interpretation.evidence-media-type");
        }
        for (Carried c : carried) {
            String raw = sha(bytes.read(text(c.artifact.path("file"), "path")));
            require(raw.equals(text(c.pin, "sha256")) && raw.equals(text(c.artifact.path("file"), "sha256")), "interpretation.file-digest");
        }
        for (JsonNode d : docs)
            if (text(d, "kind").equals("evidence-artifact") && text(d, "id").startsWith("interp-"))
                require(named.contains(text(d, "id") + "@" + text(d, "version")), "interpretation.evidence-unlisted");
        for (Carried c : carried) {
            JsonNode pin = c.pin.path("document"), cv = pin.path("contractVersion");
            String kind = ROLES.get(c.role).get(0);
            require(text(c.json, "kind").equals(kind) && text(pin, "kind").equals(kind) && text(c.json, "id").equals(text(pin, "id"))
                && text(c.json, "version").equals(text(pin, "version"))
                && (MIMIR_ROLES.contains(c.role) ? cv.isNull() : cv.isTextual() && cv.asText().equals(text(c.json, "contractVersion"))), "interpretation.document-identity");
        }
        for (Carried c : carried)
            require(InterpretationSchemas.valid(c.json, MIMIR_ROLES.contains(c.role) ? "mimir" : "tyr-editor", text(c.json, "contractVersion"), ROLES.get(c.role).get(0)),
                "interpretation.document-schema");
        for (Carried c : carried) {
            String digest;
            try {
                digest = RestrictedJcs.digest(c.tree);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("interpretation.document-invalid");
            }
            require(digest.equals(text(c.json, "digest")) && digest.equals(text(c.pin.path("document"), "digest")), "interpretation.document-digest");
        }
    }

    // ---- section 6: references ------------------------------------------------------------------------------------

    private void references() {
        JsonNode s = snapshot.json.path("body"), g = generationContract.json.path("body"), p = plan.json.path("body");
        require(matches(s.path("bundleRef"), bundle) && matches(s.path("profileRef"), profile), "interpretation.snapshot-ref");
        boolean editor = matches(g.path("snapshotRef"), snapshot) && matches(g.path("bundleRef"), bundle) && matches(g.path("profileRef"), profile)
            && matches(g.path("semanticContextRef"), semanticContext);
        for (Carried d : decisions) editor &= matches(d.json.path("body").path("snapshotRef"), snapshot);
        require(editor, "interpretation.editor-ref");
        List<JsonNode> refs = new ArrayList<>();
        collect(g, refs);
        for (JsonNode r : refs) require(decisions.stream().anyMatch(d -> matches(r, d)), "interpretation.decision-ref");
        require(matches(run.json.path("body").path("contract"), generationContract), "interpretation.run-ref");
        require(matches(p.path("subject"), generationContract) && matches(p.path("run"), run), "interpretation.plan-ref");
        require(p.path("basis").equals(m.path("planBasis")), "interpretation.plan-basis");
        require(p.path("target").equals(m.path("targets")) && g.path("assembly").equals(m.path("targets")), "interpretation.plan-target");
    }

    /** Every object at any depth whose kind is review-decision. */
    private static void collect(JsonNode n, List<JsonNode> out) {
        if (n.isObject() && text(n, "kind").equals("review-decision") && n.path("kind").isTextual()) out.add(n);
        if (n.isContainerNode()) for (JsonNode x : n) collect(x, out);
    }

    /** A reference matches a carried document on kind, id, version and digest, and on contractVersion when it has one. */
    private static boolean matches(JsonNode ref, Carried c) {
        if (!ref.isObject()) return false;
        for (String k : List.of("kind", "id", "version", "digest"))
            if (!ref.path(k).isTextual() || !text(ref, k).equals(text(c.json, k))) return false;
        return !ref.has("contractVersion") || ref.path("contractVersion").isTextual() && text(ref, "contractVersion").equals(text(c.json, "contractVersion"));
    }

    // ---- section 7: wire targets ----------------------------------------------------------------------------------

    private void wireTargets() {
        JsonNode t = m.path("targets");
        List<JsonNode> pins = new ArrayList<>();
        if (text(t, "shape").equals("mapping")) pins.add(t.path("sourceDefinition"));
        else {
            t.path("sources").forEach(pins::add);
            t.path("graphs").forEach(pins::add);
        }
        for (String k : List.of("semanticDefinition", "targetInstance", "mappingSet")) pins.add(t.path(k));
        for (JsonNode pin : pins) {
            JsonNode entry = null;
            for (JsonNode e : proposal.path("files"))
                if (text(e, "kind").equals(text(pin, "kind")) && text(e, "id").equals(text(pin, "id")) && text(e, "version").equals(text(pin, "version"))) entry = e;
            require(entry != null, "interpretation.target-missing");
            require(text(entry, "sha256").equals(text(pin, "sha256")), "interpretation.target-digest");
        }
    }

    // ---- section 8: plan inputs and the workspace ---------------------------------------------------------------------

    private void planInputs() {
        Set<List<String>> keys = new HashSet<>(), rows = new HashSet<>(), expected = new HashSet<>();
        List<List<String>> list = new ArrayList<>();
        boolean ok = m.path("planInputs").isArray();
        for (JsonNode r : m.path("planInputs")) {
            List<String> row = List.of(text(r, "kind"), text(r, "id"), text(r, "version"), text(r, "sha256"));
            ok &= keys.add(row.subList(0, 3)) && rows.add(row);
            list.add(row);
        }
        for (Carried c : carried) if (c != plan) expected.add(List.of(text(c.json, "kind"), text(c.json, "id"), text(c.json, "version"), text(c.json, "digest")));
        for (JsonNode e : proposal.path("files"))
            if (!NOT_WIRE.contains(text(e, "kind"))) expected.add(List.of(text(e, "kind"), text(e, "id"), text(e, "version"), text(e, "sha256")));
        require(ok && rows.equals(expected), "interpretation.plan-inputs");
        list.sort((a, b) -> {
            for (int i = 0; i < 4; i++) {
                int c = a.get(i).compareTo(b.get(i));
                if (c != 0) return c;
            }
            return 0;
        });
        require(RestrictedJcs.sha256(list).equals(text(m.path("planBasis"), "workspace")), "interpretation.plan-workspace");
    }

    // ---- section 11.1: the closure, judged from the snapshot ------------------------------------------------------

    static final Set<String> EVALUATION = Set.of("input", "reference", "inherits", "overrides", "policy", "external");

    private void closure() {
        JsonNode s = snapshot.json.path("body"), g = generationContract.json.path("body"), ep = m.path("endpoint"), cl = m.path("closure");
        String endpoint = text(ep, "nativeNodeId");
        List<JsonNode> nodes = new ArrayList<>();
        for (JsonNode n : s.path("nativeNodes")) if (text(n, "nodeId").equals(endpoint)) nodes.add(n);
        require(ep.equals(g.path("endpoint")) && nodes.size() == 1 && text(nodes.get(0), "namespace").equals(text(ep.path("nodeKey"), "namespace"))
            && text(nodes.get(0), "nativeId").equals(text(ep.path("nodeKey"), "nativeId")), "interpretation.closure-endpoint");
        require(cl.equals(g.path("closure")), "interpretation.closure-mismatch");
        Set<String> inside = new LinkedHashSet<>(List.of(endpoint)), edges = new TreeSet<>();
        Map<String, List<JsonNode>> owned = new HashMap<>();
        for (JsonNode e : s.path("referenceEdges"))
            if (EVALUATION.contains(text(e, "relation"))) owned.computeIfAbsent(text(e.path("owner"), "nodeId"), k -> new ArrayList<>()).add(e);
        Deque<String> todo = new ArrayDeque<>(List.of(endpoint));
        boolean complete = true;
        while (!todo.isEmpty()) {
            for (JsonNode e : owned.getOrDefault(todo.pop(), List.of())) {
                edges.add(text(e, "edgeId"));
                if (!text(e, "resolution").equals("resolved")) {complete = false; continue;}
                if (inside.add(text(e, "targetNodeId"))) todo.push(text(e, "targetNodeId"));
            }
        }
        require(complete, "interpretation.closure-incomplete");
        require(new TreeSet<>(inside).equals(set(cl.path("nodeIds"))) && edges.equals(set(cl.path("edgeIds")))
            && cl.path("nodeIds").size() == inside.size() && cl.path("edgeIds").size() == edges.size(), "interpretation.closure-mismatch");
        Map<String, List<String>> next = new HashMap<>();
        List<JsonNode> closureEdges = new ArrayList<>();
        for (JsonNode e : s.path("referenceEdges"))
            if (edges.contains(text(e, "edgeId"))) {
                closureEdges.add(e);
                next.computeIfAbsent(text(e.path("owner"), "nodeId"), k -> new ArrayList<>()).add(text(e, "targetNodeId"));
            }
        for (String start : inside) {
            Set<String> seen = new HashSet<>();
            Deque<String> walk = new ArrayDeque<>(next.getOrDefault(start, List.of()));
            while (!walk.isEmpty()) {
                String n = walk.pop();
                require(!n.equals(start), "interpretation.closure-cycle");
                if (seen.add(n)) walk.addAll(next.getOrDefault(n, List.of()));
            }
        }
        for (JsonNode n : s.path("nativeNodes"))
            if (inside.contains(text(n, "nodeId"))) require(!n.has("state") || text(n, "state").equals("stateless"), "interpretation.closure-state");
        for (JsonNode e : closureEdges) require(!text(e, "access").equals("write"), "interpretation.closure-write");
        for (JsonNode e : s.path("referenceEdges"))
            if (text(e, "access").equals("write")) require(text(e, "resolution").equals("resolved") && !inside.contains(text(e, "targetNodeId")), "interpretation.inbound-write");
        String capture = text(s.path("coverage"), "capture");
        require(capture.equals(text(m, "captureScope")) && capture.equals(text(g, "captureScope")), "interpretation.capture-mismatch");
        Set<String> contained = new HashSet<>();
        Map<String, List<String>> contains = new HashMap<>();
        for (JsonNode e : s.path("referenceEdges"))
            if (text(e, "relation").equals("contains") && text(e, "resolution").equals("resolved"))
                contains.computeIfAbsent(text(e.path("owner"), "nodeId"), k -> new ArrayList<>()).add(text(e, "targetNodeId"));
        Deque<String> c = new ArrayDeque<>(contains.getOrDefault(endpoint, List.of()));
        while (!c.isEmpty()) {
            String n = c.pop();
            if (!n.equals(endpoint) && contained.add(n)) c.addAll(contains.getOrDefault(n, List.of()));
        }
        Set<List<String>> expected = new HashSet<>();
        for (JsonNode u : s.path("unresolved")) {
            Set<String> near = new HashSet<>();
            u.path("affectedNodeIds").forEach(x -> near.add(x.asText()));
            if (u.path("nodeId").isTextual()) near.add(text(u, "nodeId"));
            boolean touches = near.stream().anyMatch(inside::contains) || u.path("edgeId").isTextual() && edges.contains(text(u, "edgeId"));
            require(!touches, "interpretation.closure-touched");
            expected.add(List.of(text(u, "issueId"), near.stream().anyMatch(contained::contains) ? "contained-by-endpoint" : "outside-closure"));
        }
        require(expected.equals(pairs(m.path("exclusions"))) && expected.equals(pairs(g.path("exclusions"))), "interpretation.exclusions-mismatch");
        String digest = InterpretationEvidence.closureDigest(text(snapshot.json, "digest"), endpoint, new ArrayList<>(inside), new ArrayList<>(edges));
        require(digest.equals(text(cl, "digest")), "interpretation.closure-digest");
    }

    private static Set<String> set(JsonNode list) {
        Set<String> out = new TreeSet<>();
        for (JsonNode x : list) out.add(x.asText());
        return out;
    }

    private static Set<List<String>> pairs(JsonNode list) {
        Set<List<String>> out = new HashSet<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode x : list) {
            if (!ids.add(text(x, "unresolvedId"))) return null;
            out.add(List.of(text(x, "unresolvedId"), text(x, "relation")));
        }
        return out;
    }

    // ---- sections 11.2 to 11.4: run records, plan axes, statuses -----------------------------------------------------

    private void runRecord() {
        JsonNode r = run.json.path("body"), eq = m.path("equivalence"), sum = r.path("summary");
        List<String> ids = new ArrayList<>();
        for (JsonNode c : r.path("cases")) ids.add(text(c, "caseId"));
        List<String> listed = new ArrayList<>();
        eq.path("caseIds").forEach(x -> listed.add(x.asText()));
        int n = ids.size();
        require(text(r, "engine").equals("preview") && text(eq, "engine").equals("preview") && text(r, "status").equals("passed-in-scope")
            && new HashSet<>(ids).size() == n && ids.equals(listed) && sum.path("cases").isInt() && sum.path("cases").asInt() == n
            && sum.path("matched").isInt() && sum.path("matched").asInt() == n && sum.path("mismatched").isInt() && sum.path("mismatched").asInt() == 0
            && r.path("notCovered").equals(eq.path("notCovered")), "interpretation.run-record");
    }

    static final Map<String, String> AXES = Map.of("dependencies", "complete", "structure", "interpreted", "representability", "representable",
        "virtualTest", "passed-in-scope", "meaning", "confirmed", "approval", "not-requested");

    private void planAxes() {
        JsonNode p = plan.json.path("body"), axes = p.path("axes");
        Map<String, String> found = new HashMap<>();
        axes.fields().forEachRemaining(e -> found.put(e.getKey(), text(e.getValue(), "status")));
        require(text(p, "status").equals("candidate") && p.path("blockers").isArray() && p.path("blockers").isEmpty() && found.equals(AXES), "interpretation.plan-axes");
    }

    private void statuses() {
        JsonNode g = generationContract.json.path("body"), st = m.path("status");
        JsonNode ref = g.path("businessFit").path("decisionRef");
        require(text(st, "businessFit").equals(text(g.path("businessFit"), "status"))
            && decisions.stream().anyMatch(d -> matches(ref, d) && text(d.json.path("body"), "decision").equals("confirm")), "interpretation.business-fit");
        require(text(st, "virtualTest").equals(text(run.json.path("body"), "status"))
            && text(st, "virtualTest").equals(text(plan.json.path("body").path("axes").path("virtualTest"), "status")), "interpretation.virtual-test");
        require(text(g, "interpretationLoss").equals("none"), "interpretation.loss");
    }

    // ---- section 11.5: the generation contract against the wire mapping -------------------------------------------

    private JsonNode wire(JsonNode pin) {
        for (JsonNode d : docs) if (text(d, "kind").equals(text(pin, "kind")) && text(d, "id").equals(text(pin, "id")) && text(d, "version").equals(text(pin, "version"))) return d;
        throw new IllegalArgumentException("interpretation.target-missing");
    }

    private static boolean names(JsonNode ref, JsonNode doc) {
        return ref.path("id").isTextual() && text(ref, "id").equals(text(doc, "id")) && ref.path("version").isTextual() && text(ref, "version").equals(text(doc, "version"));
    }

    private void correspondence() throws Exception {
        JsonNode t = m.path("targets"), g = generationContract.json.path("body");
        JsonNode set = wire(t.path("mappingSet")), target = wire(t.path("targetInstance")), sem = wire(t.path("semanticDefinition"));
        require(names(set.path("targetInstanceRef"), target) && names(target.path("semanticDefinitionRef"), sem), "interpretation.target-chain");
        JsonNode pin;
        if (text(t, "shape").equals("mapping")) pin = t.path("sourceDefinition");
        else {
            require(t.path("sources").size() == 1 && t.path("graphs").isEmpty(), "capability.interpretation-subject");
            pin = t.path("sources").get(0);
        }
        JsonNode src = wire(pin);
        List<JsonNode> found = new ArrayList<>();
        for (JsonNode x : set.path("mappings")) if (text(x, "mappingId").equals(text(t, "mappingId"))) found.add(x);
        require(found.size() == 1, "interpretation.mapping-missing");
        JsonNode mapping = found.get(0), ref = mapping.path("valueRef");
        require(ref.size() == 2 && text(ref, "kind").equals("source") && ref.path("sourceRef").size() == 2 && names(ref.path("sourceRef"), src), "interpretation.mapping-source");
        JsonNode path = mapping.path("memberPath"), member = null, members = sem.path("members");
        boolean resolved = path.equals(t.path("memberPath")) && path.isArray() && !path.isEmpty();
        for (JsonNode step : path) {
            if (!resolved) break;
            member = null;
            for (JsonNode x : members) if (text(x, "memberId").equals(text(step, "memberId"))) member = x;
            resolved = text(step, "kind").equals("member") && member != null;
            if (member != null) members = member.path("members");
        }
        require(resolved, "interpretation.member-path");
        require(text(src, "status").equals("ready") && text(src, "equipmentInstanceId").equals(text(target, "equipmentInstanceId"))
            && text(src, "equipmentInstanceId").equals(text(set, "equipmentInstanceId")), "interpretation.equipment");
        List<String> types = new ArrayList<>(), units = new ArrayList<>(), transforms = new ArrayList<>();
        for (JsonNode f : g.path("valueFacts")) {
            if (text(f, "field").equals("valueType")) types.add(text(f, "wireValue"));
            if (text(f, "field").equals("unit")) units.add(text(f, "wireValue"));
            if (text(f, "field").equals("transform")) transforms.add(text(f, "wireValue"));
        }
        String transform = RestrictedJcs.canonical(RestrictedJcs.parse(JSON.writeValueAsBytes(mapping.path("transform"))));
        require(!types.isEmpty() && !units.isEmpty() && types.get(0).equals(text(src.path("rawRepresentation"), "valueType"))
            && types.get(types.size() - 1).equals(text(member, "valueType")) && units.get(0).equals(text(src.path("unit"), "code"))
            && units.get(units.size() - 1).equals(text(member.path("unit"), "code")) && units.get(units.size() - 1).equals(text(mapping.path("outputUnit"), "code"))
            && transforms.stream().allMatch(x -> x.equals(transform)), "interpretation.value-facts");
    }
}
