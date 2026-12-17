package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** P4-F D0 receiving check of a 2.28.0 proposal's interpretation-evidence manifest: the structured link from one Mimir
 *  interpretation snapshot (contract 1.1.0) to the wire documents of the same proposal, through Tyr's editor documents.
 *  Bifrost reads the carried files itself and shares no code with Mimir or Tyr; schemas and the restricted JCS digest are
 *  its own copies and its own implementation.
 *
 *  <p>The supported class is closed and small: one Ignition 8.3.10 profile (pinned by digest), the int4-to-int32 rule
 *  (a typed Int32 solution-tag source, no transform step) and an endpoint that is a single tag node owning no evaluation
 *  edge. This is not a general closure engine; anything outside the class is refused with a capability.* code before any
 *  other judgement. The checks then run in order: integrity (raw file hashes, JCS digests, cross-document pins), closure
 *  (judged from the snapshot), binding (snapshot endpoint to the actual source, mapping and target documents), judgement
 *  (plan, decisions and oracle) and the submission workspace. The first violation refuses with one code.
 *
 *  <p>Nothing here claims product equivalence: the capture scope and unconfirmed items travel as stated. */
final class InterpretationEvidence {
    static final String KIND = "interpretation-evidence";
    static final String PROPOSAL_VERSION = "2.28.0";
    static final String SNAPSHOT_CONTRACT = "1.1.0";
    /** JCS digest of the Mimir interpretation-profile ignition83/profile 1.0.0 (Ignition 8.3.10, MI-02). */
    static final Set<String> SUPPORTED_PROFILES = Set.of("81dea3ae2f6337b6325e419a8c222969bf76f05bf0f9947591aa2b7cddc399d3");
    /** Closed rule set: rule id to {native data type claim, wire valueType}. No transform step is allowed. */
    static final Map<String, List<String>> RULES = Map.of("int4-to-int32", List.of("Int4", "Int32"));
    static final Set<String> EVALUATION = Set.of("input", "reference", "inherits", "overrides", "policy", "external");
    static final String EVIDENCE_PREFIX = "interp-";
    static final Map<String, String> MEDIA = Map.ofEntries(
        Map.entry("snapshot", "application/vnd.yggdrasil.mimir.interpretation-snapshot+json"),
        Map.entry("bundle", "application/vnd.yggdrasil.mimir.source-bundle+json"),
        Map.entry("profile", "application/vnd.yggdrasil.mimir.interpretation-profile+json"),
        Map.entry("inputManifest", "application/vnd.yggdrasil.mimir.input-manifest+json"),
        Map.entry("assessment", "application/vnd.yggdrasil.tyr.endpoint-assessment+json"),
        Map.entry("decision", "application/vnd.yggdrasil.tyr.review-decision+json"),
        Map.entry("semanticContext", "application/vnd.yggdrasil.tyr.semantic-context+json"),
        Map.entry("generationContract", "application/vnd.yggdrasil.tyr.generation-contract+json"),
        Map.entry("conversionPlan", "application/vnd.yggdrasil.tyr.conversion-plan+json"),
        Map.entry("oracle", "application/vnd.yggdrasil.tyr.oracle-result+json"));
    /** Role to {document kind, contract family, contract version}. */
    static final Map<String, List<String>> DOCUMENTS = Map.of(
        "snapshot", List.of("interpretation-snapshot", "mimir", SNAPSHOT_CONTRACT),
        "bundle", List.of("source-bundle", "mimir", SNAPSHOT_CONTRACT),
        "profile", List.of("interpretation-profile", "mimir", SNAPSHOT_CONTRACT),
        "assessment", List.of("endpoint-assessment", "tyr-editor", "2.0.0"),
        "decision", List.of("review-decision", "tyr-editor", "2.0.0"),
        "semanticContext", List.of("semantic-context", "tyr-editor", "2.2.0"),
        "generationContract", List.of("generation-contract", "tyr-editor", "2.2.0"),
        "conversionPlan", List.of("conversion-plan", "tyr-editor", "2.2.0"));
    static final Set<String> MANIFEST_FIELDS = Set.of("kind", "schemaVersion", "id", "version", "mimir", "inputManifest", "endpoint", "closure",
        "captureScope", "transformRule", "exclusions", "editor", "equivalence", "unconfirmed", "targets", "planWorkspace", "submissionWorkspaceSha256");
    static final Set<String> ORACLE_FIELDS = Set.of("oracle", "harnessVersion", "casesSha256", "workspaceSha256", "mappingSetId", "mappingId", "evaluationContext", "cases");
    static final List<String> WIRE_TARGETS = List.of("sourceDefinition", "semanticDefinition", "targetInstance", "mappingSet");
    static final Map<String, String> WIRE_KINDS = Map.of("sourceDefinition", "source-definition", "semanticDefinition", "semantic-definition",
        "targetInstance", "target-instance", "mappingSet", "mapping-set");

    interface Bytes {byte[] read(String path) throws Exception;}

    /** One carried file: the manifest pin, its evidence-artifact, raw bytes, and for JSON documents the parsed forms. */
    private record Carried(String role, JsonNode pin, JsonNode artifact, byte[] raw, Object tree, JsonNode json) {}

    private final JsonNode proposal, submission, m;
    private final Collection<JsonNode> docs;
    private final Bytes bytes;
    private final List<Carried> carried = new ArrayList<>();
    private Carried snapshot, bundle, profile, inputManifest, assessment, semanticContext, generationContract, plan, oracle;
    private final List<Carried> decisions = new ArrayList<>();

    private InterpretationEvidence(JsonNode proposal, JsonNode submission, JsonNode manifest, Collection<JsonNode> docs, Bytes bytes) {
        this.proposal = proposal; this.submission = submission; this.m = manifest; this.docs = docs; this.bytes = bytes;
    }

    /** Runs the stage for a 2.28.0 proposal. A proposal of another version must not carry a manifest. */
    static void validate(JsonNode proposal, JsonNode submission, Collection<JsonNode> docs, Bytes bytes) throws Exception {
        List<JsonNode> manifests = docs.stream().filter(d -> text(d, "kind").equals(KIND)).toList();
        if (!text(proposal, "schemaVersion").equals(PROPOSAL_VERSION)) {
            require(manifests.isEmpty(), "capability.interpretation-manifest-version");
            return;
        }
        require(manifests.size() == 1, "interpretation.manifest-cardinality");
        new InterpretationEvidence(proposal, submission, manifests.get(0), docs, bytes).run();
    }

    private void run() throws Exception {
        capabilityOfManifest();
        load();
        capabilityOfDocuments();
        integrity();
        String endpoint = closure();
        binding(endpoint);
        judgement(endpoint);
        require(text(m, "submissionWorkspaceSha256").equals(text(submission, "workspaceSha256")), "interpretation.workspace");
    }

    // ---- capability: refuse what this receiver does not support before judging anything ----------------------------

    private void capabilityOfManifest() {
        require(text(m, "schemaVersion").equals(PROPOSAL_VERSION), "capability.interpretation-manifest-version");
        Set<String> names = new HashSet<>();
        m.fieldNames().forEachRemaining(names::add);
        require(names.equals(MANIFEST_FIELDS), "capability.interpretation-manifest-field");
        require(text(m.path("mimir"), "contractVersion").equals(SNAPSHOT_CONTRACT), "capability.interpretation-contract-version");
        require(RULES.containsKey(text(m, "transformRule")), "capability.interpretation-transform");
        require(SUPPORTED_PROFILES.contains(text(m.path("mimir").path("profile").path("document"), "digest")), "capability.interpretation-profile");
    }

    private void capabilityOfDocuments() {
        for (Carried c : carried) {
            if (c.json == null) continue;
            List<String> d = DOCUMENTS.get(c.role);
            require(text(c.json, "contractVersion").equals(d.get(2)),
                d.get(1).equals("mimir") ? "capability.interpretation-contract-version" : "capability.interpretation-editor-version");
        }
        String rule = text(generationContract.json.path("body").path("transform"), "ruleId");
        require(RULES.containsKey(rule) && rule.equals(text(m, "transformRule")), "capability.interpretation-transform");
        // Single tag node owning no evaluation edge; contains edges are structure, not evaluation.
        String endpoint = text(m.path("endpoint"), "nativeNodeId");
        JsonNode node = node(endpoint);
        require(node != null && text(node, "kind").equals("tag"), "capability.interpretation-endpoint-shape");
        for (JsonNode e : snapshot.json.path("body").path("referenceEdges"))
            require(!(text(e.path("owner"), "nodeId").equals(endpoint) && EVALUATION.contains(text(e, "relation"))), "capability.interpretation-endpoint-shape");
    }

    // ---- loading: resolve every pin to its evidence-artifact and read the bytes ----------------------------------

    private void load() throws Exception {
        JsonNode mi = m.path("mimir"), ed = m.path("editor");
        snapshot = carry("snapshot", mi.path("snapshot"), true);
        bundle = carry("bundle", mi.path("bundle"), true);
        profile = carry("profile", mi.path("profile"), true);
        inputManifest = carry("inputManifest", m.path("inputManifest"), false);
        assessment = carry("assessment", ed.path("assessment"), true);
        for (JsonNode d : ed.path("decisions")) decisions.add(carry("decision", d, true));
        semanticContext = carry("semanticContext", ed.path("semanticContext"), true);
        generationContract = carry("generationContract", ed.path("generationContract"), true);
        plan = carry("conversionPlan", ed.path("conversionPlan"), true);
        oracle = carry("oracle", m.path("equivalence").path("oracle"), false);
    }

    private Carried carry(String role, JsonNode pin, boolean document) throws Exception {
        String id = text(pin.path("evidence"), "id"), version = text(pin.path("evidence"), "version");
        List<JsonNode> found = docs.stream().filter(d -> text(d, "kind").equals("evidence-artifact") && text(d, "id").equals(id) && text(d, "version").equals(version)).toList();
        require(found.size() == 1, "interpretation.evidence-missing");
        JsonNode artifact = found.get(0);
        byte[] raw = bytes.read(text(artifact.path("file"), "path"));
        Object tree = null;
        JsonNode json = null;
        if (document) {
            try {
                tree = RestrictedJcs.parse(raw);
                json = JSON.readTree(raw);
            } catch (Exception e) {
                throw new IllegalArgumentException("interpretation.document-invalid");
            }
            require(json != null && json.isObject(), "interpretation.document-invalid");
        }
        Carried c = new Carried(role, pin, artifact, raw, tree, json);
        carried.add(c);
        return c;
    }

    // ---- integrity: bytes, digests, and the pins between the carried documents -------------------------------------

    private void integrity() throws Exception {
        Set<String> named = new HashSet<>();
        for (Carried c : carried) {
            require(named.add(text(c.artifact, "id") + "@" + text(c.artifact, "version")), "interpretation.evidence-duplicate");
            JsonNode file = c.artifact.path("file");
            require(text(c.artifact, "schemaVersion").equals("1.1.0") && text(c.artifact, "id").startsWith(EVIDENCE_PREFIX)
                && text(file, "mediaType").equals(MEDIA.get(c.role)), "interpretation.evidence-media-type");
            String raw = sha(c.raw);
            require(raw.equals(text(c.pin, "sha256")) && raw.equals(text(file, "sha256")), "interpretation.file-digest");
        }
        for (JsonNode d : docs)
            if (text(d, "kind").equals("evidence-artifact") && text(d, "id").startsWith(EVIDENCE_PREFIX))
                require(named.contains(text(d, "id") + "@" + text(d, "version")), "interpretation.evidence-unlisted");
        for (Carried c : carried) {
            if (c.json == null) continue;
            List<String> d = DOCUMENTS.get(c.role);
            JsonNode pin = c.pin.path("document");
            require(text(c.json, "kind").equals(d.get(0)) && text(pin, "kind").equals(d.get(0)) && text(c.json, "id").equals(text(pin, "id"))
                && text(c.json, "version").equals(text(pin, "version")), "interpretation.document-identity");
            require(InterpretationSchemas.valid(c.json, d.get(1), d.get(2), d.get(0)), "interpretation.document-schema");
            String digest;
            try {
                digest = RestrictedJcs.digest(c.tree);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("interpretation.document-invalid");
            }
            require(digest.equals(text(c.json, "digest")) && digest.equals(text(pin, "digest")), "interpretation.document-digest");
        }
        JsonNode s = snapshot.json.path("body");
        require(same(s.path("bundleRef"), bundle.json) && same(s.path("profileRef"), profile.json), "interpretation.snapshot-ref");
        inputManifest(s);
        for (Carried c : editor()) require(same(c.json.path("body").path("snapshotRef"), snapshot.json), "interpretation.editor-ref");
        JsonNode g = generationContract.json.path("body"), p = plan.json.path("body");
        require(same(g.path("bundleRef"), bundle.json) && same(g.path("profileRef"), profile.json) && same(g.path("semanticContextRef"), semanticContext.json)
            && same(p.path("assessmentRef"), assessment.json) && same(p.path("semanticContextRef"), semanticContext.json)
            && same(p.path("generationContractRef"), generationContract.json) && same(p.path("snapshotRef"), snapshot.json)
            && same(p.path("bundleRef"), bundle.json) && same(p.path("profileRef"), profile.json), "interpretation.editor-ref");
        decisionChain();
        require(sha(oracle.raw).equals(text(p.path("oracle"), "resultSha256")), "interpretation.oracle");
    }

    /** snapshot inputManifest == bundle artifacts == manifest entries, and the external input manifest names that artifact. */
    private void inputManifest(JsonNode s) throws Exception {
        Set<List<String>> snap = pairs(s.path("inputManifest")), entries = pairs(m.path("inputManifest").path("entries")), arts = pairs(bundle.json.path("body").path("artifacts"));
        require(snap != null && entries != null && arts != null && snap.equals(arts) && snap.equals(entries), "interpretation.input-manifest");
        JsonNode external;
        try {
            external = JSON.readTree(inputManifest.raw);
        } catch (Exception e) {
            throw new IllegalArgumentException("interpretation.input-manifest");
        }
        require(external != null && external.isObject() && entries.size() == 1
            && entries.contains(List.of(text(external, "artifactId"), text(external, "sha256"))), "interpretation.input-manifest");
        for (JsonNode a : bundle.json.path("body").path("artifacts"))
            if (text(a, "artifactId").equals(text(external, "artifactId")) && a.has("sizeBytes") && external.has("sizeBytes"))
                require(a.path("sizeBytes").asLong() == external.path("sizeBytes").asLong(), "interpretation.input-manifest");
    }

    private static Set<List<String>> pairs(JsonNode list) {
        Set<List<String>> out = new HashSet<>();
        for (JsonNode x : list) if (!out.add(List.of(text(x, "artifactId"), text(x, "sha256")))) return null;
        return out;
    }

    /** Decisions as listed form one chain about this snapshot, and every decision reference resolves to a carried one. */
    private void decisionChain() {
        String previous = null;
        Map<String, JsonNode> targets = targets();
        for (Carried c : decisions) {
            JsonNode b = c.json.path("body");
            JsonNode prior = b.path("previousDecisionDigest");
            require(previous == null ? prior.isNull() : prior.asText().equals(previous), "interpretation.decision-chain");
            previous = text(c.json, "digest");
            require(targets.containsKey(text(b.path("target"), "type") + ":" + text(b.path("target"), "id")), "interpretation.decision-ref");
        }
        List<JsonNode> refs = new ArrayList<>();
        assessment.json.path("body").path("decisionRefs").forEach(refs::add);
        JsonNode p = plan.json.path("body"), g = generationContract.json.path("body"), s = semanticContext.json.path("body");
        p.path("decisionRefs").forEach(refs::add);
        refs.add(p.path("meaningDecisionRef"));
        refs.add(p.path("equivalenceDecisionRef"));
        refs.add(g.path("transform").path("decisionRef"));
        for (JsonNode d : g.path("declarations")) refs.add(d.path("decisionRef"));
        for (String part : List.of("scope", "valueCategory")) s.path(part).path("confirmation").path("decisionRefs").forEach(refs::add);
        for (JsonNode r : refs) require(decision(r) != null, "interpretation.decision-ref");
    }

    // ---- closure, judged from the snapshot for the single-leaf class ----------------------------------------------

    private String closure() {
        JsonNode body = snapshot.json.path("body"), ep = m.path("endpoint");
        String endpoint = text(ep, "nativeNodeId");
        JsonNode node = node(endpoint);
        JsonNode key = ep.path("nodeKey");
        require(text(key, "namespace").equals(text(node, "namespace")) && text(key, "nativeId").equals(text(node, "nativeId")), "interpretation.endpoint-key");
        Map<String, JsonNode> claims = new HashMap<>();
        for (JsonNode c : body.path("claims")) claims.put(text(c, "claimId"), c);
        Set<String> listed = new HashSet<>();
        for (JsonNode id : ep.path("claimIds")) {
            JsonNode c = claims.get(id.asText());
            require(listed.add(id.asText()) && c != null && text(c.path("subject"), "nodeId").equals(endpoint) && text(c, "status").equals("asserted"), "interpretation.endpoint-claim");
        }
        // A leaf is explained only by an asserted claim about it.
        require(!listed.isEmpty(), "interpretation.closure-unexplained");
        require(!node.has("state") || text(node, "state").equals("stateless"), "interpretation.closure-state");
        JsonNode cl = m.path("closure");
        require(ids(cl.path("nodeIds")).equals(List.of(endpoint)) && cl.path("edgeIds").isEmpty(), "interpretation.closure-mismatch");
        String digest = closureDigest(text(snapshot.json, "digest"), endpoint, List.of(endpoint), List.of());
        JsonNode g = generationContract.json.path("body"), a = assessment.json.path("body");
        require(digest.equals(text(cl, "digest")) && digest.equals(text(g.path("closure"), "digest")) && digest.equals(text(plan.json.path("body"), "closureDigest")), "interpretation.closure-digest");
        require(g.path("endpoint").equals(ep) && text(a.path("endpoint"), "nodeId").equals(endpoint), "interpretation.endpoint-mismatch");
        require(ids(g.path("closure").path("nodeIds")).equals(List.of(endpoint)) && g.path("closure").path("edgeIds").isEmpty()
            && ids(a.path("closure").path("nodeIds")).equals(List.of(endpoint)) && a.path("closure").path("edgeIds").isEmpty()
            && text(a.path("closure"), "completeness").equals("complete"), "interpretation.closure-mismatch");
        // Every unresolved item outside the closure is excluded exactly once with the relation the snapshot gives it.
        Set<String> inner = contained(body, endpoint);
        Set<List<String>> expected = new HashSet<>();
        for (JsonNode u : body.path("unresolved")) {
            Set<String> affected = new HashSet<>(ids(u.path("affectedNodeIds")));
            boolean touches = text(u, "nodeId").equals(endpoint) && u.has("nodeId") || affected.contains(endpoint);
            require(!touches, "interpretation.closure-touched");
            Set<String> near = new HashSet<>(affected);
            if (u.has("nodeId")) near.add(text(u, "nodeId"));
            near.retainAll(inner);
            expected.add(List.of(text(u, "issueId"), near.isEmpty() ? "outside-closure" : "contained-by-endpoint"));
        }
        require(expected.equals(exclusions(m.path("exclusions"))) && expected.equals(exclusions(g.path("exclusions"))), "interpretation.exclusions-mismatch");
        String capture = text(body.path("coverage"), "capture");
        require(capture.equals(text(m, "captureScope")) && capture.equals(text(g, "captureScope")), "interpretation.capture-mismatch");
        return endpoint;
    }

    /** SHA-256 of the JCS form of {snapshotDigest, endpoint, nodeIds, edgeIds}, id lists sorted. */
    static String closureDigest(String snapshotDigest, String endpoint, List<String> nodeIds, List<String> edgeIds) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("snapshotDigest", snapshotDigest);
        v.put("endpoint", endpoint);
        List<String> n = new ArrayList<>(nodeIds), e = new ArrayList<>(edgeIds);
        Collections.sort(n);
        Collections.sort(e);
        v.put("nodeIds", n);
        v.put("edgeIds", e);
        return RestrictedJcs.sha256(v);
    }

    private static Set<List<String>> exclusions(JsonNode list) {
        Set<List<String>> out = new HashSet<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode x : list) {
            if (!ids.add(text(x, "unresolvedId"))) return null;
            out.add(List.of(text(x, "unresolvedId"), text(x, "relation")));
        }
        return out;
    }

    /** Nodes the endpoint contains through resolved contains edges, transitively. */
    private static Set<String> contained(JsonNode body, String endpoint) {
        Map<String, List<String>> owned = new HashMap<>();
        for (JsonNode e : body.path("referenceEdges"))
            if (text(e, "relation").equals("contains") && text(e, "resolution").equals("resolved"))
                owned.computeIfAbsent(text(e.path("owner"), "nodeId"), k -> new ArrayList<>()).add(text(e, "targetNodeId"));
        Set<String> seen = new HashSet<>();
        Deque<String> todo = new ArrayDeque<>(List.of(endpoint));
        while (!todo.isEmpty()) for (String t : owned.getOrDefault(todo.pop(), List.of())) if (!t.equals(endpoint) && seen.add(t)) todo.push(t);
        return seen;
    }

    // ---- binding: the snapshot endpoint to the actual wire documents of this proposal ------------------------------

    private void binding(String endpoint) {
        JsonNode t = m.path("targets"), g = generationContract.json.path("body"), gt = g.path("targets");
        Map<String, JsonNode> wire = new HashMap<>();
        for (String k : WIRE_TARGETS) {
            JsonNode pin = t.path(k), gpin = gt.path(k);
            String kind = WIRE_KINDS.get(k);
            JsonNode entry = null;
            for (JsonNode e : proposal.path("files"))
                if (text(e, "kind").equals(kind) && text(e, "id").equals(text(pin, "id")) && text(e, "version").equals(text(pin, "version"))) entry = e;
            require(entry != null, "interpretation.target-missing");
            require(text(entry, "sha256").equals(text(pin, "sha256")), "interpretation.target-digest");
            require(text(gpin, "kind").equals(kind) && text(gpin, "id").equals(text(pin, "id")) && text(gpin, "version").equals(text(pin, "version"))
                && text(gpin, "sha256").equals(text(pin, "sha256")), "interpretation.generation-targets");
            JsonNode doc = null;
            for (JsonNode d : docs) if (text(d, "kind").equals(kind) && text(d, "id").equals(text(pin, "id")) && text(d, "version").equals(text(pin, "version"))) doc = d;
            require(doc != null, "interpretation.target-missing");
            wire.put(k, doc);
        }
        require(text(gt, "mappingId").equals(text(t, "mappingId")), "interpretation.generation-targets");
        // The plan's mappings name exactly the four generated documents, all about the endpoint.
        Set<JsonNode> planTargets = new HashSet<>(), contractTargets = new HashSet<>();
        for (JsonNode x : plan.json.path("body").path("mappings")) {
            planTargets.add(x.path("target"));
            require(text(x, "nativeNodeId").equals(endpoint) && x.path("nodeKey").equals(m.path("endpoint").path("nodeKey")), "interpretation.plan-targets");
        }
        for (String k : WIRE_TARGETS) contractTargets.add(gt.path(k));
        require(planTargets.equals(contractTargets), "interpretation.plan-targets");
        JsonNode sc = semanticContext.json.path("body");
        require(sc.path("semanticDefinition").equals(gt.path("semanticDefinition")) && sc.path("memberPath").equals(gt.path("memberPath")), "interpretation.semantic-context");

        JsonNode src = wire.get("sourceDefinition"), sem = wire.get("semanticDefinition"), target = wire.get("targetInstance"), set = wire.get("mappingSet");
        JsonNode a = src.path("access"), node = node(endpoint), rawRep = src.path("rawRepresentation");
        require(text(src, "sourceKind").equals("solution-tag") && text(a, "kind").equals("solution-tag"), "interpretation.source-kind");
        require(text(a, "tagPath").equals(text(node, "nativeId")), "interpretation.tag-path");
        boolean supported = false;
        for (JsonNode s : profile.json.path("body").path("supports"))
            if (text(s, "product").equals(text(a, "solutionName"))) for (JsonNode v : s.path("versions")) supported |= v.asText().equals(text(a, "solutionVersion"));
        require(supported, "interpretation.solution-unsupported");
        require(text(src, "status").equals("ready"), "interpretation.source-not-ready");
        List<String> rule = RULES.get(text(m, "transformRule"));
        List<String> dataTypes = new ArrayList<>();
        for (JsonNode c : snapshot.json.path("body").path("claims"))
            if (ids(m.path("endpoint").path("claimIds")).contains(text(c, "claimId")) && text(c.path("subject"), "field").equals("dataType")) dataTypes.add(c.path("value").asText());
        require(dataTypes.equals(List.of(rule.get(0))), "interpretation.transform-rule");
        require(rawRep.size() == 2 && text(rawRep, "mode").equals("typed") && text(rawRep, "valueType").equals(rule.get(1)), "interpretation.transform-rule");
        // Declarations: unit and accessMode, each a confirmed reviewer declaration about the endpoint.
        Map<String, String> declared = new HashMap<>();
        for (JsonNode d : g.path("declarations")) {
            require(declared.putIfAbsent(text(d, "field"), d.path("value").asText()) == null, "interpretation.declaration");
            declaredBy(d.path("decisionRef"), endpoint);
        }
        require(declared.keySet().equals(Set.of("unit", "accessMode")), "interpretation.declaration");
        declaredBy(g.path("transform").path("decisionRef"), endpoint);
        JsonNode unit = object().put("status", "known").put("code", declared.get("unit"));
        require(text(src, "accessMode").equals(declared.get("accessMode")) && src.path("unit").equals(unit), "interpretation.declaration-mismatch");
        // The mapping reads this source into the contracted member, with no transform step.
        List<JsonNode> found = new ArrayList<>();
        for (JsonNode x : set.path("mappings")) if (text(x, "mappingId").equals(text(t, "mappingId"))) found.add(x);
        require(found.size() == 1, "interpretation.mapping-missing");
        JsonNode mapping = found.get(0), ref = mapping.path("valueRef");
        require(text(ref, "kind").equals("source") && ref.size() == 2 && ref.path("sourceRef").size() == 2
            && text(ref.path("sourceRef"), "id").equals(text(src, "id")) && text(ref.path("sourceRef"), "version").equals(text(src, "version")), "interpretation.mapping-source");
        require(mapping.path("memberPath").equals(gt.path("memberPath")), "interpretation.member-path");
        require(mapping.path("transform").isArray() && mapping.path("transform").isEmpty(), "interpretation.transform-rule");
        require(mapping.path("outputUnit").equals(src.path("unit")), "interpretation.declaration-mismatch");
        require(text(set.path("targetInstanceRef"), "id").equals(text(target, "id")) && text(set.path("targetInstanceRef"), "version").equals(text(target, "version"))
            && text(target.path("semanticDefinitionRef"), "id").equals(text(sem, "id")) && text(target.path("semanticDefinitionRef"), "version").equals(text(sem, "version")), "interpretation.target-chain");
        JsonNode path = gt.path("memberPath");
        require(path.size() == 1 && text(path.get(0), "kind").equals("member"), "interpretation.member-path");
        List<JsonNode> members = new ArrayList<>();
        for (JsonNode x : sem.path("members")) if (text(x, "memberId").equals(text(path.get(0), "memberId"))) members.add(x);
        require(members.size() == 1 && text(members.get(0), "valueType").equals(rule.get(1)) && members.get(0).path("unit").equals(src.path("unit")), "interpretation.member");
        require(text(src, "equipmentInstanceId").equals(text(target, "equipmentInstanceId")) && text(src, "equipmentInstanceId").equals(text(set, "equipmentInstanceId")), "interpretation.equipment");
    }

    private void declaredBy(JsonNode ref, String endpoint) {
        JsonNode d = decision(ref);
        require(d != null && text(d.path("body"), "decision").equals("confirm") && text(d.path("body"), "evidenceBasis").equals("declared-by-reviewer")
            && about(d, endpoint), "interpretation.declaration");
    }

    // ---- judgement: the plan, its decisions and the oracle --------------------------------------------------------

    private void judgement(String endpoint) {
        JsonNode p = plan.json.path("body"), a = assessment.json.path("body"), axes = a.path("axes"), s = semanticContext.json.path("body");
        require(text(p, "status").equals("candidate"), "interpretation.plan-status");
        require(p.path("losses").isArray() && p.path("losses").isEmpty(), "interpretation.plan-losses");
        require(text(p.path("validation"), "status").equals("passed"), "interpretation.plan-validation");
        require(text(axes.path("structure"), "status").equals("complete") && text(axes.path("representation"), "status").equals("representable")
            && text(axes.path("meaning"), "status").equals("reviewer-confirmed") && text(axes.path("virtualEquivalence"), "status").equals("passed-within-scope"), "interpretation.axis-not-ready");
        for (JsonNode axis : axes) require(axis.path("blockers").isArray() && axis.path("blockers").isEmpty(), "interpretation.axis-not-ready");
        String capture = text(snapshot.json.path("body").path("coverage"), "capture");
        require(!text(axes.path("capture"), "status").equals("declared-complete") || capture.equals("declared-complete"), "interpretation.capture-overclaimed");
        // Every decision the plan relies on is listed by it.
        Set<String> listed = new HashSet<>();
        for (JsonNode r : p.path("decisionRefs")) listed.add(text(r, "digest"));
        require(!listed.isEmpty(), "interpretation.decision-unlisted");
        List<JsonNode> used = new ArrayList<>(List.of(p.path("meaningDecisionRef"), p.path("equivalenceDecisionRef"), generationContract.json.path("body").path("transform").path("decisionRef")));
        for (JsonNode d : generationContract.json.path("body").path("declarations")) used.add(d.path("decisionRef"));
        s.path("scope").path("confirmation").path("decisionRefs").forEach(used::add);
        for (JsonNode r : used) require(listed.contains(text(r, "digest")), "interpretation.decision-unlisted");
        // Meaning: a confirmed reviewer declaration about the endpoint, the one the semantic context's scope rests on.
        JsonNode meaning = decision(p.path("meaningDecisionRef"));
        boolean inScope = false;
        for (JsonNode r : s.path("scope").path("confirmation").path("decisionRefs")) inScope |= r.equals(p.path("meaningDecisionRef"));
        require(text(meaning.path("body"), "decision").equals("confirm") && text(meaning.path("body"), "evidenceBasis").equals("declared-by-reviewer")
            && about(meaning, endpoint) && text(s.path("scope").path("confirmation"), "status").equals("confirmed") && inScope, "interpretation.meaning-not-confirmed");
        // Equivalence: a virtual-case decision about the endpoint whose digests are the carried oracle result's.
        JsonNode equivalence = decision(p.path("equivalenceDecisionRef")), v = equivalence.path("body").path("virtualCase");
        JsonNode pin = p.path("oracle");
        require(text(equivalence.path("body"), "decision").equals("confirm") && text(equivalence.path("body"), "evidenceBasis").equals("verified-by-virtual-case")
            && about(equivalence, endpoint) && v.isObject() && text(v, "caseId").equals(text(pin, "oracle")) && text(v, "harnessVersion").equals(text(pin, "harnessVersion"))
            && text(v, "expectedDigest").equals(text(v, "observedDigest")), "interpretation.equivalence-not-passed");
        oracle(pin, v);
        JsonNode eq = m.path("equivalence");
        require(text(eq, "harnessVersion").equals(text(pin, "harnessVersion")) && sorted(eq.path("caseIds")).equals(sorted(pin.path("caseIds"))), "interpretation.oracle");
        require(m.path("planWorkspace").equals(p.path("workspace")), "interpretation.plan-workspace");
        // What the semantic context leaves unconfirmed stays stated in the manifest.
        Set<String> unconfirmed = new HashSet<>(ids(m.path("unconfirmed")));
        for (JsonNode x : s.path("unconfirmed")) require(unconfirmed.contains(x.asText()), "interpretation.unconfirmed-dropped");
    }

    private void oracle(JsonNode pin, JsonNode v) {
        JsonNode r;
        Object tree;
        try {
            tree = RestrictedJcs.parse(oracle.raw);
            r = JSON.readTree(oracle.raw);
        } catch (Exception e) {
            throw new IllegalArgumentException("interpretation.oracle");
        }
        Set<String> names = new HashSet<>();
        r.fieldNames().forEachRemaining(names::add);
        JsonNode t = m.path("targets");
        require(names.equals(ORACLE_FIELDS) && text(r, "oracle").equals(text(pin, "oracle")) && text(r, "harnessVersion").equals(text(pin, "harnessVersion"))
            && text(r, "mappingSetId").equals(text(t.path("mappingSet"), "id")) && text(r, "mappingId").equals(text(t, "mappingId"))
            && text(r, "workspaceSha256").equals(text(plan.json.path("body").path("workspace"), "sha256")), "interpretation.oracle");
        List<String> ids = new ArrayList<>();
        for (JsonNode c : r.path("cases")) ids.add(text(c, "caseId"));
        require(new HashSet<>(ids).size() == ids.size() && sorted(ids).equals(sorted(pin.path("caseIds"))), "interpretation.oracle");
        for (JsonNode c : r.path("cases")) require(c.has("expected") && c.path("expected").equals(c.path("observed")), "interpretation.equivalence-not-passed");
        // The decision's digests are those of the carried cases: [{caseId, value}] in case order, per part.
        @SuppressWarnings("unchecked") List<Object> cases = (List<Object>) ((Map<String, Object>) tree).get("cases");
        Map<String, String> digests = new HashMap<>();
        for (String part : List.of("sample", "expected", "observed")) {
            List<Object> list = new ArrayList<>();
            for (Object c : cases) {
                @SuppressWarnings("unchecked") Map<String, Object> cm = (Map<String, Object>) c;
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("caseId", cm.get("caseId"));
                x.put("value", cm.get(part));
                list.add(x);
            }
            digests.put(part, RestrictedJcs.sha256(list));
        }
        require(digests.get("sample").equals(text(v, "inputDigest")) && digests.get("expected").equals(text(v, "expectedDigest"))
            && digests.get("observed").equals(text(v, "observedDigest")), "interpretation.oracle");
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------

    private List<Carried> editor() {
        List<Carried> out = new ArrayList<>(List.of(assessment, semanticContext, generationContract, plan));
        out.addAll(decisions);
        return out;
    }

    private JsonNode node(String id) {
        for (JsonNode n : snapshot.json.path("body").path("nativeNodes")) if (text(n, "nodeId").equals(id)) return n;
        return null;
    }

    private Map<String, JsonNode> targets() {
        Map<String, JsonNode> out = new HashMap<>();
        JsonNode b = snapshot.json.path("body");
        for (JsonNode n : b.path("nativeNodes")) out.put("node:" + text(n, "nodeId"), n);
        for (JsonNode e : b.path("referenceEdges")) out.put("edge:" + text(e, "edgeId"), e);
        for (JsonNode c : b.path("claims")) out.put("claim:" + text(c, "claimId"), c);
        for (JsonNode u : b.path("unresolved")) out.put("issue:" + text(u, "issueId"), u);
        return out;
    }

    /** The carried decision a {kind, id, version, digest} reference names, or null. */
    private JsonNode decision(JsonNode ref) {
        for (Carried c : decisions) if (same(ref, c.json)) return c.json;
        return null;
    }

    /** A decision is about the endpoint when it targets that node or a claim whose subject is that node. */
    private boolean about(JsonNode d, String endpoint) {
        JsonNode t = d.path("body").path("target");
        if (text(t, "type").equals("node")) return text(t, "id").equals(endpoint);
        if (!text(t, "type").equals("claim")) return false;
        for (JsonNode c : snapshot.json.path("body").path("claims"))
            if (text(c, "claimId").equals(text(t, "id"))) return text(c.path("subject"), "nodeId").equals(endpoint);
        return false;
    }

    /** A {kind, id, version, digest} reference equals the document's own identity and stated digest. */
    private static boolean same(JsonNode ref, JsonNode doc) {
        if (!ref.isObject() || ref.size() != 4) return false;
        for (String k : List.of("kind", "id", "version", "digest")) if (!ref.path(k).isTextual() || !text(ref, k).equals(text(doc, k))) return false;
        return true;
    }

    private static List<String> ids(JsonNode list) {
        List<String> out = new ArrayList<>();
        for (JsonNode x : list) out.add(x.asText());
        return out;
    }

    private static List<String> sorted(JsonNode list) {return sorted(ids(list));}

    private static List<String> sorted(List<String> list) {
        List<String> out = new ArrayList<>(list);
        Collections.sort(out);
        return out;
    }
}
