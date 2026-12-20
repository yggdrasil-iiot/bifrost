package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** P4-F D2a, first half of receiving Tyr's proposed wire 2.29.0: an interpretation-evidence manifest that carries one
 *  stage C candidate (an editor 2.16.0 conversion plan) for one endpoint. This half checks capability, integrity and the
 *  references between the carried documents, and recomputes the plan's workspace SHA-256 from the manifest's plan inputs.
 *  It does not judge the content yet, so a proposal that passes every check is still refused with
 *  capability.interpretation-support-pending. Rules: test resources mapping-fixtures/interpretation-d2a/RULES.md.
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
        throw new IllegalArgumentException("capability.interpretation-support-pending");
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
}
