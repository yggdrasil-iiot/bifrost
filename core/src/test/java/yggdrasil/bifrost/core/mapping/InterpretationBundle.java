package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.function.Consumer;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** Assembles a 2.28.0 bundle from the data-only P4-F D0 fixtures (copied from Tyr and Mimir as bytes, never their code)
 *  and re-seals it after an edit: JCS digests of the carried Mimir and editor documents, the closure digest, every raw
 *  file hash, the proposal entries and the submission's proposal digest. A re-sealed edit is caught only by a semantic
 *  check, not by a stale hash. */
final class InterpretationBundle {
    static final String FIXTURE = "/mapping-fixtures/interpretation-d0";
    /** Carried file name to {evidence id, mediaType}; the ids are the example manifest's. */
    static final Map<String, List<String>> CARRIED = new LinkedHashMap<>();
    static {
        CARRIED.put("mimir/interpretation-snapshot.json", List.of("interp-interpretation-snapshot", "application/vnd.yggdrasil.mimir.interpretation-snapshot+json"));
        CARRIED.put("mimir/source-bundle.json", List.of("interp-source-bundle", "application/vnd.yggdrasil.mimir.source-bundle+json"));
        CARRIED.put("mimir/interpretation-profile.json", List.of("interp-interpretation-profile", "application/vnd.yggdrasil.mimir.interpretation-profile+json"));
        CARRIED.put("mimir/input-manifest.json", List.of("interp-input-manifest", "application/vnd.yggdrasil.mimir.input-manifest+json"));
        CARRIED.put("editor/assessment.json", List.of("interp-assessment", "application/vnd.yggdrasil.tyr.endpoint-assessment+json"));
        for (int i = 1; i <= 5; i++) CARRIED.put("editor/decision-" + i + ".json", List.of("interp-decision-" + i, "application/vnd.yggdrasil.tyr.review-decision+json"));
        CARRIED.put("editor/semantic-context.json", List.of("interp-semantic-context", "application/vnd.yggdrasil.tyr.semantic-context+json"));
        CARRIED.put("editor/generation-contract.json", List.of("interp-generation-contract", "application/vnd.yggdrasil.tyr.generation-contract+json"));
        CARRIED.put("editor/plan.json", List.of("interp-conversion-plan", "application/vnd.yggdrasil.tyr.conversion-plan+json"));
        CARRIED.put("oracle/result.json", List.of("interp-oracle-result", "application/vnd.yggdrasil.tyr.oracle-result+json"));
    }
    /** Carried documents with a JCS digest (not the input manifest or the oracle result). */
    static final List<String> DIGESTED = CARRIED.keySet().stream().filter(k -> !k.equals("mimir/input-manifest.json") && !k.equals("oracle/result.json")).map(k -> "data/interp/" + k).toList();
    static final Map<String, List<String>> WIRE = new LinkedHashMap<>();
    static {
        WIRE.put("sources/0.json", List.of("wire/source-definition.json", "source-definition"));
        WIRE.put("semantics/0.json", List.of("wire/semantic-definition.json", "semantic-definition"));
        WIRE.put("targets/0.json", List.of("wire/target-instance.json", "target-instance"));
        WIRE.put("mappings/0.json", List.of("wire/mapping-set.json", "mapping-set"));
    }
    static final String MANIFEST = "interpretation/0.json";
    static final String MANUAL = "manual-d0-line1-counter";

    final Path root;
    /** Raw hash of each hash-tracked file at the last seal. */
    private final Map<String, String> sealed = new TreeMap<>();

    private InterpretationBundle(Path root) {this.root = root;}

    static byte[] fixture(String rel) throws Exception {
        return Files.readAllBytes(Path.of(InterpretationBundle.class.getResource(FIXTURE + "/" + rel).toURI()));
    }

    /** The valid bundle: the D0 wire documents, the manifest, and every carried file as an evidence-artifact 1.1.0. */
    static InterpretationBundle create(Path root, String proposalVersion) throws Exception {
        InterpretationBundle b = new InterpretationBundle(root);
        ObjectNode proposal = object().put("kind", "mapping-proposal").put("schemaVersion", proposalVersion).put("id", "d0-line1-counter").put("version", "1.0.0");
        proposal.putNull("baseRelease");
        ArrayNode files = proposal.putArray("files");
        for (var w : WIRE.entrySet()) {
            byte[] raw = fixture(w.getValue().get(0));
            b.write(w.getKey(), raw);
            JsonNode d = JSON.readTree(raw);
            entry(files, w.getKey(), d);
        }
        byte[] manifest = fixture("interpretation-evidence.json");
        b.write(MANIFEST, manifest);
        entry(files, MANIFEST, JSON.readTree(manifest));
        for (var c : CARRIED.entrySet()) {
            String data = "data/interp/" + c.getKey(), evidence = "evidence/" + c.getValue().get(0) + ".json";
            byte[] raw = fixture(c.getKey());
            b.write(data, raw);
            ObjectNode ev = artifact("1.1.0", c.getValue().get(0), data, sha(raw), c.getValue().get(1));
            b.write(evidence, bytes(ev));
            entry(files, evidence, ev);
        }
        byte[] manual = "Synthetic D0 fixture: Ignition tag Line1/Counter read as a typed Int32 solution-tag source.\n".getBytes(StandardCharsets.UTF_8);
        b.write("data/" + MANUAL + ".txt", manual);
        ObjectNode ev = artifact("1.0.0", MANUAL, "data/" + MANUAL + ".txt", sha(manual), "text/plain");
        b.write("evidence/" + MANUAL + ".json", bytes(ev));
        entry(files, "evidence/" + MANUAL + ".json", ev);
        b.write("proposal.json", bytes(proposal));
        ObjectNode s = object().put("kind", "mapping-submission").put("schemaVersion", "2.9.0").put("id", "d0-line1-counter-submission").put("streamId", "line1")
            .put("version", "1.0.0").put("workspaceSha256", text(JSON.readTree(manifest), "submissionWorkspaceSha256")).put("proposalSha256", "");
        s.putNull("baseRelease");
        s.put("proposedBy", "proposer").put("execution", "excluded");
        ObjectNode context = s.putObject("context");
        context.putArray("equipment").addObject().put("id", "d0-line1").put("label", "Line1 (synthetic D0 fixture)");
        context.putArray("connections");
        b.write("submission.json", bytes(s));
        for (String k : WIRE.keySet()) b.sealed.put(k, sha(root.resolve(k)));
        for (String k : CARRIED.keySet()) b.sealed.put("data/interp/" + k, sha(root.resolve("data/interp/" + k)));
        b.repin();
        return b;
    }

    private static ObjectNode artifact(String schemaVersion, String id, String path, String sha, String mediaType) {
        ObjectNode ev = object().put("kind", "evidence-artifact").put("schemaVersion", schemaVersion).put("id", id).put("version", "1.0.0").put("origin", "synthetic");
        ev.putObject("file").put("path", path).put("sha256", sha).put("mediaType", mediaType);
        ev.put("capturedAt", "2026-12-18T00:00:00Z");
        ev.putNull("product");
        ev.putArray("scope").add("d0-line1");
        return ev;
    }

    private static void entry(ArrayNode files, String path, JsonNode d) {
        files.addObject().put("path", path).put("kind", text(d, "kind")).put("id", text(d, "id")).put("version", text(d, "version")).put("sha256", "");
    }

    void write(String rel, byte[] raw) throws Exception {
        Path p = root.resolve(rel);
        Files.createDirectories(p.getParent());
        Files.write(p, raw);
    }

    ObjectNode json(String rel) throws Exception {return (ObjectNode) read(root.resolve(rel));}

    /** Rewrite one file through Jackson, without re-sealing. */
    void edit(String rel, Consumer<ObjectNode> change) throws Exception {
        ObjectNode d = json(rel);
        change.accept(d);
        Files.write(root.resolve(rel), bytes(d));
    }

    /** Edit, then re-seal everything. */
    void change(String rel, Consumer<ObjectNode> change) throws Exception {
        edit(rel, change);
        reseal();
    }

    /** Replace one string in every JSON and text file of the bundle. */
    void replaceEverywhere(String from, String to) throws Exception {
        if (from.equals(to)) return;
        try (var walk = Files.walk(root)) {
            for (Path f : walk.filter(Files::isRegularFile).toList()) {
                String s = Files.readString(f, StandardCharsets.UTF_8);
                if (s.contains(from)) Files.writeString(f, s.replace(from, to), StandardCharsets.UTF_8);
            }
        }
    }

    /** Re-seal JCS digests (and the closure digest) and raw hashes until nothing changes, then re-pin the proposal. */
    void reseal() throws Exception {
        boolean changed = true;
        while (changed) {
            changed = resealDigests() | resealRaw();
        }
        repin();
    }

    /** Only raw file hashes, the proposal and the submission: a stale JCS digest stays stale. */
    void resealRawOnly() throws Exception {
        while (resealRaw()) {}
        repin();
    }

    private boolean resealDigests() throws Exception {
        boolean any = false;
        for (boolean changed = true; changed; ) {
            changed = false;
            for (String rel : DIGESTED) {
                Object tree = RestrictedJcs.parse(Files.readAllBytes(root.resolve(rel)));
                String old = (String) ((Map<?, ?>) tree).get("digest"), now = RestrictedJcs.digest(tree);
                if (!now.equals(old)) {replaceEverywhere(old, now); changed = any = true;}
            }
            JsonNode snapshot = json("data/interp/mimir/interpretation-snapshot.json"), m = json(MANIFEST);
            String endpoint = text(m.path("endpoint"), "nativeNodeId");
            List<String> nodes = new ArrayList<>(), edges = new ArrayList<>();
            m.path("closure").path("nodeIds").forEach(n -> nodes.add(n.asText()));
            m.path("closure").path("edgeIds").forEach(n -> edges.add(n.asText()));
            String closure = InterpretationEvidence.closureDigest(text(snapshot, "digest"), endpoint, nodes, edges), old = text(m.path("closure"), "digest");
            if (!closure.equals(old)) {replaceEverywhere(old, closure); changed = any = true;}
        }
        return any;
    }

    private boolean resealRaw() throws Exception {
        boolean any = false;
        for (boolean changed = true; changed; ) {
            changed = false;
            for (var e : sealed.entrySet()) {
                String now = sha(root.resolve(e.getKey()));
                if (!now.equals(e.getValue())) {
                    String old = e.getValue();
                    e.setValue(now);
                    replaceEverywhere(old, now);
                    changed = any = true;
                    break;
                }
            }
        }
        return any;
    }

    /** Re-pin every proposal entry, then the submission's proposal digest; the workspace hash is left as it is. */
    void repin() throws Exception {
        ObjectNode p = json("proposal.json");
        for (JsonNode e : p.path("files")) ((ObjectNode) e).put("sha256", sha(root.resolve(text(e, "path"))));
        Files.write(root.resolve("proposal.json"), bytes(p));
        ObjectNode s = json("submission.json");
        s.put("proposalSha256", sha(root.resolve("proposal.json")));
        Files.write(root.resolve("submission.json"), bytes(s));
    }
}
