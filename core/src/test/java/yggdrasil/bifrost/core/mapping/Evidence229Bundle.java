package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Stream;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** The P4-F D2a case harness (RULES.md section 10): copies a D1a scenario (a data copy of Tyr's fixture), adds the
 *  submission, applies one case's changes and re-seals. Its own code; it shares nothing with Tyr. */
final class Evidence229Bundle {
    static final String D1A = "/mapping-fixtures/interpretation-d1a/", D2A = "/mapping-fixtures/interpretation-d2a/";
    static final String MANIFEST = "interpretation/0.json";
    final Path root;

    private Evidence229Bundle(Path root) {this.root = root;}

    static Path resource(String rel) throws Exception {return Path.of(Evidence229Bundle.class.getResource(rel).toURI());}

    static Evidence229Bundle create(Path root, String scenario) throws Exception {
        Path src = resource(D1A + scenario);
        try (Stream<Path> all = Files.walk(src)) {
            for (Path p : all.sorted().toList()) {
                Path to = root.resolve(src.relativize(p).toString());
                if (Files.isDirectory(p)) Files.createDirectories(to); else Files.copy(p, to);
            }
        }
        Evidence229Bundle b = new Evidence229Bundle(root);
        JsonNode proposal = b.json("proposal.json"), m = b.json(MANIFEST);
        TreeSet<String> equipment = new TreeSet<>();
        TreeMap<String, JsonNode> connections = new TreeMap<>();
        for (JsonNode e : proposal.path("files"))
            if (!Set.of("evidence-artifact", "interpretation-evidence").contains(text(e, "kind"))) {
                JsonNode d = b.json(text(e, "path"));
                if (d.path("equipmentInstanceId").isTextual() && !text(d, "equipmentInstanceId").isEmpty()) equipment.add(text(d, "equipmentInstanceId"));
                if (text(d, "kind").equals("source-definition") && d.path("connectionProfileRef").isTextual())
                    connections.putIfAbsent(text(d, "connectionProfileRef"), object().put("id", text(d, "connectionProfileRef")).put("label", text(d, "connectionProfileRef"))
                        .put("equipmentInstanceId", text(d, "equipmentInstanceId")).put("accessProfileRef", text(d, "accessProfileRef")));
            }
        ObjectNode s = object().put("kind", "mapping-submission").put("schemaVersion", "2.9.0").put("id", text(proposal, "id") + "-submission")
            .put("streamId", "line1").put("version", "1.0.0").put("workspaceSha256", text(m.path("adoption"), "workspaceSha256"))
            .put("proposalSha256", sha(root.resolve("proposal.json")));
        s.putNull("baseRelease");
        s.put("proposedBy", "proposer").put("execution", "excluded");
        ObjectNode context = s.putObject("context");
        ArrayNode eq = context.putArray("equipment");
        for (String id : equipment) eq.addObject().put("id", id).put("label", id);
        ArrayNode conn = context.putArray("connections");
        connections.values().forEach(conn::add);
        b.write("submission.json", s);
        return b;
    }

    JsonNode json(String rel) throws Exception {return JSON.readTree(Files.readAllBytes(root.resolve(rel)));}

    void write(String rel, JsonNode n) throws Exception {
        Path p = root.resolve(rel);
        Files.createDirectories(p.getParent());
        Files.write(p, JSON.writeValueAsBytes(n));
    }

    /** Applies a case's changes, updates entry identities, then re-seals unless the case says not to. */
    void apply(JsonNode c) throws Exception {
        Set<String> changed = new LinkedHashSet<>();
        for (JsonNode ch : c.path("changes")) {
            String file = text(ch, "file");
            switch (text(ch, "op")) {
                case "set" -> {JsonNode d = json(file); write(file, set(d, text(ch, "pointer"), ch.path("value").deepCopy()));}
                case "remove" -> {JsonNode d = json(file); remove(d, text(ch, "pointer")); write(file, d);}
                case "append" -> {JsonNode d = json(file); ((ArrayNode) d.at(text(ch, "pointer"))).add(ch.path("value").deepCopy()); write(file, d);}
                case "raw" -> Files.write(root.resolve(file), text(ch, "text").getBytes(StandardCharsets.UTF_8));
                case "copy" -> {
                    String to = text(ch, "to");
                    Files.createDirectories(root.resolve(to).getParent());
                    Files.copy(root.resolve(file), root.resolve(to));
                    ObjectNode p = (ObjectNode) json("proposal.json");
                    JsonNode d = json(to);
                    ((ArrayNode) p.path("files")).addObject().put("path", to).put("kind", text(d, "kind")).put("id", text(d, "id")).put("version", text(d, "version")).put("sha256", "");
                    write("proposal.json", p);
                    file = to;
                }
                default -> throw new IllegalStateException(text(ch, "op"));
            }
            changed.add(file);
        }
        ObjectNode p = (ObjectNode) json("proposal.json");
        for (JsonNode e : p.path("files")) {
            JsonNode d;
            try {d = json(text(e, "path"));} catch (Exception x) {continue;}
            if (d == null || !d.isObject()) continue;
            ((ObjectNode) e).put("kind", text(d, "kind")).put("id", text(d, "id")).put("version", text(d, "version"));
        }
        write("proposal.json", p);
        if (c.path("noReseal").asBoolean(false)) return;
        if (c.path("rewire").asBoolean(false)) {
            String gc = "data/interp/interp-generation-contract.json", plan = "data/interp/interp-conversion-plan.json";
            for (JsonNode e : p.path("files")) {
                if (Set.of("evidence-artifact", "interpretation-evidence").contains(text(e, "kind")) || !changed.contains(text(e, "path"))) continue;
                String old = text(e, "sha256"), now = sha(root.resolve(text(e, "path")));
                for (String f : List.of(MANIFEST, gc, plan)) replace(f, old, now);
            }
            changed.add(gc);
            changed.add(plan);
        }
        if (c.hasNonNull("redigest")) {
            List<String> list = new ArrayList<>();
            if (c.path("redigest").isArray()) c.path("redigest").forEach(x -> list.add(x.asText())); else list.add(text(c, "redigest"));
            boolean reworkspace = c.path("rewire").asBoolean(false) || c.path("reworkspace").asBoolean(false);
            for (int i = 0; i < list.size(); i++) {
                String file = list.get(i);
                if (reworkspace && file.equals("data/interp/interp-conversion-plan.json")) reworkspace(file);
                ObjectNode d = (ObjectNode) json(file);
                String old = text(d, "digest"), now = RestrictedJcs.digest(RestrictedJcs.parse(Files.readAllBytes(root.resolve(file))));
                d.put("digest", now);
                write(file, d);
                changed.add(file);
                List<String> targets = new ArrayList<>(list.subList(i + 1, list.size()));
                targets.add(MANIFEST);
                for (String t : targets) {
                    String s = Files.readString(root.resolve(t), StandardCharsets.UTF_8);
                    Files.writeString(root.resolve(t), s.replace(old, now), StandardCharsets.UTF_8);
                }
            }
        }
        p = (ObjectNode) json("proposal.json");
        ObjectNode m = (ObjectNode) json(MANIFEST);
        boolean manifestChanged = false;
        for (String file : changed) {
            if (!file.startsWith("data/interp/")) continue;
            String raw = sha(root.resolve(file));
            for (JsonNode e : p.path("files")) {
                if (!text(e, "kind").equals("evidence-artifact")) continue;
                ObjectNode a = (ObjectNode) json(text(e, "path"));
                if (!text(a.path("file"), "path").equals(file)) continue;
                ((ObjectNode) a.path("file")).put("sha256", raw);
                write(text(e, "path"), a);
                for (JsonNode pin : pins(m)) if (text(pin.path("evidence"), "id").equals(text(a, "id"))) {((ObjectNode) pin).put("sha256", raw); manifestChanged = true;}
            }
        }
        if (manifestChanged) write(MANIFEST, m);
        for (JsonNode e : p.path("files")) ((ObjectNode) e).put("sha256", sha(root.resolve(text(e, "path"))));
        write("proposal.json", p);
        ObjectNode s = (ObjectNode) json("submission.json");
        s.put("proposalSha256", sha(root.resolve("proposal.json")));
        write("submission.json", s);
    }

    /** Recomputes the workspace SHA-256 from the manifest's plan inputs and puts it in the manifest and the plan. */
    private void reworkspace(String plan) throws Exception {
        JsonNode m = json(MANIFEST);
        List<List<String>> rows = new ArrayList<>();
        for (JsonNode r : m.path("planInputs")) rows.add(List.of(text(r, "kind"), text(r, "id"), text(r, "version"), text(r, "sha256")));
        rows.sort((a, b) -> {
            for (int i = 0; i < 4; i++) {int x = a.get(i).compareTo(b.get(i)); if (x != 0) return x;}
            return 0;
        });
        String old = text(m.path("planBasis"), "workspace"), now = RestrictedJcs.sha256(rows);
        for (String f : List.of(MANIFEST, plan)) replace(f, old, now);
    }

    private void replace(String file, String from, String to) throws Exception {
        String s = Files.readString(root.resolve(file), StandardCharsets.UTF_8);
        Files.writeString(root.resolve(file), s.replace(from, to), StandardCharsets.UTF_8);
    }

    private static List<JsonNode> pins(JsonNode m) {
        List<JsonNode> out = new ArrayList<>();
        for (String k : List.of("snapshot", "bundle", "profile")) out.add(m.path("mimir").path(k));
        JsonNode ed = m.path("editor");
        out.add(ed.path("semanticContext"));
        ed.path("decisions").forEach(out::add);
        for (String k : List.of("generationContract", "virtualRun", "conversionPlan")) out.add(ed.path(k));
        return out;
    }

    private static JsonNode set(JsonNode d, String pointer, JsonNode value) {
        int i = pointer.lastIndexOf('/');
        JsonNode parent = d.at(pointer.substring(0, i));
        String key = pointer.substring(i + 1);
        if (parent.isArray()) ((ArrayNode) parent).set(Integer.parseInt(key), value); else ((ObjectNode) parent).set(key, value);
        return d;
    }

    private static void remove(JsonNode d, String pointer) {
        int i = pointer.lastIndexOf('/');
        JsonNode parent = d.at(pointer.substring(0, i));
        String key = pointer.substring(i + 1);
        if (parent.isArray()) ((ArrayNode) parent).remove(Integer.parseInt(key)); else ((ObjectNode) parent).remove(key);
    }

    /** The rule codes of one run: the whole receiver (full) or the receiving check alone (stage). */
    List<String> codes(String mode) throws Exception {
        if (mode.equals("full")) return new MappingBundle().validate(root).report().path("findings").findValuesAsText("ruleCode");
        JsonNode p = json("proposal.json"), s = json("submission.json");
        List<JsonNode> docs = new ArrayList<>();
        for (JsonNode e : p.path("files")) docs.add(json(text(e, "path")));
        try {
            InterpretationEvidence229.validate(p, s, docs, path -> Files.readAllBytes(safe(root, path)));
            return List.of();
        } catch (IllegalArgumentException x) {
            return List.of(x.getMessage());
        }
    }
}
