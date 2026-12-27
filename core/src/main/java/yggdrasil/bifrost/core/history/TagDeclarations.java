package yggdrasil.bifrost.core.history;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;

import yggdrasil.bifrost.core.mapping.MappingRegistry;

import static yggdrasil.bifrost.core.mapping.MappingJson.read;
import static yggdrasil.bifrost.core.mapping.MappingJson.sha;
import static yggdrasil.bifrost.core.mapping.MappingJson.text;

/**
 * What every published release of one stream says about its tags: which OPC UA node a device's metric is, what type it has,
 * and which command may change it. A release is in effect from the time it was published until the next one.
 */
public final class TagDeclarations {

    /** One thing that may change a tag. A write definition names no group, edge or Method, so those are null. */
    public record Target(String kind, String id, String version, String group, String edge, String method) {}

    /** A tag as one release declares it. {@code silentMethods} are Methods of its equipment whose links do not say what they change. */
    public record Tag(String node, String valueType, String device, String metric, String sourceId, String sourceVersion,
                      List<Target> targets, List<String> silentMethods) {}

    public record Release(String id, String version, String sha256, Instant from, Map<String, Tag> byNode, Map<String, String> byMetric) {
        /** A release declares each node of a device under the last segment of its identifier, the name the feed publishes. */
        static String metricKey(String device, String metric) { return device + "\n" + metric; }
    }

    private final List<Release> releases;

    TagDeclarations(List<Release> releases) {
        this.releases = releases.stream().sorted(Comparator.comparing(Release::from)).toList();
    }

    /** Every release of the stream, each verified against its approval and file list before anything in it is used. */
    public static TagDeclarations load(Path registry, String stream) throws Exception {
        MappingRegistry verified = new MappingRegistry(registry);
        Path root = registry.resolve("mappings/releases");
        List<Release> out = new ArrayList<>();
        if (!Files.isDirectory(root)) throw new IllegalArgumentException("tag-history.no-release");
        try (var files = Files.walk(root, 3)) {
            for (Path f : files.filter(p -> p.getFileName().toString().equals("release.json")).sorted().toList()) {
                JsonNode r = read(f);
                if (!text(r, "streamId").equals(stream)) continue;
                String digest = sha(f);
                verified.verifyRelease(text(r, "id"), text(r, "version"), digest);
                out.add(release(f.getParent().resolve("payload"), text(r, "id"), text(r, "version"), digest, Instant.parse(text(r, "at"))));
            }
        }
        if (out.isEmpty()) throw new IllegalArgumentException("tag-history.no-release");
        return new TagDeclarations(out);
    }

    static Release release(Path payload, String id, String version, String digest, Instant from) throws Exception {
        Map<String, List<JsonNode>> docs = new HashMap<>();
        for (JsonNode e : read(payload.resolve("proposal.json")).path("files")) {
            docs.computeIfAbsent(text(e, "kind"), k -> new ArrayList<>()).add(read(payload.resolve(text(e, "path"))));
        }
        Map<String, String> devices = new HashMap<>();
        for (JsonNode h : docs.getOrDefault("equipment-hierarchy", List.of())) {
            Map<String, String> parents = new HashMap<>();
            for (JsonNode n : h.path("nodes")) parents.put(text(n, "equipmentInstanceId"), n.path("parentEquipmentInstanceId").textValue());
            for (String equipment : parents.keySet()) {
                String path = equipment;
                for (String up = parents.get(equipment); up != null; up = parents.get(up)) path = up + ":" + path;
                devices.put(equipment, path);
            }
        }
        Map<String, JsonNode> sources = byRef(docs.getOrDefault("source-definition", List.of()));
        Map<String, JsonNode> sets = byRef(docs.getOrDefault("mapping-set", List.of()));

        Map<String, List<Target>> targets = new HashMap<>();
        Map<String, List<String>> silent = new HashMap<>();
        for (JsonNode w : docs.getOrDefault("write-definition", List.of())) {
            String node = node(sources.get(ref(w.path("destinationRef"))));
            if (node != null) add(targets, node, new Target("write-definition", text(w, "id"), text(w, "version"), null, null, null));
        }
        for (JsonNode c : docs.getOrDefault("command-binding", List.of())) {
            if (!c.has("effects")) {
                add(silent, text(c.path("equipmentRef"), "equipmentInstanceId"), text(c.path("method"), "methodNodeId"));
                continue;
            }
            JsonNode set = sets.get(ref(c.path("effects").path("mappingSetRef")));
            Target t = new Target("command-binding", text(c, "id"), text(c, "version"), text(c.path("command"), "group"), text(c.path("command"), "edge"),
                    text(c.path("method"), "methodNodeId"));
            for (JsonNode effect : c.path("effects").path("mappingIds")) {
                for (JsonNode m : set.path("mappings")) {
                    if (text(m, "mappingId").equals(effect.asText())) add(targets, node(sources.get(ref(m.path("valueRef").path("sourceRef")))), t);
                }
            }
        }

        Map<String, Tag> byNode = new TreeMap<>();
        Map<String, String> byMetric = new HashMap<>();
        for (JsonNode s : sources.values()) {
            String node = node(s);
            if (node == null) continue;
            String equipment = text(s, "equipmentInstanceId"), device = devices.getOrDefault(equipment, equipment);
            String metric = node.substring(node.lastIndexOf('.') + 1);
            byNode.put(node, new Tag(node, text(s.path("rawRepresentation"), "valueType"), device, metric, text(s, "id"), text(s, "version"),
                    List.copyOf(targets.getOrDefault(node, List.of())), List.copyOf(silent.getOrDefault(equipment, List.of()))));
            byMetric.put(Release.metricKey(device, metric), node);
        }
        return new Release(id, version, digest, from, byNode, byMetric);
    }

    private static Map<String, JsonNode> byRef(List<JsonNode> docs) {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        for (JsonNode d : docs) out.put(ref(d), d);
        return out;
    }

    private static String ref(JsonNode r) { return text(r, "id") + "@" + text(r, "version"); }

    /** The node a source definition reads, or null when it is not one OPC UA node with a string identifier. */
    private static String node(JsonNode source) {
        JsonNode a = source == null ? null : source.path("access");
        return a == null || !text(a, "kind").equals("opcua-node") || !text(a, "identifierType").equals("string") ? null
                : "nsu=" + text(a, "namespaceUri") + ";s=" + text(a, "identifier");
    }

    private static <T> void add(Map<String, List<T>> to, String key, T value) { to.computeIfAbsent(key, k -> new ArrayList<>()).add(value); }

    public List<Release> releases() { return releases; }

    /** The release in effect at a time, or null before the first one. */
    Release at(Instant t) {
        Release found = null;
        for (Release r : releases) if (!r.from().isAfter(t)) found = r;
        return found;
    }

    /** The node a device's metric is at a time. A sample from before the first release is read by that release, and judged by none. */
    String node(String device, String metric, Instant t) {
        Release r = at(t);
        return (r == null ? releases.get(0) : r).byMetric().get(Release.metricKey(device, metric));
    }

    /** Every tag some release declares as a command's to change. */
    public List<String> targets() {
        return releases.stream().flatMap(r -> r.byNode().values().stream()).filter(t -> !t.targets().isEmpty()).map(Tag::node).distinct().sorted().toList();
    }
}
