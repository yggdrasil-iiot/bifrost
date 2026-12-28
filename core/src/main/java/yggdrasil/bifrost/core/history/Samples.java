package yggdrasil.bifrost.core.history;

import java.io.BufferedReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;

import static yggdrasil.bifrost.core.mapping.MappingJson.JSON;
import static yggdrasil.bifrost.core.mapping.MappingJson.bytes;
import static yggdrasil.bifrost.core.mapping.MappingJson.text;

/**
 * Recorded samples: JSON Lines of the device messages the data edge published, either bare or in the
 * {@code {offset, key, value}} envelope a topic recording has. A message sent again after a reconnect keeps its number and
 * counts once; two different messages under one number are refused. A Sparkplug {@code seq} starts again after 255, so without
 * a sample number the publish time belongs to the number.
 *
 * <p>A day of a line is millions of messages. Of each one only two digests stay in memory, of its number and of its members,
 * and the readings of the wanted tags.
 */
public final class Samples {

    /** One member of one message. {@code serverTime} is null when the message did not carry it. */
    public record Sample(String node, String value, long statusCode, Instant sourceTime, Instant serverTime, String definitionSha256) {}

    private final Map<String, List<Sample>> byNode = new HashMap<>();
    private final Map<Digest, Digest> seen = new HashMap<>();
    private final Map<String, String> texts = new HashMap<>();
    private long messages, repeated;

    /** The first 128 bits of a SHA-256. */
    private record Digest(long high, long low) {
        static Digest of(byte[] content) throws Exception {
            ByteBuffer d = ByteBuffer.wrap(MessageDigest.getInstance("SHA-256").digest(content));
            return new Digest(d.getLong(), d.getLong());
        }
    }

    public static Samples load(List<Path> files, TagDeclarations tags, Set<String> wanted) throws Exception {
        Samples out = new Samples();
        for (Path file : files) {
            try (BufferedReader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                int n = 0;
                for (String line; (line = r.readLine()) != null; ) {
                    n++;
                    if (line.isBlank()) continue;
                    JsonNode m;
                    try {
                        m = JSON.readTree(line);
                    } catch (Exception malformed) {
                        throw new IllegalArgumentException("tag-history.samples: " + file.getFileName() + " line " + n + " is not JSON");
                    }
                    out.add(m.path("value").isObject() ? m.path("value") : m, tags, wanted, file.getFileName() + " line " + n);
                }
            }
        }
        return out;
    }

    private void add(JsonNode m, TagDeclarations tags, Set<String> wanted, String at) throws Exception {
        String device = text(m, "device");
        if (device.isEmpty() || !m.path("members").isArray()) throw new IllegalArgumentException("tag-history.samples: " + at + " is not a device message");
        List<Sample> found = new ArrayList<>();
        for (JsonNode member : m.path("members")) {
            Instant server = time(member, "serverTs"), source = time(member, "sourceTs");
            Instant when = server != null ? server : source != null ? source : time(m, "publishTs");
            if (when == null) throw new IllegalArgumentException("tag-history.samples: " + at + " has no time");
            String node = tags.node(device, text(member, "metric"), when);
            if (node == null || !wanted.contains(node)) continue;
            JsonNode v = member.path("value");
            found.add(new Sample(node, v.isNull() || v.isMissingNode() ? null : once(v.asText()), member.path("uaStatusCode").asLong(), source, server,
                    once(m.path("definitionSha256").textValue())));
        }
        if (found.isEmpty()) return;
        messages++;
        String key = m.hasNonNull("sampleStream") ? text(m, "sampleStream") + "\n" + text(m, "sampleSeq")
                : text(m, "edge") + "\n" + text(m, "birthPublishTs") + "\n" + text(m, "bdSeq") + "\n" + text(m, "seq") + "\n" + text(m, "publishTs");
        Digest members = Digest.of(bytes(m.path("members"))), before = seen.putIfAbsent(Digest.of((device + "\n" + key).getBytes(StandardCharsets.UTF_8)), members);
        if (before != null) {
            if (!before.equals(members)) throw new IllegalArgumentException("tag-history.samples: " + at + " repeats a sample number with other values");
            repeated++;
            return;
        }
        for (Sample s : found) byNode.computeIfAbsent(s.node(), k -> new ArrayList<>()).add(s);
    }

    /** One object for all equal texts: a tag shows few different values. */
    private String once(String text) {
        if (text == null) return null;
        String known = texts.putIfAbsent(text, text);
        return known == null ? text : known;
    }

    private static Instant time(JsonNode n, String field) { return n.path(field).isNumber() ? Instant.ofEpochMilli(n.path(field).asLong()) : null; }

    List<Sample> of(String node) { return byNode.getOrDefault(node, List.of()); }

    public long messages() { return messages; }

    public long repeated() { return repeated; }
}
