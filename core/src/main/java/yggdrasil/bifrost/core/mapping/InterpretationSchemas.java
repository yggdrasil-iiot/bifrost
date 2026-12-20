package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.networknt.schema.*;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Bundled data copies of the Mimir interpretation 1.1.0 and Tyr editor schemas that a 2.28.0 or 2.29.0
 *  interpretation-evidence manifest carries documents of (resources under /interpretation-contracts/). Schemas are
 *  resolved only from this fixed list by their own $id; no caller-supplied or remote schema is fetched. */
final class InterpretationSchemas {
    private InterpretationSchemas() {}
    /** family/version to schema files. */
    private static final Map<String, List<String>> FILES = Map.of(
        "mimir/1.1.0", List.of("common", "interpretation-snapshot", "source-bundle", "interpretation-profile"),
        "tyr-editor/2.0.0", List.of("common", "endpoint-assessment", "review-decision"),
        "tyr-editor/2.2.0", List.of("common", "semantic-context", "generation-contract", "conversion-plan"),
        // P4-F D2a: the 2.29.0 carried documents (editor 2.3.0 common is shared by the later versions).
        "tyr-editor/2.3.0", List.of("common", "semantic-context", "generation-contract"),
        "tyr-editor/2.10.0", List.of("virtual-run"),
        "tyr-editor/2.11.0", List.of("generation-contract"),
        "tyr-editor/2.13.0", List.of("virtual-run"),
        "tyr-editor/2.16.0", List.of("conversion-plan"));
    private static final Map<String, String> PREFIX = Map.of("mimir", "urn:mimir:interpretation:", "tyr-editor", "urn:tyr:editor:");
    private static final Map<String, JsonSchema> CACHE = new ConcurrentHashMap<>();
    private static volatile JsonSchemaFactory factory;

    private static JsonSchemaFactory factory() throws Exception {
        if (factory == null) synchronized (InterpretationSchemas.class) {
            if (factory == null) {
                Map<String, String> byId = new HashMap<>();
                for (var e : FILES.entrySet()) for (String name : e.getValue()) {
                    String family = e.getKey().split("/")[0], version = e.getKey().split("/")[1];
                    try (InputStream in = InterpretationSchemas.class.getResourceAsStream("/interpretation-contracts/" + e.getKey() + "/" + name + ".schema.json")) {
                        MappingJson.require(in != null, "interpretation.schema-capability");
                        String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                        String id = PREFIX.get(family) + version + ":" + name + ".schema.json";
                        MappingJson.require(MappingJson.text(MappingJson.JSON.readTree(content), "$id").equals(id), "interpretation.schema-capability");
                        byId.put(id, content);
                    }
                }
                factory = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V202012, b -> b.schemaLoaders(l -> l.schemas(byId)));
            }
        }
        return factory;
    }

    /** True when the document validates against the bundled schema of this family, version and kind. */
    static boolean valid(JsonNode doc, String family, String version, String kind) throws Exception {
        MappingJson.require(FILES.containsKey(family + "/" + version) && FILES.get(family + "/" + version).contains(kind), "interpretation.schema-capability");
        String id = PREFIX.get(family) + version + ":" + kind + ".schema.json";
        JsonSchema schema = CACHE.get(id);
        if (schema == null) {
            schema = factory().getSchema(SchemaLocation.of(id));
            CACHE.put(id, schema);
        }
        return schema.validate(doc).isEmpty();
    }
}
