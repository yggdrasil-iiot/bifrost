package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.List;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

/** Bifrost's restricted JCS against the hand-written vectors Mimir publishes (copied here as data) and the digests the
 *  carried D0 documents state. Not a claim of general RFC 8785 conformance. */
class RestrictedJcsTest {
    static JsonNode vectors() throws Exception {return JSON.readTree(InterpretationBundle.fixture("jcs-vectors.json"));}

    @Test void canonicalVectors() throws Exception {
        JsonNode canonical = vectors().path("canonical");
        assertEquals(7, canonical.size());
        for (JsonNode v : canonical)
            assertEquals(text(v, "canonical"), RestrictedJcs.canonical(RestrictedJcs.parse(text(v, "input").getBytes(StandardCharsets.UTF_8))), text(v, "name"));
    }

    @Test void rejectedVectors() throws Exception {
        JsonNode rejected = vectors().path("rejected");
        assertEquals(7, rejected.size());
        for (JsonNode v : rejected) {
            byte[] input = text(v, "input").getBytes(StandardCharsets.UTF_8);
            var e = assertThrows(IllegalArgumentException.class, () -> RestrictedJcs.canonical(RestrictedJcs.parse(input)), text(v, "name"));
            assertEquals(text(v, "code"), e.getMessage(), text(v, "name"));
        }
    }

    @Test void theDigestLeavesOutDigestAndEnvelopeAtTopLevelOnly() {
        String a = RestrictedJcs.digest("{\"b\":{\"digest\":1},\"a\":2}".getBytes(StandardCharsets.UTF_8));
        assertEquals(a, RestrictedJcs.digest("{\"a\":2,\"digest\":\"x\",\"envelope\":{\"note\":\"n\"},\"b\":{\"digest\":1}}".getBytes(StandardCharsets.UTF_8)));
        assertNotEquals(a, RestrictedJcs.digest("{\"a\":2,\"b\":{}}".getBytes(StandardCharsets.UTF_8)));
    }

    @Test void malformedJsonIsRefused() {
        for (String bad : List.of("{\"a\":01}", "{\"a\":1,}", "[1 2]", "{\"a\":\"\t\"}", "{\"a\":1} x", "\uFEFF{}", "{\"a\":-}", "{\"a\":1.}"))
            assertThrows(IllegalArgumentException.class, () -> RestrictedJcs.parse(bad.getBytes(StandardCharsets.UTF_8)), bad);
        assertThrows(IllegalArgumentException.class, () -> RestrictedJcs.parse(new byte[] {'"', (byte) 0xC3, '"'}));
    }

    @Test void theCarriedDocumentsStateTheirOwnDigests() throws Exception {
        for (String rel : InterpretationBundle.CARRIED.keySet()) {
            if (rel.equals("mimir/input-manifest.json") || rel.equals("oracle/result.json")) continue;
            byte[] raw = InterpretationBundle.fixture(rel);
            assertEquals(text(JSON.readTree(raw), "digest"), RestrictedJcs.digest(raw), rel);
        }
    }

    @Test void theClosureDigestOfTheD0Endpoint() throws Exception {
        JsonNode m = JSON.readTree(InterpretationBundle.fixture("interpretation-evidence.json"));
        assertEquals(text(m.path("closure"), "digest"),
            InterpretationEvidence.closureDigest(text(m.path("mimir").path("snapshot").path("document"), "digest"), "n.4", List.of("n.4"), List.of()));
    }
}
