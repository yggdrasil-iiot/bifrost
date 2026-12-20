package yggdrasil.bifrost.core.mapping;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;
import static org.junit.jupiter.api.Assertions.*;

/** P4-F D2a: the first half of receiving Tyr's proposed wire 2.29.0 (capability, integrity, references, the
 *  recomputed plan workspace). The bundles are data copies of Tyr's D1a fixtures; the expected codes of every case in
 *  interpretation-d2a/cases.json come from an independent oracle (interpretation-d2a/oracle.json) written from
 *  RULES.md, the fixtures and the schemas, without this code. Until the support rules are added, a bundle that passes
 *  every check is refused with capability.interpretation-support-pending. */
class MappingInterpretationEvidence229Test {
    @TempDir Path tmp;

    static JsonNode resource(String name) throws Exception {return JSON.readTree(Files.readAllBytes(Evidence229Bundle.resource(Evidence229Bundle.D2A + name)));}

    @Test void everyCaseMatchesTheOracle() throws Exception {
        JsonNode cases = resource("cases.json").path("cases"), oracle = resource("oracle.json").path("cases");
        ObjectNode actual = object();
        List<String> mismatched = new ArrayList<>();
        int i = 0;
        for (JsonNode c : cases) {
            Evidence229Bundle b = Evidence229Bundle.create(tmp.resolve("case-" + i++), text(c, "scenario"));
            b.apply(c);
            List<String> codes = b.codes(text(c, "mode"));
            actual.set(text(c, "name"), JSON.valueToTree(codes));
            List<String> expected = new ArrayList<>();
            oracle.path(text(c, "name")).forEach(x -> expected.add(x.asText()));
            if (!codes.equals(expected)) mismatched.add(text(c, "name") + ": expected " + expected + ", got " + codes);
        }
        Files.createDirectories(Path.of("target"));
        Files.write(Path.of("target/d2a-actual.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(actual));
        assertEquals(cases.size(), oracle.size(), "every case has an oracle entry");
        assertEquals(List.of(), mismatched);
    }

    @Test void theRecomputedWorkspaceIsTheOraclesAndThePlans() throws Exception {
        JsonNode facts = resource("oracle.json").path("facts");
        for (String scenario : List.of("g23-temp", "g211-recipe-a")) {
            Evidence229Bundle b = Evidence229Bundle.create(tmp.resolve(scenario), scenario);
            JsonNode m = b.json(Evidence229Bundle.MANIFEST), plan = b.json("data/interp/interp-conversion-plan.json");
            assertEquals(text(facts.path(scenario), "workspace"), text(m.path("planBasis"), "workspace"), scenario);
            assertEquals(text(plan.path("body").path("basis"), "workspace"), text(m.path("planBasis"), "workspace"), scenario);
            assertEquals(facts.path(scenario).path("planInputsRows").asInt(), m.path("planInputs").size(), scenario);
            assertEquals(facts.path(scenario).path("decisions").asInt(), m.path("editor").path("decisions").size(), scenario);
        }
    }

    @Test void aValidBundlePassesTheBaseChecksAndIsRefusedOnlyForPendingSupport() throws Exception {
        for (String scenario : List.of("g23-temp", "g211-recipe-a")) {
            Evidence229Bundle b = Evidence229Bundle.create(tmp.resolve(scenario), scenario);
            assertEquals(List.of("capability.interpretation-support-pending"), new MappingBundle().validate(b.root).report().path("findings").findValuesAsText("ruleCode"), scenario);
            // Without the receiving stage the base receiver accepts it: every refusal above is the stage's own.
            assertTrue(new MappingBundle(false).validate(b.root).accepted(), scenario);
        }
    }

    @Test void the229SchemasAreBundledAsData() throws Exception {
        for (String kind : List.of("common", "mapping-proposal", "interpretation-evidence")) {
            var r = MappingInterpretationEvidence229Test.class.getResource("/mapping-contracts/2.29.0/" + kind + ".schema.json");
            assertNotNull(r, kind);
            assertTrue(new String(Files.readAllBytes(Path.of(r.toURI()))).contains("urn:tyr:contract:2.29.0:" + kind), kind);
        }
    }
}
