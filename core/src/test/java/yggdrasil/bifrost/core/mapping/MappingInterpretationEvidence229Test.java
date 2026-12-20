package yggdrasil.bifrost.core.mapping;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

/** P4-F stage D, before support: Tyr's proposed wire 2.29.0 (interpretation evidence for one stage C candidate) is not
 *  received yet. The bundled schema copies are data only; a 2.29.0 proposal is refused at the proposal version, before
 *  any file is judged, until the receiving check for 2.29.0 is added. The bundle is a data copy of Tyr's D1a fixture
 *  fixtures/solution-intake/interpretation-evidence-2.29.0/valid/g23-temp. */
class MappingInterpretationEvidence229Test {
    static final String FIXTURE = "/mapping-fixtures/interpretation-d1a/g23-temp";
    @TempDir Path tmp;

    Path bundle() throws Exception {
        Path src = Path.of(MappingInterpretationEvidence229Test.class.getResource(FIXTURE).toURI()), dest = tmp.resolve("bundle");
        try (Stream<Path> all = Files.walk(src)) {
            for (Path p : all.sorted().toList()) {
                Path to = dest.resolve(src.relativize(p).toString());
                if (Files.isDirectory(p)) Files.createDirectories(to); else Files.copy(p, to);
            }
        }
        return dest;
    }

    @Test void refusesA229ProposalUntilSupported() throws Exception {
        var c = new MappingBundle().validate(bundle());
        assertFalse(c.accepted());
        assertEquals(List.of("capability.proposal-version"), c.report().path("findings").findValuesAsText("ruleCode"));
    }

    @Test void the229SchemasAreBundledAsData() throws Exception {
        for (String kind : List.of("common", "mapping-proposal", "interpretation-evidence")) {
            var r = MappingInterpretationEvidence229Test.class.getResource("/mapping-contracts/2.29.0/" + kind + ".schema.json");
            assertNotNull(r, kind);
            assertTrue(new String(Files.readAllBytes(Path.of(r.toURI()))).contains("urn:tyr:contract:2.29.0:" + kind), kind);
        }
    }
}
