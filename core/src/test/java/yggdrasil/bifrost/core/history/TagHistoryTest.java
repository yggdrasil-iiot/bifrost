package yggdrasil.bifrost.core.history;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.JsonNode;

import yggdrasil.bifrost.core.command.CommandEvent;
import yggdrasil.bifrost.core.command.CommandLedger;
import yggdrasil.bifrost.core.command.ObservedValue;
import yggdrasil.bifrost.core.history.TagDeclarations.Release;
import yggdrasil.bifrost.core.history.TagDeclarations.Tag;
import yggdrasil.bifrost.core.history.TagDeclarations.Target;

import static org.junit.jupiter.api.Assertions.*;

/** Each test puts one tag on a time axis of milliseconds after {@link #T0} and asks what the ledger says of its changes. */
class TagHistoryTest {
    static final Instant T0 = Instant.parse("2026-12-27T09:00:00Z");
    static final String NODE = "nsu=urn:plant;s=Tool1.Program", METHOD = "nsu=urn:plant;s=Tool1.Select", DEVICE = "site:tool1";
    static final Target BY_METHOD = new Target("command-binding", "tool1-select", "1.0.0", "g", "e", METHOD);

    @TempDir Path tmp;
    final List<String> messages = new ArrayList<>();
    final List<CommandEvent> events = new ArrayList<>();
    List<Release> releases = List.of(release("1.0.0", -3_600_000, "String", List.of(BY_METHOD), List.of()));
    Instant since;
    int seq;

    static Release release(String version, long fromMs, String type, List<Target> targets, List<String> silent) {
        return new Release("line", version, "0".repeat(64), T0.plusMillis(fromMs),
                Map.of(NODE, new Tag(NODE, type, DEVICE, "Program", "tool1-program", "1.0.0", targets, silent)),
                Map.of(Release.metricKey(DEVICE, "Program"), NODE));
    }

    static String message(int seq, long ms, String value, long status) {
        return "{\"edge\":\"data\",\"device\":\"" + DEVICE + "\",\"bdSeq\":0,\"seq\":" + seq + ",\"birthPublishTs\":1,\"publishTs\":" + (T0.toEpochMilli() + ms + 5)
                + ",\"definitionSha256\":\"d1\",\"members\":[{\"metric\":\"Program\",\"value\":" + value + ",\"uaStatusCode\":" + status
                + ",\"sourceTs\":" + (T0.toEpochMilli() + ms) + ",\"serverTs\":" + (T0.toEpochMilli() + ms) + "}]}";
    }
    void sample(long ms, String value) { messages.add(message(++seq, ms, "\"" + value + "\"", 0)); }

    static ObservedValue seen(long ms, String value, Long status) {
        return new ObservedValue(NODE, value, "String", status, null, status == null ? null : T0.plusMillis(ms).toString(), T0.plusMillis(ms).toString());
    }
    void entry(String id, long ms, String phase, String outcome, String requested, ObservedValue seen) {
        events.add(new CommandEvent("g", "e", id, "line-controller", METHOD, requested, "String", phase, outcome, null, T0.plusMillis(ms).toString(),
                seen == null ? null : List.of(seen)));
    }
    void command(String id, long ms, String before, String after) {
        entry(id, ms, "intent", "reserved", after, seen(ms, before, 0L));
        entry(id, ms + 40, "outcome", "applied", after, seen(ms + 40, after, 0L));
    }

    TagHistory.Result history() throws Exception {
        Path file = tmp.resolve("samples" + System.nanoTime() + ".jsonl");
        Files.write(file, messages);
        TagDeclarations tags = new TagDeclarations(releases);
        return new TagHistory(tags, new LedgerRecord(events.isEmpty() ? List.of() : List.of(new LedgerRecord.Chain("g", "e", since, events))),
                Samples.load(List.of(file), tags, Set.of(NODE))).of(NODE);
    }
    static List<JsonNode> of(TagHistory.Result r, String type) {
        return r.entries().stream().filter(e -> e.type().equals(type)).map(e -> (JsonNode) e.data()).toList();
    }
    static List<String> verdicts(TagHistory.Result r) {
        return of(r, "change").stream().map(c -> c.path("from").asText() + ">" + c.path("to").asText() + " " + c.path("verdict").asText()
                + (c.has("reason") ? " " + c.path("reason").asText() : "") + (c.has("cmdId") ? " " + c.path("cmdId").asText() : "")).toList();
    }

    @Test void aChangeACommandMadeIsExplainedByIt() throws Exception {
        sample(0, "A"); sample(1000, "A"); command("c1", 1500, "A", "B"); sample(2000, "B"); sample(3000, "B");
        var r = history();
        assertEquals(List.of("A>B explained c1"), verdicts(r));
        assertTrue(r.clean());
        assertEquals(List.of("A x2", "B x2"), of(r, "reading").stream().map(x -> x.path("value").asText() + " x" + x.path("samples").asInt()).toList());
        JsonNode c = of(r, "command").get(0);
        assertEquals("A B applied", c.at("/before/value").asText() + " " + c.at("/after/value").asText() + " " + c.path("outcome").asText());
        assertEquals("tool1-select", of(r, "definition").get(0).at("/changedBy/0/id").asText());
    }

    @Test void aChangeNobodyCommandedIsNotInTheLedger() throws Exception {
        command("c0", -5000, "A", "A"); sample(0, "A"); sample(1000, "B");
        var r = history();
        assertEquals(List.of("A>B not-in-ledger"), verdicts(r));
        assertFalse(r.clean());
        assertEquals(1000, of(r, "change").get(0).path("resolutionMs").asLong());
    }

    /** The command's own reading before it shows that the value had already moved. */
    @Test void aBypassJustBeforeACommandIsStillSeen() throws Exception {
        sample(0, "A"); command("c1", 900, "X", "B"); sample(1000, "B");
        assertEquals(List.of("A>X not-in-ledger", "X>B explained c1"), verdicts(history()));
    }

    @Test void aBypassJustAfterACommandIsStillSeen() throws Exception {
        sample(0, "A"); command("c1", 100, "A", "B"); sample(1000, "A");
        var r = history();
        assertEquals(List.of("A>B explained c1", "B>A not-in-ledger"), verdicts(r));
        assertEquals("c1", of(r, "change").get(1).path("replaces").asText(), "it undid what the command left");
    }

    @Test void aRefusedCommandExplainsNothing() throws Exception {
        sample(0, "A"); entry("c1", 500, "intent", "denied", "B", null); sample(1000, "B");
        var r = history();
        assertEquals(List.of("A>B not-in-ledger"), verdicts(r));
        assertEquals("denied", of(r, "command").get(0).path("outcome").asText(), "the refusal is on the time axis");
    }

    @Test void aCommandOfAnotherValueExplainsNothing() throws Exception {
        sample(0, "A"); command("c1", 100, "A", "A"); sample(120, "Z"); sample(1000, "Z");
        assertEquals(List.of("A>Z not-in-ledger", "Z>A explained c1", "A>Z not-in-ledger"), verdicts(history()));
    }

    // Where the evidence cannot say.
    @Test void aCommandWhoseResultWasNotReadLeavesItsChangeUndecided() throws Exception {
        sample(0, "A"); entry("c1", 500, "intent", "reserved", "B", seen(500, "A", 0L));
        entry("c1", 540, "outcome", "unknown", "B", seen(540, null, null)); sample(1000, "B"); sample(2000, "C");
        assertEquals(List.of("A>B undecided command-unconfirmed c1", "B>C not-in-ledger"), verdicts(history()), "it accounts for one change, not for every later one");
    }
    @Test void aCrashAfterTheIntentLeavesItsChangeUndecided() throws Exception {
        sample(0, "A"); entry("c1", 500, "intent", "reserved", "B", seen(500, "A", 0L)); sample(1000, "B");
        assertEquals(List.of("A>B undecided command-unconfirmed c1"), verdicts(history()));
    }
    @Test void withoutTheEdgesLedgerNothingIsSaidAgainstAChange() throws Exception {
        sample(0, "A"); sample(1000, "B");
        assertEquals(List.of("A>B undecided ledger-incomplete"), verdicts(history()));
        releases = List.of(release("1.0.0", -3_600_000, "String", List.of(new Target("command-binding", "x", "1.0.0", "g", "other", METHOD)), List.of()));
        command("c1", 5000, "B", "B");
        assertEquals(List.of("A>B undecided ledger-incomplete"), verdicts(history()), "another edge's ledger does not cover it");
    }
    @Test void aLedgerThatStartsLaterDoesNotCoverWhatCameBefore() throws Exception {
        sample(0, "A"); sample(1000, "B"); command("c1", 5000, "B", "B"); sample(6000, "C");
        since = T0.plusMillis(5000);
        assertEquals(List.of("A>B undecided ledger-incomplete", "B>C not-in-ledger"), verdicts(history()));
    }
    @Test void beforeTheFirstReleaseNoOneCanSay() throws Exception {
        releases = List.of(release("1.0.0", 2000, "String", List.of(BY_METHOD), List.of()));
        command("c1", 2500, "B", "C"); sample(0, "A"); sample(1000, "B"); sample(3000, "C");
        assertEquals(List.of("A>B undecided no-definition", "B>C explained c1"), verdicts(history()));
    }
    @Test void aSampleWithoutAServerTimeOrdersNothing() throws Exception {
        command("c0", -5000, "A", "A"); sample(0, "A"); messages.add(message(99, 500, "\"Q\"", 0).replaceAll(",\"serverTs\":\\d+", "")); sample(1000, "B");
        assertEquals(List.of("A>B undecided clock"), verdicts(history()));
    }

    // What the release says.
    @Test void aTagNoCommandMayChangeIsListedAndNotJudged() throws Exception {
        releases = List.of(release("1.0.0", -3_600_000, "String", List.of(), List.of()));
        sample(0, "A"); sample(1000, "B");
        var r = history();
        assertEquals(List.of("A>B "), verdicts(r));
        assertEquals("not-a-target", r.notJudged());
        assertTrue(r.clean());
    }
    @Test void aLinkThatDoesNotSayWhatItsMethodChangesIsReported() throws Exception {
        releases = List.of(release("1.0.0", -3_600_000, "String", List.of(), List.of(METHOD)));
        sample(0, "A"); entry("c1", 500, "intent", "reserved", "B", null); entry("c1", 540, "outcome", "applied", "B", null); sample(1000, "B");
        var r = history();
        assertEquals("effects-undeclared", r.notJudged());
        assertFalse(r.clean());
        assertEquals("undeclared", of(r, "command").get(0).path("effects").asText());
    }
    @Test void eachChangeIsHeldAgainstTheReleaseOfItsTime() throws Exception {
        releases = List.of(release("1.0.0", -3_600_000, "String", List.of(), List.of()), release("1.1.0", 1500, "String", List.of(BY_METHOD), List.of()));
        command("c1", 5000, "C", "C"); sample(0, "A"); sample(1000, "B"); sample(2000, "C");
        var r = history();
        assertEquals(List.of("A>B ", "B>C not-in-ledger"), verdicts(r));
        assertEquals(List.of("1.0.0", "1.1.0"), of(r, "change").stream().map(c -> c.at("/release/version").asText()).toList());
        assertEquals(2, of(r, "definition").size());
    }

    // The samples.
    @Test void aValueThatWasNotGoodIsAGapAndNotAChange() throws Exception {
        command("c0", -5000, "A", "A"); sample(0, "A"); messages.add(message(98, 500, "null", 2147483648L)); sample(1000, "A"); messages.add(message(99, 1500, "\"?\"", 1073741824L)); sample(2000, "B");
        var r = history();
        assertEquals(List.of("A>B not-in-ledger"), verdicts(r));
        assertTrue(of(r, "change").get(0).path("observedGap").asBoolean());
    }
    @Test void aMessageSentAgainCountsOnce() throws Exception {
        command("c0", -5000, "A", "A"); sample(0, "A"); sample(1000, "B"); sample(2000, "A");
        int once = history().readings();
        messages.add(messages.get(1)); messages.add("{\"offset\":7,\"key\":\"k\",\"value\":" + messages.get(0) + "}");
        var r = history();
        assertEquals(once, r.readings());
        assertEquals(2, of(r, "change").size());
        messages.add(messages.get(1).replace("\"metric\":\"Program\",\"value\":\"B\"", "\"value\":\"B\",\"metric\":\"Program\""));
        assertEquals(once, history().readings());
        messages.add(messages.get(1).replace("\"B\"", "\"A\""));
        assertTrue(assertThrows(IllegalArgumentException.class, this::history).getMessage().contains("repeats a sample number"));
    }
    @Test void aSequenceNumberThatStartsAgainIsAnotherMessage() throws Exception {
        for (int i = 0; i < 600; i++) messages.add(message(i % 256, i * 1000L, i < 300 ? "\"A\"" : "\"B\"", 0));
        command("c0", -5000, "A", "A");
        int all = history().readings();
        assertEquals(600, all);
        messages.add(messages.get(20));
        var r = history();
        assertEquals(all, r.readings());
        assertEquals(1, of(r, "change").size());
    }
    @Test void aNumberIsOneValueHoweverItIsWritten() throws Exception {
        assertEquals(TagHistory.key("Double", "1500"), TagHistory.key("Double", "1500.0"));
        assertEquals(TagHistory.key("Float32", "0.1"), TagHistory.key("Float32", "0.10000000149011612"));
        assertEquals(TagHistory.key("UInt32", "10"), TagHistory.key("UInt32", "1E+1"));
        assertNotEquals(TagHistory.key("String", "1"), TagHistory.key("String", "1.0"));
        assertEquals("NaN", TagHistory.key("Double", "NaN"));
    }

    // The ledger files.
    @Test void anEditedLedgerIsRefused() throws Exception {
        var clock = java.time.Clock.fixed(T0, java.time.ZoneOffset.UTC);
        CommandLedger ledger = new CommandLedger(tmp.resolve("ledger"), clock);
        command("c1", 0, "A", "B"); command("c2", 100, "B", "C");
        for (CommandEvent e : events) ledger.append(e);
        Path segment = ledger.segment("g", "e");
        assertEquals(4, LedgerRecord.load(tmp.resolve("ledger"), tmp).chains().get(0).events().size());
        assertNull(LedgerRecord.load(tmp.resolve("ledger"), tmp).chains().get(0).since());
        List<String> lines = Files.readAllLines(segment);
        for (List<String> changed : List.of(
                List.of(lines.get(0).replace("\"value\":\"A\"", "\"value\":\"Z\""), lines.get(1), lines.get(2), lines.get(3)),
                List.of(lines.get(0).replaceAll(",\"observed\":\\[.*?\\]", ""), lines.get(1), lines.get(2), lines.get(3)),
                List.of(lines.get(0), lines.get(3)))) {
            assertNotEquals(lines, changed);
            Files.write(segment, changed);
            assertTrue(assertThrows(IllegalArgumentException.class, () -> LedgerRecord.load(tmp.resolve("ledger"), tmp)).getMessage().startsWith("tag-history.ledger-broken"));
        }
        Files.write(segment, lines.subList(2, 4));
        assertEquals(Instant.parse(events.get(2).at()), LedgerRecord.load(tmp.resolve("ledger"), tmp).chains().get(0).since(), "a missing start is known");
    }

    @Test void aChangeWhereEntriesWereLostIsUndecidedAndOneBeforeIsNot() throws Exception {
        Path root = tmp.resolve("sealed"), registry = tmp.resolve("registry"), keys = tmp.resolve("keys");
        var clock = java.time.Clock.fixed(T0, java.time.ZoneOffset.UTC);
        String line = yggdrasil.bifrost.core.command.LedgerSeal.seal(keys, root, "g", "e", null, clock).registration();
        Files.createDirectories(registry.resolve("identity"));
        Files.writeString(registry.resolve("identity/edge-keys.jsonl"), line + "\n");
        sample(0, "A"); sample(1000, "X"); command("c1", 3000, "X", "X"); command("c2", 5000, "X", "B"); sample(4000, "X"); sample(6000, "B");
        try (CommandLedger ledger = new CommandLedger(root, clock, yggdrasil.bifrost.core.command.LedgerKey.load(keys, "g", "e"))) {
            for (CommandEvent e : events) ledger.append(e);
        }
        Path segment = new CommandLedger(root, clock).segment("g", "e");
        List<String> whole = Files.readAllLines(segment);
        LedgerRecord record = LedgerRecord.load(root, registry);
        assertEquals(LedgerRecord.SEALED, record.chains().get(0).end());
        assertEquals(List.of("A>X not-in-ledger", "X>B explained c2"), verdicts(judged(record)));
        Files.writeString(segment, whole.get(0) + "\n" + whole.get(1) + "\n");
        record = LedgerRecord.load(root, registry);
        assertEquals(LedgerRecord.LOST, record.chains().get(0).end());
        assertEquals(List.of("A>X not-in-ledger", "X>B undecided ledger-incomplete"), verdicts(judged(record)));
        // Its head taken away as well, the same file says nothing of its end, and the change looks like nobody's.
        Files.delete(segment.resolveSibling("ledger.head"));
        record = LedgerRecord.load(root, registry);
        assertEquals(LedgerRecord.UNATTESTED, record.chains().get(0).end());
        assertEquals(List.of("A>X not-in-ledger", "X>B not-in-ledger"), verdicts(judged(record)));
    }
    /** A loss somebody accepted lies between two entries, and a change seen only from both sides of it may lie in it. */
    @Test void aChangeSeenAcrossAnAcceptedLossIsUndecided() throws Exception {
        command("c1", 1000, "A", "A"); command("c2", 8000, "B", "B"); sample(500, "A"); sample(9000, "B"); sample(12000, "C");
        var gap = new yggdrasil.bifrost.core.command.LedgerAudit.Gap(T0.plusMillis(1040), T0.plusMillis(7000));
        assertEquals(List.of("A>B undecided ledger-incomplete", "B>C not-in-ledger"),
                verdicts(judged(new LedgerRecord(List.of(new LedgerRecord.Chain("g", "e", null, events, LedgerRecord.SEALED, List.of(gap)))))));
    }
    private TagHistory.Result judged(LedgerRecord record) throws Exception {
        Path file = tmp.resolve("samples" + System.nanoTime() + ".jsonl");
        Files.write(file, messages);
        TagDeclarations tags = new TagDeclarations(releases);
        return new TagHistory(tags, record, Samples.load(List.of(file), tags, Set.of(NODE))).of(NODE);
    }
}
