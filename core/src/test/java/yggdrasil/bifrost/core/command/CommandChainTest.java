package yggdrasil.bifrost.core.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

class CommandChainTest {

    private static CommandEvent ev(String cmdId, String subject, String command, String value,
                                   String phase, String outcome, String reason) {
        return new CommandEvent("Bifrost:Line1", "recipe-edge", cmdId, subject,
                command, value, "Double", phase, outcome, reason, "2026-09-08T00:00:00Z");
    }

    private static CommandEvent applied() {
        return ev("c-1", "recipe-writer", "ns=2;s=Recipe/Rpm", "1500.0", "outcome", "applied", null);
    }

    /** Build a chain of n entries, each linked to the previous, starting from expectedPrev. */
    private static List<CommandLedgerEntry> chain(int n, String expectedPrev) {
        List<CommandLedgerEntry> out = new ArrayList<>();
        String prev = expectedPrev;
        for (int i = 0; i < n; i++) {
            CommandEvent e = ev("c-" + i, "recipe-writer", "ns=2;s=Recipe/Rpm", String.valueOf(1500 + i),
                    "outcome", "applied", null);
            String h = CommandChain.entryHash(e, prev);
            out.add(new CommandLedgerEntry(e, prev, h));
            prev = h;
        }
        return out;
    }

    // ----- the preimage binds every field -----

    @Test void every_field_participates_in_the_hash() {
        CommandEvent base = applied();
        String h = CommandChain.entryHash(base, CommandChain.GENESIS);
        // Each variant differs from base in exactly one field.
        List<CommandEvent> variants = List.of(
                new CommandEvent("other", base.edge(), base.cmdId(), base.subject(), base.command(),
                        base.value(), base.type(), base.phase(), base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), "other", base.cmdId(), base.subject(), base.command(),
                        base.value(), base.type(), base.phase(), base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), "other", base.subject(), base.command(),
                        base.value(), base.type(), base.phase(), base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), "other", base.command(),
                        base.value(), base.type(), base.phase(), base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), base.subject(), "other",
                        base.value(), base.type(), base.phase(), base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), base.subject(), base.command(),
                        "other", base.type(), base.phase(), base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), base.subject(), base.command(),
                        base.value(), "other", base.phase(), base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), base.subject(), base.command(),
                        base.value(), base.type(), "other", base.outcome(), base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), base.subject(), base.command(),
                        base.value(), base.type(), base.phase(), "other", base.reason(), base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), base.subject(), base.command(),
                        base.value(), base.type(), base.phase(), base.outcome(), "other", base.at()),
                new CommandEvent(base.group(), base.edge(), base.cmdId(), base.subject(), base.command(),
                        base.value(), base.type(), base.phase(), base.outcome(), base.reason(), "other"));
        for (CommandEvent v : variants) {
            assertNotEquals(h, CommandChain.entryHash(v, CommandChain.GENESIS),
                    "a field is missing from the preimage: " + v);
        }
    }

    private static CommandEvent observing(ObservedValue... values) {
        CommandEvent b = applied();
        return new CommandEvent(b.group(), b.edge(), b.cmdId(), b.subject(), b.command(), b.value(), b.type(),
                b.phase(), b.outcome(), b.reason(), b.at(), List.of(values));
    }

    private static final ObservedValue SEEN = new ObservedValue("nsu=urn:x;s=Rpm", "1200.0", "Double", 0L,
            "2026-12-27T00:00:00Z", "2026-12-27T00:00:01Z", "2026-12-27T00:00:02Z");

    @Test void every_observed_field_participates_in_the_hash() {
        ObservedValue v = SEEN;
        List<CommandEvent> variants = List.of(
                applied(),
                observing(v, v),
                observing(new ObservedValue("other", v.value(), v.dataType(), v.statusCode(), v.sourceTimestamp(), v.serverTimestamp(), v.readAt())),
                observing(new ObservedValue(v.node(), "other", v.dataType(), v.statusCode(), v.sourceTimestamp(), v.serverTimestamp(), v.readAt())),
                observing(new ObservedValue(v.node(), v.value(), "other", v.statusCode(), v.sourceTimestamp(), v.serverTimestamp(), v.readAt())),
                observing(new ObservedValue(v.node(), v.value(), v.dataType(), 1L, v.sourceTimestamp(), v.serverTimestamp(), v.readAt())),
                observing(new ObservedValue(v.node(), v.value(), v.dataType(), null, v.sourceTimestamp(), v.serverTimestamp(), v.readAt())),
                observing(new ObservedValue(v.node(), v.value(), v.dataType(), v.statusCode(), "other", v.serverTimestamp(), v.readAt())),
                observing(new ObservedValue(v.node(), v.value(), v.dataType(), v.statusCode(), v.sourceTimestamp(), "other", v.readAt())),
                observing(new ObservedValue(v.node(), v.value(), v.dataType(), v.statusCode(), v.sourceTimestamp(), v.serverTimestamp(), "other")));
        String h = CommandChain.entryHash(observing(v), CommandChain.GENESIS);
        for (CommandEvent e : variants) {
            assertNotEquals(h, CommandChain.entryHash(e, CommandChain.GENESIS), "not covered by the hash: " + e);
        }
    }

    /** The text of a tag comes from the plant, so it may hold whatever the other fields may not. */
    @Test void a_plant_value_cannot_imitate_a_field_boundary() {
        String sep = CommandChain.preimage(applied(), CommandChain.GENESIS).substring("Bifrost:Line1".length(), "Bifrost:Line1".length() + 1);
        CommandEvent one = observing(new ObservedValue("n", "a" + sep + "1:b", null, 0L, null, null, "t"));
        CommandEvent other = observing(new ObservedValue("n", "a", "b", 0L, null, null, "t"));
        assertNotEquals(CommandChain.preimage(one, CommandChain.GENESIS), CommandChain.preimage(other, CommandChain.GENESIS));
        assertNotEquals(CommandChain.entryHash(observing(new ObservedValue("n", "-", null, 0L, null, null, "t")), CommandChain.GENESIS),
                CommandChain.entryHash(observing(new ObservedValue("n", null, null, 0L, null, null, "t")), CommandChain.GENESIS));
    }

    /** A segment an earlier Heimdall wrote: the field did not exist, and its hashes must still come out the same. */
    @Test void a_ledger_written_before_observed_values_still_verifies_and_continues() throws Exception {
        var mapper = yggdrasil.bifrost.core.schema.JsonMapperFactory.create();
        List<CommandLedgerEntry> old = new ArrayList<>();
        try (var in = CommandChainTest.class.getResourceAsStream("/legacy-ledger/commands/joining-edge-cmd.jsonl")) {
            for (String line : new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).lines().toList()) {
                old.add(mapper.readValue(line, CommandLedgerEntry.class));
            }
        }
        assertEquals(4, old.size());
        assertTrue(CommandChain.verify(old, CommandChain.GENESIS).intact());

        String tail = old.get(3).entryHash();
        CommandLedgerEntry next = new CommandLedgerEntry(observing(SEEN), tail, CommandChain.entryHash(observing(SEEN), tail));
        CommandLedgerEntry read = mapper.readValue(mapper.writeValueAsString(next), CommandLedgerEntry.class);
        assertEquals(next, read);
        old.add(read);
        assertTrue(CommandChain.verify(old, CommandChain.GENESIS).intact());

        old.set(4, new CommandLedgerEntry(applied(), tail, next.entryHash()));
        assertEquals(4, CommandChain.verify(old, CommandChain.GENESIS).brokenIndex(), "removing what was observed must show");
    }

    /** All four nullable fields get the sentinel, and null is distinguishable from the literal. */
    @Test void nullable_fields_are_distinguishable_from_the_literal_string() {
        // subject, reason, cmdId and value are all nullable in practice - cmdId comes from the
        // payload uuid, which the bridge does not require unless R1's bar is on, and value comes
        // straight off a metric that may carry none.
        CommandEvent withNulls = ev(null, null, "ns=2;s=Recipe/Rpm", null, "intent", "pending", null);
        CommandEvent withLiterals = ev("null", "null", "ns=2;s=Recipe/Rpm", "null", "intent", "pending", "null");
        assertNotEquals(CommandChain.entryHash(withNulls, CommandChain.GENESIS),
                CommandChain.entryHash(withLiterals, CommandChain.GENESIS));
    }

    @Test void field_boundaries_are_not_ambiguous() {
        assertNotEquals(
                CommandChain.preimage(ev("a", "b", "c", "1", "intent", "pending", null), CommandChain.GENESIS),
                CommandChain.preimage(ev("ab", "", "c", "1", "intent", "pending", null), CommandChain.GENESIS));
    }

    // ----- verification -----

    @Test void an_intact_chain_verifies() {
        assertTrue(CommandChain.verify(chain(5, CommandChain.GENESIS), CommandChain.GENESIS).intact());
    }

    @Test void an_edited_entry_is_reported_at_its_index() {
        List<CommandLedgerEntry> c = new ArrayList<>(chain(5, CommandChain.GENESIS));
        CommandLedgerEntry third = c.get(2);
        CommandEvent tampered = new CommandEvent(third.event().group(), third.event().edge(),
                third.event().cmdId(), third.event().subject(), third.event().command(),
                "9999.0", third.event().type(), third.event().phase(), third.event().outcome(),
                third.event().reason(), third.event().at());
        c.set(2, new CommandLedgerEntry(tampered, third.prevHash(), third.entryHash()));
        CommandChainVerdict v = CommandChain.verify(c, CommandChain.GENESIS);
        assertFalse(v.intact());
        assertEquals(2, v.brokenIndex());
    }

    /**
     * Segments are linked by tail hash, not restarted at genesis: without that, any segment -
     * including the current one - could be deleted or rewritten from genesis with nothing to
     * contradict it.
     */
    @Test void a_segment_verifies_against_its_expected_predecessor() {
        String prevTail = "a".repeat(64);
        List<CommandLedgerEntry> seg = chain(3, prevTail);
        assertTrue(CommandChain.verify(seg, prevTail).intact());
        assertFalse(CommandChain.verify(seg, CommandChain.GENESIS).intact(),
                "a segment must not verify against the wrong predecessor");
    }

    /**
     * <b>Truncation is NOT detected, and this test exists to document that rather than let it be
     * discovered.</b> Deleting trailing entries leaves genesis, every self-hash and every prev-link
     * satisfied. That is the T4 limit the activation ladder closes with a signed head and an
     * external anchor, and R2 declines both - so the docs must say so, and here is the proof they
     * are telling the truth.
     */
    @Test void truncation_is_NOT_detected_which_is_the_limit_of_a_chain() {
        List<CommandLedgerEntry> full = chain(5, CommandChain.GENESIS);
        List<CommandLedgerEntry> truncated = new ArrayList<>(full.subList(0, 3));
        assertTrue(CommandChain.verify(truncated, CommandChain.GENESIS).intact(),
                "if this ever fails, the chain gained a property the docs do not claim - update them");
    }
}
