package yggdrasil.bifrost.core.command;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import yggdrasil.bifrost.core.activation.FileAnchorStore;

/** A ledger whose end is signed: what its loss does to the edge, to the reservations, and to whoever reads it. */
class SealedLedgerTest {
    private static final String GROUP = "Bifrost:Line2", EDGE = "joining-edge", MIDNIGHT = "2026-12-27T00:00:00Z";
    @TempDir Path tmp;
    private Path root, keys, registry, dir;
    private final Hands clock = new Hands();

    private static final class Hands extends Clock {
        Instant now = Instant.parse("2026-12-26T12:00:00Z");
        void at(String t) { now = Instant.parse(t); }
        @Override public Instant instant() { return now; }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId z) { return this; }
    }

    @BeforeEach void seal() throws Exception {
        root = tmp.resolve("ledger");
        keys = tmp.resolve("keys");
        registry = tmp.resolve("registry");
        dir = CommandLedger.directory(root, GROUP, EDGE);
        register(LedgerSeal.seal(keys, root, GROUP, EDGE, null, clock).registration());
        clock.at("2026-12-26T12:01:00Z");
    }

    private void register(String line) throws IOException {
        Files.createDirectories(registry.resolve("identity"));
        Files.writeString(registry.resolve("identity/edge-keys.jsonl"), line + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    private CommandLedger edge() throws IOException { return new CommandLedger(root, clock, LedgerKey.load(keys, GROUP, EDGE)); }
    private CommandEvent event(String id, String phase, String outcome) {
        return new CommandEvent(GROUP, EDGE, id, "line-controller", "m", "P1", "String", phase, outcome, null, clock.now.toString());
    }
    private boolean command(CommandLedger l, String id, String from) throws IOException {
        boolean fresh = l.reserve(event(id, CommandEvent.INTENT, CommandLedger.RESERVED), Instant.parse(from));
        if (fresh) l.append(event(id, CommandEvent.OUTCOME, "applied"));
        return fresh;
    }
    private boolean command(CommandLedger l, String id) throws IOException { return command(l, id, clock.now.minusSeconds(5).toString()); }
    /** The rule a restarted edge refuses its next command with. */
    private String refused() throws IOException {
        try (CommandLedger l = edge()) {
            String rule = assertThrows(LedgerUntrusted.class, () -> command(l, "next")).getMessage();
            assertThrows(LedgerUntrusted.class, () -> l.append(event("next", CommandEvent.INTENT, "denied")));
            return rule;
        }
    }
    private Path file(String day) { return dir.resolve(day + ".jsonl"); }
    private Path today() { return file("2026-12-26"); }
    private void cut(Path f, int lines) throws IOException {
        List<String> all = Files.readAllLines(f);
        Files.write(f, all.subList(0, all.size() - lines));
        // Files.write ends lines as the platform does; the ledger ends them with a line feed.
        Files.writeString(f, Files.readString(f).replace("\r\n", "\n"));
    }
    private LedgerAudit audit() throws IOException { return LedgerAudit.of(dir, registry); }

    @Test void a_restarted_edge_goes_on_where_it_stopped() throws Exception {
        try (CommandLedger l = edge()) { assertTrue(command(l, "a")); assertTrue(command(l, "b")); }
        try (CommandLedger l = edge()) {
            assertFalse(command(l, "a"));
            assertTrue(command(l, "c"));
            assertNull(l.fault());
        }
        LedgerAudit a = audit();
        assertEquals(List.of(6L, 6, 0L, 0), List.of(a.head().seq(), a.events().size(), a.missing(), a.later()));
        assertNull(a.finding());
    }

    @ParameterizedTest @ValueSource(ints = {1, 2, 3, 4})
    void a_lost_end_refuses_every_command_and_the_chain_alone_does_not_see_it(int lines) throws Exception {
        try (CommandLedger l = edge()) { command(l, "a"); command(l, "b"); }
        cut(today(), lines);
        assertTrue(CommandChain.verify(LedgerSegments.read(dir, "2026-12-26", true).entries(), CommandChain.GENESIS).intact(), "nothing left is wrong");
        assertEquals("command.ledger.behind-head", refused());
        assertEquals(lines, audit().missing());
        assertEquals(4 - lines, Files.readAllLines(today()).size(), "a refusal writes nothing");
    }

    /** The control: the same loss in a ledger without a head gives the command a second run. */
    @Test void without_a_head_the_same_loss_frees_the_reservation() throws Exception {
        Path other = tmp.resolve("unsealed");
        CommandLedger l = new CommandLedger(other, clock);
        assertTrue(command(l, "a"));
        cut(CommandLedger.directory(other, GROUP, EDGE).resolve("2026-12-26.jsonl"), 2);
        assertFalse(command(l, "a"), "the process that made it still knows");
        assertTrue(command(new CommandLedger(other, clock), "a"), "a restarted one does not");
    }

    @Test void a_deleted_file_head_or_folder_is_not_a_new_ledger() throws Exception {
        try (CommandLedger l = edge()) { command(l, "a"); }
        byte[] entries = Files.readAllBytes(today()), head = Files.readAllBytes(dir.resolve("ledger.head"));
        Files.delete(today());
        assertEquals("command.ledger.behind-head", refused());
        Files.delete(dir.resolve("ledger.head"));
        assertEquals("command.ledger.head-missing", refused());
        Files.write(today(), entries);
        assertEquals("command.ledger.head-missing", refused());
        
        Files.write(dir.resolve("ledger.head"), head);
        try (CommandLedger l = edge()) { assertFalse(command(l, "a")); }
        assertThrows(LedgerUntrusted.class, () -> new CommandLedger(root, clock).tailHash(GROUP, EDGE), "switching the head off does not get past it");
    }

    @Test void a_rewritten_ledger_an_added_entry_and_a_foreign_head_are_refused() throws Exception {
        try (CommandLedger l = edge()) { command(l, "a"); command(l, "b"); }
        String good = Files.readString(today()), head = Files.readString(dir.resolve("ledger.head"));
        List<CommandLedgerEntry> old = LedgerSegments.read(dir, "2026-12-26", true).entries();
        StringBuilder again = new StringBuilder();
        String prev = CommandChain.GENESIS;
        var json = yggdrasil.bifrost.core.schema.JsonMapperFactory.create();
        for (CommandLedgerEntry e : old) {
            CommandEvent x = e.event(), y = new CommandEvent(x.group(), x.edge(), x.cmdId().equals("a") ? "z" : x.cmdId(), x.subject(), x.command(), x.value(), x.type(), x.phase(), x.outcome(), x.reason(), x.at());
            String hash = CommandChain.entryHash(y, prev);
            again.append(json.writeValueAsString(new CommandLedgerEntry(y, prev, hash))).append('\n');
            prev = hash;
        }
        Files.writeString(today(), again);
        assertEquals("command.ledger.tail-mismatch", refused());
        assertEquals("command.ledger.tail-mismatch", audit().finding());
        CommandEvent forged = event("x", CommandEvent.INTENT, "denied");
        String tail = old.get(3).entryHash();
        Files.writeString(today(), good + json.writeValueAsString(new CommandLedgerEntry(forged, tail, CommandChain.entryHash(forged, tail))) + "\n");
        assertEquals("command.ledger.ahead-of-head", refused());
        assertEquals(1, audit().later(), "a copy may be newer than its head; the edge's own files may not");
        Files.writeString(today(), good);
        Files.writeString(dir.resolve("ledger.head"), head.replace("\"seq\":4", "\"seq\":5"));
        assertEquals("command.ledger.head-signature", refused());
        Files.writeString(dir.resolve("ledger.head"), "");
        assertEquals("command.ledger.head-unreadable", refused());
    }

    /** Every point at which the power can go, for an entry in the current file and for the first one of a day. */
    @ParameterizedTest @ValueSource(booleans = {false, true})
    void a_power_loss_at_any_step_never_locks_the_edge_out(boolean newDay) throws Exception {
        try (CommandLedger l = edge()) { command(l, "a"); }
        if (newDay) clock.at("2026-12-27T00:03:00Z");
        Path before = tmp.resolve("before"), after = tmp.resolve("after"), f = newDay ? file("2026-12-27") : today();
        copy(dir, before);
        try (CommandLedger l = edge()) { l.reserve(event("b", CommandEvent.INTENT, CommandLedger.RESERVED), clock.now.minusSeconds(5)); }
        copy(dir, after);
        byte[] next = Files.readAllBytes(after.resolve("ledger.head")), whole = Files.readAllBytes(after.resolve(f.getFileName())),
                had = newDay ? new byte[0] : Files.readAllBytes(before.resolve(f.getFileName()));
        List<byte[]> files = new ArrayList<>();
        for (int n = newDay ? 0 : had.length; n < whole.length; n += 37) files.add(java.util.Arrays.copyOf(whole, n));
        files.add(java.util.Arrays.copyOf(whole, whole.length - 1));
        files.add(java.util.Arrays.copyOf(had, whole.length));           // the length arrived, the content did not
        byte[] half = java.util.Arrays.copyOf(had, whole.length);
        half[whole.length - 1] = '\n';                                    // nor did the first block, only the last
        files.add(half);
        for (byte[] torn : files) {
            copy(before, dir);
            Files.write(dir.resolve("ledger.head.next"), next);
            Files.write(f, torn);
            recovers("b", true);
        }
        copy(before, dir);
        Files.write(dir.resolve("ledger.head.next"), java.util.Arrays.copyOf(next, 40));
        recovers("b", true);                                              // the next head was not complete: nothing followed it
        copy(before, dir);
        Files.write(dir.resolve("ledger.head.next"), next);
        Files.write(f, whole);
        recovers("b", false);                                             // the entry is there: it reserves
        copy(before, dir);
        Files.write(f, whole);
        assertEquals("command.ledger.ahead-of-head", refused(), "without the edge's word for it, an added entry is an added entry");
    }

    private void recovers(String id, boolean free) throws Exception {
        try (CommandLedger l = edge()) {
            assertFalse(command(l, "a", "2026-12-26T12:00:30Z"), "the earlier reservation stands");
            assertEquals(free, command(l, id));
            assertTrue(command(l, "later"));
        }
        assertNull(audit().finding());
        assertEquals(0, audit().later());
    }

    private static void copy(Path from, Path to) throws IOException {
        Files.createDirectories(to);
        try (var old = Files.list(to)) { for (Path p : old.toList()) Files.delete(p); }
        try (var files = Files.list(from)) {
            for (Path p : files.toList()) if (!p.getFileName().toString().equals("ledger.lock")) Files.copy(p, to.resolve(p.getFileName()), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    @Test void a_file_cut_or_put_back_while_the_edge_runs_stops_the_next_command() throws Exception {
        try (CommandLedger l = edge()) {
            command(l, "a");
            byte[] entries = Files.readAllBytes(today()), head = Files.readAllBytes(dir.resolve("ledger.head"));
            command(l, "b");
            byte[] now = Files.readAllBytes(today()), nowHead = Files.readAllBytes(dir.resolve("ledger.head"));
            Files.write(today(), entries);
            assertEquals("command.ledger.behind-head", assertThrows(LedgerUntrusted.class, () -> command(l, "c")).getMessage());
            assertEquals("command.ledger.behind-head", l.fault());
            Files.write(dir.resolve("ledger.head"), head);
            assertEquals("command.ledger.rolled-back", assertThrows(LedgerUntrusted.class, () -> command(l, "b")).getMessage(), "files and head agree, but not with this process");
            Files.write(today(), now);
            Files.write(dir.resolve("ledger.head"), nowHead);
            assertFalse(command(l, "b"));
            assertTrue(command(l, "c"), "put right, it goes on without a restart");
            assertNull(l.fault());
        }
    }

    @Test void put_back_together_the_edge_cannot_tell_and_a_witness_can() throws Exception {
        FileAnchorStore witness = new FileAnchorStore(tmp.resolve("witness"));
        try (CommandLedger l = edge()) { command(l, "a"); }
        copy(dir, tmp.resolve("old"));
        try (CommandLedger l = edge()) { command(l, "b"); }
        assertNull(audit().witness(witness));
        assertNull(audit().witness(witness), "seeing the same again is no finding");
        copy(tmp.resolve("old"), dir);
        clock.at("2026-12-26T12:01:03Z");
        try (CommandLedger l = edge()) { assertTrue(command(l, "b"), "the limit: a second run, and nothing at the edge says so"); }
        assertEquals("command.ledger.rewritten", audit().witness(witness));
        copy(tmp.resolve("old"), dir);
        assertEquals("command.ledger.rolled-back", audit().witness(witness));
    }

    @Test void an_accepted_loss_is_an_entry_and_no_lost_reservation_runs_again() throws Exception {
        FileAnchorStore witness = new FileAnchorStore(tmp.resolve("witness"));
        try (CommandLedger l = edge()) {
            command(l, "a");
            clock.at("2026-12-26T12:05:00Z");
            command(l, "b", "2026-12-26T12:04:00Z");
        }
        assertNull(audit().witness(witness));
        cut(today(), 2);
        // The clock was put back meanwhile. What counts is the last validity the head knows, not the time of the repair.
        clock.at("2026-12-26T12:03:00Z");
        assertThrows(LedgerUntrusted.class, () -> LedgerSeal.seal(keys, root, GROUP, EDGE, null, clock), "a loss is not sealed over silently");
        assertEquals(2, LedgerSeal.seal(keys, root, GROUP, EDGE, "disk replaced", clock).lost());
        clock.at("2026-12-26T12:06:00Z");
        try (CommandLedger l = edge()) {
            assertEquals("command.ledger.before-seal", assertThrows(LedgerUntrusted.class, () -> command(l, "b", "2026-12-26T12:04:00Z")).getMessage());
            assertTrue(command(l, "c", "2026-12-26T12:04:01Z"));
        }
        clock.at("2026-12-27T00:01:00Z");
        try (CommandLedger l = edge()) { command(l, "d"); }
        try (CommandLedger l = edge()) { assertThrows(LedgerUntrusted.class, () -> command(l, "b", "2026-12-26T12:04:00Z"), "a day and a restart later too"); }
        LedgerAudit a = audit();
        assertNull(a.finding());
        assertEquals(1, a.gaps().size());
        assertEquals(9, a.head().seq(), "two entries, two lost, the note, and two commands");
        assertEquals("command.ledger.loss-accepted", a.witness(witness), "said once");
        assertNull(audit().witness(witness));
    }

    @Test void a_renamed_or_deleted_earlier_day_does_not_hide_its_reservations() throws Exception {
        clock.at("2026-12-26T23:59:00Z");
        try (CommandLedger l = edge()) { command(l, "a", "2026-12-26T23:58:00Z"); }
        clock.at("2026-12-27T00:01:00Z");
        try (CommandLedger l = edge()) { command(l, "b"); }
        try (CommandLedger l = edge()) { assertFalse(command(l, "a", "2026-12-26T23:58:00Z")); }
        Files.move(today(), file("2026-12-25"));
        try (CommandLedger l = edge()) {
            assertEquals("command.ledger.day-mismatch", assertThrows(LedgerUntrusted.class, () -> command(l, "a", "2026-12-26T23:58:00Z")).getMessage());
        }
        Files.delete(file("2026-12-25"));
        try (CommandLedger l = edge()) {
            assertEquals("command.ledger.earlier-days-missing", assertThrows(LedgerUntrusted.class, () -> command(l, "a", "2026-12-26T23:58:00Z")).getMessage());
        }
    }

    @Test void a_clock_that_goes_back_neither_forks_the_chain_nor_hides_a_reservation() throws Exception {
        clock.at("2026-12-27T00:00:01Z");
        CommandEvent e = event("a", CommandEvent.INTENT, CommandLedger.RESERVED);
        try (CommandLedger l = edge()) {
            clock.at("2026-12-26T23:59:59Z");
            assertTrue(l.reserve(e, Instant.parse(MIDNIGHT)));
            assertTrue(command(l, "b"));
        }
        assertEquals(List.of("2026-12-27"), LedgerSegments.days(dir));
        try (CommandLedger l = edge()) { assertFalse(command(l, "a", MIDNIGHT)); }
        assertNull(audit().finding());
    }

    @Test void an_old_ledger_is_sealed_as_it_is_and_its_reservations_are_not_relied_on() throws Exception {
        Path old = tmp.resolve("old"), at = CommandLedger.directory(old, GROUP, EDGE);
        command(new CommandLedger(old, clock), "a");
        Files.write(at.resolve("2026-12-26.jsonl"), Files.readString(at.resolve("2026-12-26.jsonl")).stripTrailing().getBytes());
        LedgerSeal.Sealed s = LedgerSeal.seal(tmp.resolve("old-keys"), old, GROUP, EDGE, null, clock);
        assertEquals(2, s.seq(), "the last line only lacked its line feed");
        try (CommandLedger l = new CommandLedger(old, clock, LedgerKey.load(tmp.resolve("old-keys"), GROUP, EDGE))) {
            assertThrows(LedgerUntrusted.class, () -> command(l, "a", "2026-12-26T12:00:59Z"));
            clock.at("2026-12-26T12:02:00Z");
            assertTrue(command(l, "b"));
        }
        assertEquals(4, LedgerSegments.read(at, "2026-12-26", true).entries().size());
    }

    @Test void one_writer_and_no_sealing_under_it() throws Exception {
        try (CommandLedger l = edge(); CommandLedger second = edge()) {
            command(l, "a");
            assertThrows(CommandLedger.LedgerInUse.class, () -> command(second, "b"));
            assertThrows(CommandLedger.LedgerInUse.class, () -> LedgerSeal.seal(keys, root, GROUP, EDGE, "x", clock));
        }
        try (CommandLedger l = edge()) { assertTrue(command(l, "b")); }
    }

    @Test void a_new_key_takes_over_and_the_old_one_still_reads_what_it_signed() throws Exception {
        try (CommandLedger l = edge()) { command(l, "a"); }
        String line = LedgerSeal.rotate(keys, root, GROUP, EDGE).registration();
        assertNull(audit().finding(), "the head is still the first key's");
        assertThrows(LedgerUntrusted.class, () -> LedgerSeal.rotate(keys, root, GROUP, EDGE), "not twice without an entry between");
        try (CommandLedger l = edge()) { assertFalse(command(l, "a")); command(l, "b"); }
        assertEquals("command.ledger.head-signature", assertThrows(LedgerUntrusted.class, this::audit).getMessage(), "not registered yet");
        register(line);
        assertNull(audit().finding());
    }

    @Test void an_edge_ledger_key_approves_nothing() throws Exception {
        assertTrue(yggdrasil.bifrost.core.identity.AuthorizedKeys.load(registry).declaredFor(LedgerKey.principal(GROUP, EDGE)).isEmpty());
        assertThrows(LedgerUntrusted.class, () -> LedgerKey.load(keys, GROUP, "another-edge"));
    }

    @Test void a_command_reads_no_file_however_long_the_day_was() throws Exception {
        try (CommandLedger l = edge()) {
            for (int i = 0; i < 300; i++) assertTrue(command(l, "c" + i));
            assertEquals(0, l.segmentReads());
        }
        try (CommandLedger l = edge()) {
            assertFalse(command(l, "c0", "2026-12-26T12:00:30Z"));
            for (int i = 0; i < 20; i++) assertTrue(command(l, "d" + i));
            assertEquals(1, l.segmentReads(), "once, at the start");
        }
    }
}
