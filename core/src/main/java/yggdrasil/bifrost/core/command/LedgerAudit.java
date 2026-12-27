package yggdrasil.bifrost.core.command;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import yggdrasil.bifrost.core.activation.AnchorRecord;
import yggdrasil.bifrost.core.activation.AnchorStore;

/**
 * One edge's whole command ledger, read back by somebody who is not the edge: every entry in order, and what its head says
 * about the end. Reads only; a copy taken while the edge runs may hold entries later than its head, which is not a finding.
 *
 * @param finding null, or the rule the files and the head broke. {@code command.ledger.behind-head} is the loss of the end:
 *                what is left is still an unbroken chain
 * @param missing how many entries the head counts that are not there
 * @param later   how many entries follow the head
 * @param first   what the first entry links to: GENESIS, unless earlier days were left out of the copy
 */
public record LedgerAudit(LedgerHead head, String finding, long missing, int later, String first, List<CommandEvent> events, List<String> hashes) {
    static final String BEHIND = "command.ledger.behind-head", AHEAD = "command.ledger.ahead-of-head", TAIL = "command.ledger.tail-mismatch";
    /** The phase of the entry that says entries were lost and who accepted it. */
    public static final String RESEAL = "reseal";

    /** Read {@code dir}, whose name is an edge's; the head must be signed by a key {@code registry} lists for that edge. */
    public static LedgerAudit of(Path dir, Path registry) throws IOException { return of(dir, LedgerKey.registered(registry)); }

    static LedgerAudit of(Path dir, LedgerKey.Verifier keys) throws IOException {
        // The head first: what the edge appends between the two reads then shows as later, never as missing.
        LedgerHead head = LedgerHead.read(dir.resolve(LedgerHead.FILE));
        List<CommandEvent> events = new ArrayList<>();
        List<String> hashes = new ArrayList<>();
        String prev = null, first = null, finding = null;
        LedgerSegments.Segment last = null, at = null;
        List<String> days = LedgerSegments.days(dir);
        int later = 0;
        for (String day : days) {
            boolean newest = day.equals(days.get(days.size() - 1));
            LedgerSegments.Segment s = LedgerSegments.read(dir, day, true);
            LedgerSegments.chained(s, prev);
            // Only the newest file can be caught in the middle of an append, and only an edge that signs says where it ended.
            if (s.torn() && !(newest && head != null)) {
                CommandLedgerEntry whole = newest ? LedgerSegments.unended(LedgerSegments.file(dir, day), s) : null;
                if (whole == null) throw new LedgerUntrusted("command.chain.unparseable-line");
                s.entries().add(whole);
            }
            if (s.entries().isEmpty()) continue;
            if (first == null) first = s.first();
            prev = s.tail(s.entries().size());
            for (CommandLedgerEntry e : s.entries()) {
                events.add(e.event());
                hashes.add(e.entryHash());
            }
            if (head != null && day.equals(head.segment())) at = s;
            else if (at != null || head != null && head.segment() == null) later += s.entries().size();
            last = s;
        }
        long missing = 0;
        if (head != null) {
            if (!keys.verifies(head)) throw new LedgerUntrusted("command.ledger.head-signature");
            for (CommandEvent e : events) if (!head.group().equals(e.group()) || !head.edge().equals(e.edge())) throw new LedgerUntrusted("command.ledger.head-other-edge");
            finding = compare(head, at != null ? at : last != null && later == 0 ? last : null);
            if (AHEAD.equals(finding) && at == null && head.segment() != null) finding = BEHIND;  // later days are here, its own is not
            if (AHEAD.equals(finding)) {
                later += at == null ? 0 : at.entries().size() - head.entries();
                finding = null;
            }
            if (BEHIND.equals(finding)) missing = at == null ? head.entries() : head.entries() - at.entries().size();
        }
        return new LedgerAudit(head, finding, missing, later, first, events, hashes);
    }

    /** Null when {@code last}, the newest segment, ends where the head says; null for {@code last} is a ledger without an entry. */
    static String compare(LedgerHead head, LedgerSegments.Segment last) {
        if (head.segment() == null) return last == null ? null : AHEAD;
        if (last == null || last.day().compareTo(head.segment()) < 0) return BEHIND;
        if (last.day().compareTo(head.segment()) > 0) return AHEAD;
        int n = head.entries();
        if (last.size() < head.bytes()) return BEHIND;
        if (n < 1 || last.entries().size() < n || last.ends().get(n - 1) != head.bytes() || !last.tail(n).equals(head.tailEntryHash())) return TAIL;
        return last.size() == head.bytes() ? null : AHEAD;
    }

    public String group() { return head != null ? head.group() : events.isEmpty() ? null : events.get(0).group(); }
    public String edge() { return head != null ? head.edge() : events.isEmpty() ? null : events.get(0).edge(); }
    /** The number of the last entry that is here, on the head's count. */
    private long lastSeq() { return head.seq() - missing + later; }

    /** The times between which entries are known to be lost: null for "until now". */
    public record Gap(Instant from, Instant to) {}

    /** Where this ledger is known to have lost entries: at its end, or where a person accepted a loss. */
    public List<Gap> gaps() {
        List<Gap> out = new ArrayList<>();
        Instant before = Instant.MIN;
        for (CommandEvent e : events) {
            Instant at = Instant.parse(e.at());
            if (RESEAL.equals(e.phase())) out.add(new Gap(before, at));
            before = at;
        }
        if (missing > 0) out.add(new Gap(before, null));
        return out;
    }

    /**
     * Hold this ledger against what a witness outside the edge saw of it last time, then let the witness see it now. A ledger
     * and a head that were put back together to an earlier state agree with each other, but not with the witness.
     *
     * @return null when everything the witness saw is still there, or belongs to earlier days that are not in this copy; else
     *         the rule. The witness then learns nothing, except when a {@link #RESEAL} entry accounts for the loss: that is
     *         reported once
     */
    public String witness(AnchorStore anchors) throws IOException {
        if (head == null) return "command.ledger.head-missing";
        if (finding != null) return finding;
        Path dir = CommandLedger.directory(Path.of(""), group(), edge());
        String target = dir.getParent().getFileName() + "__" + dir.getFileName(), rule = null;
        AnchorRecord seen = anchors.latest(target).orElse(null);
        if (seen != null && seen.seq() > head.seq()) return "command.ledger.rolled-back";
        if (seen != null && seen.seq() > 0) {
            // Count back from the end; a loss a person accepted took its numbers with it.
            long seq = lastSeq();
            int i = events.size() - 1;
            boolean accepted = false;
            for (; i >= 0 && seq > seen.seq(); i--) {
                boolean loss = RESEAL.equals(events.get(i).phase());
                accepted |= loss;
                seq -= 1 + (loss ? Long.parseLong(events.get(i).value()) : 0);
            }
            boolean earlierDays = i < 0 && seq >= seen.seq() && !CommandChain.GENESIS.equals(first);
            if (!earlierDays && (i < 0 || seq != seen.seq() || !hashes.get(i).equals(seen.tailEntryHash()))) {
                if (!accepted) return "command.ledger.rewritten";
                rule = "command.ledger.loss-accepted";
            }
        }
        anchors.record(new AnchorRecord(target, head.seq(), head.tailEntryHash()));
        return rule;
    }
}
