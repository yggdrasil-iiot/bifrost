package yggdrasil.bifrost.core.command;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.List;

/**
 * The one step a person does before an edge keeps a sealed ledger: make its key, check what is there, and sign the first
 * head. The edge itself never makes a first head, so a ledger that was deleted together with its head is refused, not begun
 * again. The edge must be stopped.
 *
 * <p>Sealing a ledger that already has entries vouches for them as they are now: entries lost before are not found. Accepting
 * a loss vouches for what is left in the same way, so hold it against the witness first; the head it no longer matched is
 * kept beside it. Commands whose reservation may be among the lost entries are refused from then on.
 */
public final class LedgerSeal {
    private LedgerSeal() {}

    /** {@code acceptedLoss} is null, or why entries the head counts are gone for good; it becomes an entry of its own. */
    public record Sealed(String registration, long seq, long lost) {}

    public static Sealed seal(Path identity, Path root, String group, String edge, String acceptedLoss, Clock clock) throws IOException {
        Path dir = CommandLedger.directory(root, group, edge);
        long lost;
        LedgerKey key;
        try (var held = CommandLedger.hold(dir)) {
            LedgerHead old = LedgerHead.read(dir.resolve(LedgerHead.FILE));
            key = LedgerKey.loadOrCreate(identity, group, edge);
            if (old == null && acceptedLoss != null) throw new LedgerUntrusted("command.ledger.head-missing");
            if (old != null && acceptedLoss == null) throw new LedgerUntrusted("command.ledger.already-sealed");
            if (old != null && !key.own().verifies(old)) throw new LedgerUntrusted("command.ledger.head-signature");
            Instant floor = old == null ? clock.instant() : Instant.parse(old.floor());
            if (old != null && old.reservedFrom() != null) floor = later(floor, old.reservedFrom());
            List<String> days = LedgerSegments.days(dir);
            String prev = null, first = null;
            long count = 0;
            LedgerSegments.Segment last = null;
            for (String day : days) {
                LedgerSegments.Segment s = LedgerSegments.read(dir, day, true);
                LedgerSegments.chained(s, prev);
                if (s.torn()) {
                    if (!day.equals(days.get(days.size() - 1))) throw new LedgerUntrusted("command.chain.unparseable-line");
                    CommandLedger.finish(dir, s);
                    s = LedgerSegments.read(dir, day, true);
                }
                if (s.entries().isEmpty()) {
                    Files.delete(LedgerSegments.file(dir, day));
                    continue;
                }
                for (CommandLedgerEntry e : s.entries()) {
                    if (!group.equals(e.event().group()) || !edge.equals(e.event().edge())) throw new LedgerUntrusted("command.ledger.head-other-edge");
                    if (CommandLedger.RESERVED.equals(e.event().outcome()) && old == null) floor = later(floor, e.event().at());
                    if (LedgerAudit.RESEAL.equals(e.event().phase())) count += Long.parseLong(e.event().value());
                }
                if (first == null) first = s.first();
                prev = s.tail(s.entries().size());
                count += s.entries().size();
                last = s;
            }
            // Without the earliest days nothing but the head's own segment can be counted.
            lost = old == null ? 0 : Math.max(0, first == null || CommandChain.GENESIS.equals(first) ? old.seq() - count
                    : last.day().equals(old.segment()) ? old.entries() - last.entries().size() : old.entries());
            long seq = old == null ? count : Math.max(old.seq(), count);
            LedgerHead head = LedgerHead.signed(key, group, edge, last == null ? null : last.day(), last == null ? 0 : last.entries().size(),
                    last == null ? 0 : last.whole(), seq, last == null ? CommandChain.GENESIS : prev,
                    old == null ? null : old.reservedFrom(), floor.toString());
            if (old != null) Files.write(dir.resolve("ledger.head.replaced-" + old.seq()), old.json());
            CommandLedger.put(dir.resolve(LedgerHead.NEXT), head.json(), dir);
            CommandLedger.promote(dir);
        }
        try (CommandLedger ledger = new CommandLedger(root, clock, key)) {
            ledger.open(group, edge);
            if (acceptedLoss != null) {
                ledger.append(new CommandEvent(group, edge, null, null, null, String.valueOf(lost), null, LedgerAudit.RESEAL, "loss-accepted", acceptedLoss,
                        clock.instant().toString()));
            }
        }
        return sealed(key, dir, lost);
    }

    /** Give the edge a new key. The registry needs the printed line beside the old one, before the edge is started again. */
    public static Sealed rotate(Path identity, Path root, String group, String edge) throws IOException {
        Path dir = CommandLedger.directory(root, group, edge);
        try (var held = CommandLedger.hold(dir)) {
            LedgerHead head = LedgerHead.read(dir.resolve(LedgerHead.FILE));
            if (head == null) throw new LedgerUntrusted("command.ledger.head-missing");
            // Two changes without an entry between them would leave a head that neither key in the folder signed.
            if (LedgerKey.exists(identity) && !LedgerKey.load(identity, group, edge).verifies(head.preimage(), head.sig())) throw new LedgerUntrusted("command.ledger.head-signature");
            LedgerKey key = LedgerKey.rotate(identity, group, edge);
            return sealed(key, dir, 0);
        }
    }

    private static Instant later(Instant a, String b) { return Instant.parse(b).isAfter(a) ? Instant.parse(b) : a; }

    private static Sealed sealed(LedgerKey key, Path dir, long lost) throws IOException {
        return new Sealed(key.registration(), LedgerHead.read(dir.resolve(LedgerHead.FILE)).seq(), lost);
    }
}
