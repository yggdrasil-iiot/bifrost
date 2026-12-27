package yggdrasil.bifrost.core.command;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.ObjectMapper;

import yggdrasil.bifrost.core.schema.JsonMapperFactory;

/**
 * The append-only, hash-chained record of runtime commands, segmented one file per UTC day per edge.
 *
 * <p><b>{@code append} is synchronized, and that is not defensive.</b> It links to the tail and then writes. R0 spread the
 * apply path across four {@code CommandExecutor} stripes, so two commands genuinely arrive at once; without the lock they
 * produce two entries claiming the same {@code prevHash}, a chain broken by the ledger itself.
 *
 * <p><b>Segments are linked, not restarted.</b> A new day's first entry carries the previous segment's tail hash. Restarting
 * each segment at {@link CommandChain#GENESIS} would let any segment be deleted or rewritten end to end with nothing to
 * contradict it. The ledger never goes back to an earlier day either: when the clock does, entries stay in the last segment.
 *
 * <p><b>A Method command's intent is also its replay reservation.</b> {@link #reserve} checks for an earlier reservation of
 * the same {@code cmdId} and appends the new one under the same lock, then forces it to disk before returning, so a
 * reservation the edge acted on survives a crash or a restart. Only an intent whose outcome is {@link #RESERVED} reserves; a
 * refusal recorded for audit does not.
 *
 * <p><b>What a command costs does not grow with the day.</b> The files are read once, when the ledger is opened; after that
 * the tail and the reservations are in memory, and an append compares the file's length with the one it left. A length
 * somebody else changed makes it read, and check, the file again.
 *
 * <p><b>A sealed ledger also knows where it ends.</b> Constructed with a {@link LedgerKey}, it keeps a signed
 * {@link LedgerHead} beside the segments. The order of each append is: the next head, signed, to {@code ledger.head.next};
 * the entry; the next head over the current one. Each is on the disk before the following one starts. A power loss therefore
 * leaves at most one entry the head does not know, and the edge's own signature in {@code ledger.head.next} says that the
 * entry is its own: {@link #open} finishes the step or takes the unfinished line back. Every other difference between the
 * files and the head is refused with {@link LedgerUntrusted}, and so is every append and reservation after it. The ledger is
 * sealed once, by a person, with {@link LedgerSeal}; a missing head is never taken for a new ledger.
 *
 * <p>What a sealed ledger does not detect on its own: files and head put back together to an earlier state. That takes a
 * witness elsewhere ({@link LedgerAudit}).
 */
public final class CommandLedger implements AutoCloseable {

    static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

    /** The intent outcome that reserves a Method command's {@code cmdId}. */
    public static final String RESERVED = "reserved";
    /** How many days' reservations stay in memory; an earlier window reads the files again. */
    private static final int DAYS_HELD = 2;

    private final Path root;
    private final Clock clock;
    private final LedgerKey key;
    private final ObjectMapper mapper = JsonMapperFactory.create();
    private final Map<Path, State> open = new HashMap<>();
    private final Map<Path, State> last = new HashMap<>();
    private final Map<Path, FileChannel> locks = new HashMap<>();
    private long segmentReads;
    private volatile String fault;

    /** The reservations of one segment, and what its first entry links to. */
    private record Day(String prev, Set<String> reserved) {}

    /** One edge's ledger as this process left it. */
    private static final class State {
        String day;
        int entries;
        long bytes;
        long seq;
        String tail = CommandChain.GENESIS;
        String reservedFrom;
        String floor;
        final TreeMap<String, Day> days = new TreeMap<>();
        /** Without a head: what this process had reserved before somebody changed the file. */
        final TreeMap<String, Set<String>> known = new TreeMap<>();
    }

    /** A ledger without a head: a loss at its end goes unnoticed. */
    public CommandLedger(Path root, Clock clock) { this(root, clock, null); }

    /** A sealed ledger: {@code key} signs the head of the one edge it was made for. */
    public CommandLedger(Path root, Clock clock, LedgerKey key) {
        this.root = root;
        this.clock = clock;
        this.key = key;
    }

    /** {@code <root>/commands/<group>/<edge>}, group/edge folded for the filesystem. */
    public static Path directory(Path root, String group, String edge) {
        return root.resolve("commands").resolve(safe(group)).resolve(safe(edge));
    }

    /** {@code <root>/commands/<group>/<edge>/<yyyy-MM-dd>.jsonl} for today. */
    public Path segment(String group, String edge) {
        return LedgerSegments.file(directory(root, group, edge), DAY.format(clock.instant()));
    }

    /**
     * Read and check this edge's ledger now instead of at its first command. Does nothing when it is open.
     *
     * @throws LedgerUntrusted when the files are not what this edge left
     * @throws IOException     when they cannot be read, or another process holds the sealed ledger
     */
    public synchronized void open(String group, String edge) throws IOException { state(group, edge); }

    /** The rule that found the ledger untrusted when it was last used, null while it is trusted. */
    public String fault() { return fault; }

    /** How many times a segment file was read: once at the start, and never for an ordinary command. */
    synchronized long segmentReads() { return segmentReads; }

    /**
     * Append one event, linked to whatever this edge's chain currently ends with. An intent that lets a command go to the
     * plant is on the disk when this returns; so is every entry of a sealed ledger.
     *
     * @throws IOException when the entry could not be persisted — the caller decides what that means,
     *                     and for an intent entry the edge refuses the command rather than touching
     *                     the plant unrecorded.
     */
    public synchronized void append(CommandEvent e) throws IOException {
        write(e, CommandEvent.INTENT.equals(e.phase()) && "pending".equals(e.outcome()), null);
    }

    /**
     * Reserve a Method command's {@code cmdId}: refuse when this edge already holds a reservation for
     * it in any segment from {@code from}'s day on, otherwise append the intent and force
     * it to disk. The check and the append share this object's lock, so two deliveries of one command
     * cannot both reserve it.
     *
     * @param e    an intent whose outcome is {@link #RESERVED}
     * @param from the earliest instant a reservation for this command could carry - the start of its
     *             validity window
     * @return false when the {@code cmdId} was already reserved; nothing is written then
     * @throws IOException when the segments cannot be read or the entry cannot be made durable
     */
    public synchronized boolean reserve(CommandEvent e, Instant from) throws IOException {
        if (!CommandEvent.INTENT.equals(e.phase()) || !RESERVED.equals(e.outcome()) || e.cmdId() == null) {
            throw new IllegalArgumentException("a reservation is an intent with outcome " + RESERVED + " and a cmdId");
        }
        if (reserved(e.group(), e.edge(), e.cmdId(), from)) {
            return false;
        }
        write(e, true, from);
        return true;
    }

    /**
     * Whether this edge holds a reservation for {@code cmdId} in any segment from {@code from}'s day on, a day the clock has
     * since left included. When the files that could hold one are not all there, that is an IOException and not an absence.
     */
    public synchronized boolean reserved(String group, String edge, String cmdId, Instant from) throws IOException {
        State s = state(group, edge);
        if (s.floor != null && !from.isAfter(Instant.parse(s.floor))) throw new LedgerUntrusted("command.ledger.before-seal");
        String first = DAY.format(from);
        Path dir = directory(root, group, edge);
        // Go back day by day, each one checked against the entry that follows it.
        TreeMap<String, Day> days = s.days;
        while (!days.isEmpty() && days.firstKey().compareTo(first) > 0 && !CommandChain.GENESIS.equals(days.firstEntry().getValue().prev())) {
            String next = days.firstKey(), prev = LedgerSegments.days(dir).stream().filter(d -> d.compareTo(next) < 0).reduce((a, b) -> b).orElse(null);
            if (prev == null) throw refused("command.ledger.earlier-days-missing");
            LedgerSegments.Segment seg = read(dir, prev);
            if (seg.torn() || seg.entries().isEmpty() || !seg.tail(seg.entries().size()).equals(days.firstEntry().getValue().prev())) {
                throw refused("command.chain.predecessor-mismatch");
            }
            chained(seg, null);
            // The name of a file is not in the chain. An entry later than its file's day is a file somebody renamed to hide it.
            if (key != null && seg.entries().stream().anyMatch(e -> dayOf(e.event().at()).compareTo(prev) > 0)) throw refused("command.ledger.day-mismatch");
            if (days == s.days) days = new TreeMap<>(s.days);
            days.put(prev, day(seg));
        }
        boolean found = days.tailMap(first).values().stream().anyMatch(d -> d.reserved().contains(cmdId))
                || s.known.tailMap(first).values().stream().anyMatch(d -> d.contains(cmdId));
        if (days != s.days) {
            s.days.putAll(days);
            trim(s);
        }
        return found;
    }

    /**
     * One linked entry; {@code durable} forces the segment to disk before returning, which a sealed ledger always does. Its
     * day is never earlier than the last entry's, the event's own, or {@code from}, the day a search for it starts at: the
     * clock may have gone back since the event was made.
     */
    private void write(CommandEvent e, boolean durable, Instant from) throws IOException {
        State s = state(e.group(), e.edge());
        Path dir = directory(root, e.group(), e.edge());
        String day = latest(latest(DAY.format(clock.instant()), s.day), latest(key == null ? "" : dayOf(e.at()), from == null || key == null ? null : DAY.format(from)));
        String reservedFrom = from == null ? s.reservedFrom : s.reservedFrom == null || from.isAfter(Instant.parse(s.reservedFrom)) ? from.toString() : s.reservedFrom;
        boolean fresh = !day.equals(s.day);
        String hash = CommandChain.entryHash(e, s.tail);
        byte[] line = (mapper.writeValueAsString(new CommandLedgerEntry(e, s.tail, hash)) + "\n").getBytes(StandardCharsets.UTF_8);
        long bytes = (fresh ? 0 : s.bytes) + line.length;
        int entries = fresh ? 1 : s.entries + 1;
        Files.createDirectories(dir);
        try {
            if (key != null) put(dir.resolve(LedgerHead.NEXT), LedgerHead.signed(key, e.group(), e.edge(), day, entries, bytes, s.seq + 1, hash, reservedFrom, s.floor).json(), dir);
            try (FileChannel ch = FileChannel.open(LedgerSegments.file(dir, day), StandardOpenOption.WRITE, StandardOpenOption.APPEND,
                    fresh ? StandardOpenOption.CREATE_NEW : StandardOpenOption.WRITE)) {
                for (ByteBuffer buf = ByteBuffer.wrap(line); buf.hasRemaining();) ch.write(buf);
                if (durable || key != null) ch.force(true);
            }
            if (fresh && (durable || key != null)) sync(dir);
            if (key != null) promote(dir);
        } catch (IOException failed) {
            // Whatever was written, the next use reads the files and puts right what a crash here would have left.
            open.remove(dir);
            throw failed;
        }
        s.day = day;
        s.entries = entries;
        s.bytes = bytes;
        s.seq++;
        s.reservedFrom = reservedFrom;
        if (fresh) {
            s.days.put(day, new Day(s.tail, new HashSet<>()));
            trim(s);
        }
        s.tail = hash;
        if (isReservation(e)) s.days.get(day).reserved().add(e.cmdId());
    }

    private static String latest(String a, String b) { return b == null || a.compareTo(b) >= 0 ? a : b; }

    /** The UTC day of an event's own time; an event without a readable one has none, which is before every day. */
    private static String dayOf(String at) {
        try {
            return at == null ? "" : DAY.format(Instant.parse(at));
        } catch (java.time.DateTimeException unreadable) {
            return "";
        }
    }

    // ---- opening ----------------------------------------------------------------------------------------------------

    private State state(String group, String edge) throws IOException {
        Path dir = directory(root, group, edge);
        State s = open.get(dir);
        if (s != null && s.bytes == (s.day == null ? 0 : size(LedgerSegments.file(dir, s.day)))) return s;
        open.remove(dir);
        try {
            s = key == null ? unsealed(dir) : sealed(dir, group, edge);
            State before = last.get(dir);
            // Put back together, files and head agree with each other but not with what this process has already written.
            if (key != null && before != null && (s.seq < before.seq || s.seq == before.seq && !s.tail.equals(before.tail))) {
                throw new LedgerUntrusted("command.ledger.rolled-back");
            }
        } catch (LedgerUntrusted e) {
            throw refused(e.getMessage());
        }
        open.put(dir, s);
        // Without a head nothing says that reservations are gone; the ones this process made it still knows.
        State known = key == null ? last.get(dir) : null;
        if (known != null) {
            s.known.putAll(known.known);
            for (var d : known.days.entrySet()) s.known.computeIfAbsent(d.getKey(), any -> new HashSet<>()).addAll(d.getValue().reserved());
            while (s.known.size() > DAYS_HELD) s.known.pollFirstEntry();
        }
        last.put(dir, s);
        fault = null;
        return s;
    }

    private LedgerUntrusted refused(String rule) {
        fault = rule;
        return new LedgerUntrusted(rule);
    }

    private State unsealed(Path dir) throws IOException {
        if (Files.exists(dir.resolve(LedgerHead.FILE))) throw new LedgerUntrusted("command.ledger.sealed");
        List<String> days = LedgerSegments.days(dir);
        if (days.isEmpty()) return new State();
        String day = days.get(days.size() - 1);
        LedgerSegments.Segment seg = read(dir, day);
        chained(seg, null);
        if (seg.torn()) finish(dir, seg);
        else if (seg.entries().isEmpty()) Files.delete(LedgerSegments.file(dir, day));
        return seg.torn() || seg.entries().isEmpty() ? unsealed(dir) : at(seg);
    }

    private State sealed(Path dir, String group, String edge) throws IOException {
        lock(dir);
        LedgerHead head = LedgerHead.read(dir.resolve(LedgerHead.FILE));
        if (head == null) throw new LedgerUntrusted("command.ledger.head-missing");
        own(head, group, edge);
        LedgerHead next = null;
        try {
            next = LedgerHead.read(dir.resolve(LedgerHead.NEXT));
            if (next != null) own(next, group, edge);
            if (next != null && next.seq() != head.seq() + 1) next = null;
        } catch (LedgerUntrusted unfinished) {
            next = null;  // it is written before the entry, so there is no entry for it either
        }
        List<String> days = LedgerSegments.days(dir);
        String day = days.isEmpty() ? null : days.get(days.size() - 1);
        LedgerSegments.Segment seg = day == null ? null : readAny(dir, day);
        String rule = LedgerAudit.compare(head, seg);
        if (rule != null && next != null) {
            if (LedgerAudit.compare(next, seg) == null) {
                promote(dir);
                head = next;
                rule = null;
            } else if (unfinished(head, next, seg)) {
                boolean fresh = !day.equals(head.segment());
                takeBack(dir, day, fresh ? 0 : head.bytes());
                if (fresh) {
                    Files.delete(LedgerSegments.file(dir, day));
                    sync(dir);
                }
                day = head.segment();
                seg = day == null ? null : readAny(dir, day);
                rule = LedgerAudit.compare(head, seg);
            }
        }
        if (rule != null) throw new LedgerUntrusted(rule);
        State s = new State();
        if (seg != null) {
            chained(seg, null);
            s = at(seg);
        }
        s.seq = head.seq();
        s.reservedFrom = head.reservedFrom();
        s.floor = head.floor();
        return s;
    }

    /** Whether what follows the head is the entry {@code next} announced, not completely written: no complete entry, and no more than it had. */
    private static boolean unfinished(LedgerHead head, LedgerHead next, LedgerSegments.Segment seg) {
        if (seg == null || !seg.day().equals(next.segment()) || seg.size() > next.bytes()) return false;
        if (!seg.day().equals(head.segment())) return seg.entries().isEmpty();
        return seg.size() > head.bytes() && seg.entries().size() == head.entries() && seg.whole() == head.bytes();
    }

    private void own(LedgerHead h, String group, String edge) throws LedgerUntrusted {
        if (!group.equals(h.group()) || !edge.equals(h.edge())) throw new LedgerUntrusted("command.ledger.head-other-edge");
        if (!key.own().verifies(h)) throw new LedgerUntrusted("command.ledger.head-signature");
    }

    private static State at(LedgerSegments.Segment seg) {
        State s = new State();
        s.day = seg.day();
        s.entries = seg.entries().size();
        s.bytes = seg.size();
        s.seq = s.entries;
        if (s.entries > 0) {
            s.tail = seg.tail(s.entries);
            s.days.put(s.day, day(seg));
        } else {
            s.day = null;
        }
        return s;
    }

    private static Day day(LedgerSegments.Segment seg) {
        Set<String> ids = new HashSet<>();
        for (CommandLedgerEntry e : seg.entries()) if (isReservation(e.event())) ids.add(e.event().cmdId());
        return new Day(seg.first(), ids);
    }

    private static boolean isReservation(CommandEvent e) {
        return CommandEvent.INTENT.equals(e.phase()) && RESERVED.equals(e.outcome()) && e.cmdId() != null;
    }

    private static void trim(State s) { while (s.days.size() > DAYS_HELD) s.days.pollFirstEntry(); }

    private LedgerSegments.Segment read(Path dir, String day) throws IOException {
        segmentReads++;
        return LedgerSegments.read(dir, day, true);
    }

    private LedgerSegments.Segment readAny(Path dir, String day) throws IOException {
        segmentReads++;
        return LedgerSegments.read(dir, day, false);
    }

    private static void chained(LedgerSegments.Segment seg, String prev) throws LedgerUntrusted { LedgerSegments.chained(seg, prev); }

    // ---- files ------------------------------------------------------------------------------------------------------

    /** One writer per sealed ledger, for as long as this object lives: two would each sign a head the other does not know. */
    private void lock(Path dir) throws IOException {
        if (locks.containsKey(dir)) return;
        locks.put(dir, hold(dir));
    }

    static FileChannel hold(Path dir) throws IOException {
        Files.createDirectories(dir);
        FileChannel ch = FileChannel.open(dir.resolve("ledger.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            if (ch.tryLock() != null) return ch;
        } catch (OverlappingFileLockException sameProcess) {
            // Said below, as for another process.
        }
        ch.close();
        throw new LedgerInUse(dir);
    }

    /** Another process holds the sealed ledger. */
    public static final class LedgerInUse extends IOException {
        LedgerInUse(Path dir) { super("command.ledger.in-use: " + dir); }
    }

    @Override public synchronized void close() throws IOException {
        open.clear();
        for (FileChannel ch : locks.values()) ch.close();
        locks.clear();
    }

    /** A last line without its line feed: when it is a whole entry that follows the others it gets one, else it is taken out. */
    static void finish(Path dir, LedgerSegments.Segment seg) throws IOException {
        Path file = LedgerSegments.file(dir, seg.day());
        if (LedgerSegments.unended(file, seg) != null) {
            try (FileChannel ch = FileChannel.open(file, StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
                ch.write(ByteBuffer.wrap(new byte[] {'\n'}));
                ch.force(true);
            }
        } else {
            takeBack(dir, seg.day(), seg.whole());
        }
    }

    /** Cut {@code day} back to {@code bytes}, keeping what is cut beside it. */
    static void takeBack(Path dir, String day, long bytes) throws IOException {
        Path file = LedgerSegments.file(dir, day);
        byte[] all = Files.readAllBytes(file);
        Path kept = dir.resolve(day + ".torn-" + bytes);
        for (int i = 2; Files.exists(kept); i++) kept = dir.resolve(day + ".torn-" + bytes + "-" + i);
        put(kept, java.util.Arrays.copyOfRange(all, (int) bytes, all.length), dir);
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.WRITE)) {
            ch.truncate(bytes);
            ch.force(true);
        }
    }

    static void put(Path file, byte[] content, Path dir) throws IOException {
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            for (ByteBuffer buf = ByteBuffer.wrap(content); buf.hasRemaining();) ch.write(buf);
            ch.force(true);
        }
        sync(dir);
    }

    /** {@code ledger.head.next} becomes {@code ledger.head}. On Windows a reader that has the old one open can make a rename fail for a moment. */
    static void promote(Path dir) throws IOException {
        for (int tries = 0; ; tries++) {
            try {
                Files.move(dir.resolve(LedgerHead.NEXT), dir.resolve(LedgerHead.FILE), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                break;
            } catch (FileSystemException busy) {
                if (tries == 20) throw busy;
                try {
                    Thread.sleep(5);
                } catch (InterruptedException stop) {
                    Thread.currentThread().interrupt();
                    throw busy;
                }
            }
        }
        sync(dir);
    }

    /** POSIX keeps a new name only when its directory is synced; Windows cannot open a directory, and NTFS journals the name itself. */
    private static void sync(Path dir) throws IOException {
        if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).startsWith("windows")) return;
        try (FileChannel ch = FileChannel.open(dir, StandardOpenOption.READ)) {
            ch.force(true);
        }
    }

    private static long size(Path file) throws IOException { return Files.isRegularFile(file) ? Files.size(file) : -1; }

    // ---- reading back -----------------------------------------------------------------------------------------------

    /** The hash this edge's chain currently ends with, or GENESIS when there is no history at all. */
    public synchronized String tailHash(String group, String edge) throws IOException { return state(group, edge).tail; }

    /** Today's entries, up to the first line that is none. */
    public List<CommandLedgerEntry> readCurrent(String group, String edge) throws IOException {
        Path seg = segment(group, edge);
        return Files.isRegularFile(seg) ? LedgerSegments.read(seg.getParent(), DAY.format(clock.instant()), false).entries() : List.of();
    }

    /** Verify today's segment against the predecessor it should link to. */
    public CommandChainVerdict verifyCurrent(String group, String edge, String expectedPrev) throws IOException {
        Path seg = segment(group, edge);
        List<String> lines = Files.isRegularFile(seg) ? Files.readAllLines(seg, StandardCharsets.UTF_8) : List.of();
        List<CommandLedgerEntry> entries = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank()) {
                continue;
            }
            try {
                entries.add(mapper.readValue(line, CommandLedgerEntry.class));
            } catch (Exception malformed) {
                // A finding, not a crash: two unsynchronized appends can interleave into a line no
                // parser will accept, and a verifier that throws reports a crash where it should
                // report the break it just found.
                return CommandChainVerdict.unparseable(i);
            }
        }
        return CommandChain.verify(entries, expectedPrev);
    }

    private static String safe(String s) {
        return s == null ? "_" : s.replaceAll("[^A-Za-z0-9_.-]", "-");
    }
}
