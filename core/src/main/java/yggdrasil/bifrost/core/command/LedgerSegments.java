package yggdrasil.bifrost.core.command;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;

import yggdrasil.bifrost.core.schema.JsonMapperFactory;

/** The daily files of one edge's command ledger, read and checked the same way by the edge that writes them and by whoever audits them. */
final class LedgerSegments {
    private static final ObjectMapper JSON = JsonMapperFactory.create();
    private static final ObjectReader ENTRY = JSON.readerFor(CommandLedgerEntry.class);
    static final String SUFFIX = ".jsonl";

    /** One file. {@code ends[i]} is where entry i ends; what follows the last of them, {@code size} says, is no complete line. */
    record Segment(String day, List<CommandLedgerEntry> entries, List<Long> ends, long size) {
        String first() { return entries.isEmpty() ? null : entries.get(0).prevHash(); }
        String tail(int count) { return entries.get(count - 1).entryHash(); }
        long whole() { return ends.isEmpty() ? 0 : ends.get(ends.size() - 1); }
        boolean torn() { return whole() < size; }
    }

    /** The days of {@code dir}, oldest first. */
    static List<String> days(Path dir) throws IOException {
        if (!Files.isDirectory(dir)) return List.of();
        try (var files = Files.list(dir)) {
            return files.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(SUFFIX)).map(n -> n.substring(0, n.length() - SUFFIX.length())).sorted().toList();
        }
    }

    static Path file(Path dir, String day) { return dir.resolve(day + SUFFIX); }

    /** Entries up to the first line that is none; {@code strict} refuses such a line unless it is the unfinished last one. */
    static Segment read(Path dir, String day, boolean strict) throws IOException {
        byte[] b = Files.readAllBytes(file(dir, day));
        List<CommandLedgerEntry> entries = new ArrayList<>();
        List<Long> ends = new ArrayList<>();
        int from = 0;
        for (int i = 0; i < b.length; i++) {
            if (b[i] != '\n') continue;
            if (!new String(b, from, i - from, StandardCharsets.UTF_8).isBlank()) {
                try {
                    entries.add(ENTRY.readValue(b, from, i - from));
                } catch (IOException malformed) {
                    if (strict) throw new LedgerUntrusted("command.chain.unparseable-line");
                    break;
                }
                ends.add(i + 1L);
            } else if (!ends.isEmpty()) {
                ends.set(ends.size() - 1, i + 1L);
            }
            from = i + 1;
        }
        return new Segment(day, entries, ends, b.length);
    }

    /** What follows the last complete line of {@code s}, when it is an entry that links to it and only lacks its line feed; else null. */
    static CommandLedgerEntry unended(Path file, Segment s) throws IOException {
        byte[] b = Files.readAllBytes(file);
        try {
            CommandLedgerEntry e = ENTRY.readValue(b, (int) s.whole(), b.length - (int) s.whole());
            return CommandChain.verify(List.of(e), s.entries().isEmpty() ? e.prevHash() : s.tail(s.entries().size())).intact() ? e : null;
        } catch (IOException | RuntimeException notAnEntry) {
            return null;
        }
    }

    /** Refuse a segment whose chain is broken anywhere, or does not follow {@code prev}; null takes what the first entry says. */
    static void chained(Segment s, String prev) throws LedgerUntrusted {
        if (s.entries().isEmpty()) return;
        CommandChainVerdict v = CommandChain.verify(s.entries(), prev == null ? s.first() : prev);
        if (!v.intact()) throw new LedgerUntrusted(v.rule());
    }

    private LedgerSegments() {}
}
