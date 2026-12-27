package yggdrasil.bifrost.core.history;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.ObjectMapper;

import yggdrasil.bifrost.core.command.CommandChain;
import yggdrasil.bifrost.core.command.CommandChainVerdict;
import yggdrasil.bifrost.core.command.CommandEvent;
import yggdrasil.bifrost.core.command.CommandLedgerEntry;
import yggdrasil.bifrost.core.schema.JsonMapperFactory;

/**
 * The command ledgers of the edges, read back as one chain each. A chain that does not verify is refused: an edited record
 * explains nothing. A chain can lose its tail unnoticed, and one that does not start at the first segment says so.
 */
public final class LedgerRecord {

    /** One edge's chain. {@code since} is null when it starts at the beginning, else the time of the first entry that is there. */
    public record Chain(String group, String edge, Instant since, List<CommandEvent> events) {}

    private final List<Chain> chains;

    LedgerRecord(List<Chain> chains) { this.chains = List.copyOf(chains); }

    /** Every {@code *.jsonl} segment under {@code root}, one chain per directory, segments in the order of their names. */
    public static LedgerRecord load(Path root) throws Exception {
        TreeMap<Path, List<Path>> directories = new TreeMap<>();
        for (Path segment : segments(root)) directories.computeIfAbsent(segment.toAbsolutePath().getParent(), k -> new ArrayList<>()).add(segment);
        ObjectMapper mapper = JsonMapperFactory.create();
        List<Chain> out = new ArrayList<>();
        for (List<Path> segments : directories.values()) {
            List<CommandLedgerEntry> entries = new ArrayList<>();
            for (Path segment : segments) {
                for (String line : Files.readAllLines(segment, StandardCharsets.UTF_8)) {
                    if (line.isBlank()) continue;
                    try {
                        entries.add(mapper.readValue(line, CommandLedgerEntry.class));
                    } catch (Exception malformed) {
                        throw new IllegalArgumentException("tag-history.ledger-broken: " + segment.getFileName() + " has a line that is not an entry");
                    }
                }
            }
            if (entries.isEmpty()) continue;
            String first = entries.get(0).prevHash();
            CommandChainVerdict v = CommandChain.verify(entries, first);
            if (!v.intact()) throw new IllegalArgumentException("tag-history.ledger-broken: entry " + v.brokenIndex() + ", " + v.rule());
            List<CommandEvent> events = entries.stream().map(CommandLedgerEntry::event).toList();
            out.add(new Chain(events.get(0).group(), events.get(0).edge(),
                    CommandChain.GENESIS.equals(first) ? null : Instant.parse(events.get(0).at()), events));
        }
        return new LedgerRecord(out);
    }

    public static List<Path> segments(Path root) throws Exception {
        try (var files = Files.walk(root)) {
            return files.filter(p -> Files.isRegularFile(p) && p.getFileName().toString().endsWith(".jsonl")).sorted().toList();
        }
    }

    public List<Chain> chains() { return chains; }
}
