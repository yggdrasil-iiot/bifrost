package yggdrasil.bifrost.core.history;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import yggdrasil.bifrost.core.command.CommandChain;
import yggdrasil.bifrost.core.command.CommandEvent;
import yggdrasil.bifrost.core.command.LedgerAudit;
import yggdrasil.bifrost.core.command.LedgerUntrusted;

/**
 * The command ledgers of the edges, read back as one chain each. A chain that does not verify is refused: an edited record
 * explains nothing. One that lost entries is not refused, because what is left still explains what it explains: the times
 * the lost entries fall into are {@link Chain#gaps}. A chain that does not start at the first segment says so.
 */
public final class LedgerRecord {
    /** What the end of a chain is known by: a head the edge signed, a head that counts more than is there, or nothing. */
    public static final String SEALED = "sealed", LOST = "entries-missing", UNATTESTED = "unattested";

    /** One edge's chain. {@code since} is null when it starts at the beginning, else the time of the first entry that is there. */
    public record Chain(String group, String edge, Instant since, List<CommandEvent> events, String end, List<LedgerAudit.Gap> gaps) {
        public Chain(String group, String edge, Instant since, List<CommandEvent> events) { this(group, edge, since, events, UNATTESTED, List.of()); }

        /** Whether entries of the time between {@code from} and {@code to} may be among the lost ones. */
        boolean missing(Instant from, Instant to) {
            return gaps.stream().anyMatch(g -> !to.isBefore(g.from()) && (g.to() == null || !from.isAfter(g.to())));
        }
    }

    private final List<Chain> chains;

    LedgerRecord(List<Chain> chains) { this.chains = List.copyOf(chains); }

    /** Every edge's folder under {@code root}. A head must be signed by a key {@code registry} lists for its edge. */
    public static LedgerRecord load(Path root, Path registry) throws Exception {
        List<Chain> out = new ArrayList<>();
        for (Path dir : files(root).stream().map(p -> p.toAbsolutePath().getParent()).distinct().sorted().toList()) {
            LedgerAudit a;
            try {
                a = LedgerAudit.of(dir, registry);
            } catch (LedgerUntrusted broken) {
                throw new IllegalArgumentException("tag-history.ledger-broken: " + dir.getFileName() + ": " + broken.getMessage());
            }
            if (a.finding() != null && a.missing() == 0) throw new IllegalArgumentException("tag-history.ledger-broken: " + dir.getFileName() + ": " + a.finding());
            if (a.group() == null) continue;
            out.add(new Chain(a.group(), a.edge(), a.first() == null || CommandChain.GENESIS.equals(a.first()) ? null : Instant.parse(a.events().get(0).at()), a.events(),
                    a.head() == null ? UNATTESTED : a.missing() > 0 ? LOST : SEALED, a.gaps()));
        }
        return new LedgerRecord(out);
    }

    /** The files a ledger is read from: its segments and its heads. */
    public static List<Path> files(Path root) throws Exception {
        try (var files = Files.walk(root)) {
            return files.filter(p -> Files.isRegularFile(p) && (p.getFileName().toString().endsWith(".jsonl") || p.getFileName().toString().equals("ledger.head"))).sorted().toList();
        }
    }

    public static List<Path> segments(Path root) throws Exception {
        try (var files = Files.walk(root)) {
            return files.filter(p -> Files.isRegularFile(p) && p.getFileName().toString().endsWith(".jsonl")).sorted().toList();
        }
    }

    public List<Chain> chains() { return chains; }
}
