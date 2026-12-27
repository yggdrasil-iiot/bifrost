package yggdrasil.bifrost.core.command;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.fasterxml.jackson.databind.ObjectMapper;

import yggdrasil.bifrost.core.schema.JsonMapperFactory;

/**
 * Where one edge's command ledger ends, signed by the edge. A hash chain says that nothing in it was changed; only the
 * head says that nothing is missing from its end.
 *
 * <p>{@code segment}, {@code entries} and {@code bytes} are the last day's file (null, 0, 0 for a ledger without an entry).
 * {@code seq} counts every entry since the ledger began and never goes back, not even when lost entries are acknowledged.
 * {@code reservedFrom} is the latest start of validity of any command reserved so far. {@code floor} is where the ledger can
 * vouch for reservations from: a command whose validity began at or before it is refused, because a reservation of it may be
 * among the entries that were lost. Both travel from head to head.
 */
public record LedgerHead(int v, String group, String edge, String segment, int entries, long bytes, long seq, String tailEntryHash,
                         String reservedFrom, String floor, String sig) {
    static final String FILE = "ledger.head", NEXT = "ledger.head.next";
    private static final ObjectMapper JSON = JsonMapperFactory.create();

    /** What is signed: a purpose and every field with its length in front, so no value can pose as two. */
    byte[] preimage() {
        StringBuilder b = new StringBuilder("bifrost.command-ledger.head");
        for (Object f : new Object[] {v, group, edge, segment, entries, bytes, seq, tailEntryHash, reservedFrom, floor}) {
            String s = f == null ? null : f.toString();
            b.append('\n').append(s == null ? "-" : s.length() + ":" + s);
        }
        return b.toString().getBytes(StandardCharsets.UTF_8);
    }

    static LedgerHead signed(LedgerKey key, String group, String edge, String segment, int entries, long bytes, long seq, String tail,
                             String reservedFrom, String floor) {
        LedgerHead h = new LedgerHead(1, group, edge, segment, entries, bytes, seq, tail, reservedFrom, floor, null);
        return new LedgerHead(1, group, edge, segment, entries, bytes, seq, tail, reservedFrom, floor, key.sign(h.preimage()));
    }

    /** Null when there is no such file; a file that is not a head is untrusted. */
    static LedgerHead read(Path file) throws IOException {
        if (!Files.isRegularFile(file)) return null;
        try {
            LedgerHead h = JSON.readValue(Files.readAllBytes(file), LedgerHead.class);
            if (h != null && h.v() == 1 && h.group() != null && h.edge() != null && h.tailEntryHash() != null && h.floor() != null) return h;
        } catch (com.fasterxml.jackson.core.JacksonException notAHead) {
            // Said below, as for a file with the wrong fields.
        }
        throw new LedgerUntrusted("command.ledger.head-unreadable");
    }

    byte[] json() throws IOException { return (JSON.writeValueAsString(this) + "\n").getBytes(StandardCharsets.UTF_8); }
}
