package yggdrasil.bifrost.gates;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.ObjectMapper;

import yggdrasil.bifrost.core.activation.FileAnchorStore;
import yggdrasil.bifrost.core.command.CommandChain;
import yggdrasil.bifrost.core.command.CommandChainVerdict;
import yggdrasil.bifrost.core.command.CommandLedgerEntry;
import yggdrasil.bifrost.core.command.LedgerAudit;
import yggdrasil.bifrost.core.command.LedgerUntrusted;
import yggdrasil.bifrost.core.command.ObservedValue;
import yggdrasil.bifrost.core.schema.JsonMapperFactory;

/**
 * Read the command ledger back. A record nobody can verify from outside the process that wrote it is
 * a write-only file, so this is the other half of R2 rather than a convenience.
 *
 * <pre>
 *   command-log verify &lt;segment.jsonl&gt; [--expect-prev &lt;hash&gt;]
 *   command-log tail   &lt;segment.jsonl&gt; [n]
 *   command-log audit  &lt;edge folder&gt; --keys &lt;registry&gt; [--witness &lt;folder outside the edge&gt;]
 * </pre>
 *
 * <p>{@code audit} reads every segment of one edge and the head it signed: <b>0</b> nothing is missing, <b>1</b> it is, or
 * something was changed. With {@code --witness} it also holds the ledger against what the witness saw last time and lets it
 * see the ledger now, which is what finds files and head that were put back together to an earlier state. Run it where the
 * ledgers are collected. A ledger without a head is reported as such and is not a pass.
 *
 * <p>{@code --expect-prev} is what lets an archived segment be checked on its own: segments link by
 * their predecessor's tail hash rather than each restarting at genesis, so verifying one in
 * isolation means saying what it should link to. Without the flag, genesis is assumed — correct only
 * for the very first segment.
 *
 * <p>Exit codes follow {@code activation verify-chain}: <b>0</b> intact, <b>1</b> broken (with the
 * index and rule), <b>2</b> usage or no such segment. The third is not pedantry — the R2 gate
 * deliberately makes a path unwritable, and "the chain is broken" and "you pointed at nothing" are
 * different findings.
 *
 * <p><b>What a passing verify does and does not mean.</b> It means no entry was edited, deleted from
 * the middle, or reordered. It does <b>not</b> mean the file is complete: truncation leaves every
 * check satisfied, and only {@code audit} looks for it. See {@link CommandChain}.
 */
public final class CommandLogGate {

    public static int run(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: gates command-log <verify|tail> <segment.jsonl> [--expect-prev <hash> | n]\n"
                    + "       gates command-log audit <edge folder> --keys <registry> [--witness <folder>]");
            return 2;
        }
        String sub = args[0];
        Path seg = Path.of(args[1]);
        if ("audit".equals(sub)) return audit(seg, option(args, "--keys"), option(args, "--witness"));
        if (!Files.isRegularFile(seg)) {
            System.err.println("[COMMAND-LOG] no such segment: " + seg);
            return 2;
        }
        try {
            return switch (sub) {
                case "verify" -> verify(seg, expectPrev(args));
                case "tail" -> tail(seg, args.length > 2 ? Integer.parseInt(args[2]) : 20);
                default -> {
                    System.err.println("[COMMAND-LOG] unknown subcommand: " + sub);
                    yield 2;
                }
            };
        } catch (Exception e) {
            System.err.println("[COMMAND-LOG] ERROR: " + e.getMessage());
            return 2;
        }
    }

    private static String expectPrev(String[] args) {
        for (int i = 2; i < args.length - 1; i++) {
            if ("--expect-prev".equals(args[i])) {
                return args[i + 1];
            }
        }
        return CommandChain.GENESIS;
    }

    private static String option(String[] args, String name) {
        for (int i = 2; i < args.length - 1; i++) if (name.equals(args[i])) return args[i + 1];
        return null;
    }

    private static int audit(Path dir, String keys, String witness) {
        if (keys == null || !Files.isDirectory(dir)) {
            System.err.println(keys == null ? "[COMMAND-LOG] audit needs --keys <registry>" : "[COMMAND-LOG] no such folder: " + dir);
            return 2;
        }
        try {
            LedgerAudit a = LedgerAudit.of(dir, Path.of(keys));
            String rule = witness != null ? a.witness(new FileAnchorStore(Path.of(witness))) : a.head() == null ? "command.ledger.head-missing" : a.finding();
            String counted = a.events().size() + " entries" + (a.head() == null ? "" : ", head at " + a.head().seq())
                    + (a.missing() > 0 ? ", " + a.missing() + " missing" : "") + (a.later() > 0 ? ", " + a.later() + " later than the head" : "");
            System.out.println("[COMMAND-LOG] " + (rule == null ? "COMPLETE " : "NOT COMPLETE: " + rule + ": ") + counted);
            return rule == null ? 0 : 1;
        } catch (LedgerUntrusted broken) {
            System.out.println("[COMMAND-LOG] NOT COMPLETE: " + broken.getMessage());
            return 1;
        } catch (Exception e) {
            System.err.println("[COMMAND-LOG] ERROR: " + e.getMessage());
            return 2;
        }
    }

    private static int verify(Path seg, String expectedPrev) throws Exception {
        ObjectMapper mapper = JsonMapperFactory.create();
        List<String> lines = Files.readAllLines(seg, StandardCharsets.UTF_8);
        List<CommandLedgerEntry> entries = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).isBlank()) {
                continue;
            }
            try {
                entries.add(mapper.readValue(lines.get(i), CommandLedgerEntry.class));
            } catch (Exception malformed) {
                System.out.println("[COMMAND-LOG] BROKEN at " + i + ": command.chain.unparseable-line");
                return 1;
            }
        }
        CommandChainVerdict v = CommandChain.verify(entries, expectedPrev);
        if (v.intact()) {
            System.out.println("[COMMAND-LOG] INTACT " + entries.size() + " entries in " + seg.getFileName() + " (chain only: audit says whether the end is there)");
            return 0;
        }
        System.out.println("[COMMAND-LOG] BROKEN at " + v.brokenIndex() + ": " + v.rule());
        return 1;
    }

    private static int tail(Path seg, int n) throws Exception {
        ObjectMapper mapper = JsonMapperFactory.create();
        List<String> lines = Files.readAllLines(seg, StandardCharsets.UTF_8).stream()
                .filter(l -> !l.isBlank()).toList();
        for (String line : lines.subList(Math.max(0, lines.size() - n), lines.size())) {
            CommandLedgerEntry e = mapper.readValue(line, CommandLedgerEntry.class);
            System.out.println(e.event().at() + "  " + e.event().phase() + "/" + e.event().outcome()
                    + "  sub=" + e.event().subject() + "  cmd=" + e.event().command()
                    + "  val=" + e.event().value()
                    + (e.event().reason() == null ? "" : "  reason=" + e.event().reason())
                    + (e.event().observed() == null ? "" : "  observed=" + observed(e.event().observed())));
        }
        return 0;
    }

    private static String observed(List<ObservedValue> values) {
        return values.stream().map(v -> v.node() + "=" + v.value()
                + (v.statusCode() == null ? " (no answer)"
                        : v.statusCode() == 0 ? "" : String.format(" (status 0x%08X)", v.statusCode())))
                .collect(java.util.stream.Collectors.joining(", "));
    }

    public static void main(String[] args) {
        System.exit(run(args));
    }

    private CommandLogGate() {
    }
}
