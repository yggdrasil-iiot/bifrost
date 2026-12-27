package yggdrasil.bifrost.heimdall;

import java.nio.file.Path;
import java.time.Clock;

import yggdrasil.bifrost.core.command.LedgerSeal;

/**
 * What a person does to an edge's command ledger, at the edge and while it is stopped.
 *
 * <pre>
 *   EdgeLedger seal       &lt;key dir&gt; &lt;ledger dir&gt; &lt;group&gt; &lt;edge&gt; [--accept-loss &lt;why&gt;]
 *   EdgeLedger rotate-key &lt;key dir&gt; &lt;ledger dir&gt; &lt;group&gt; &lt;edge&gt;
 * </pre>
 *
 * <p>Standard output is one line, the key's registration for the registry's {@code identity/edge-keys.jsonl}. {@code
 * --accept-loss} is for a ledger whose end is gone and cannot be brought back; commands that were valid when the last known
 * one was reserved must be made again.
 */
public final class EdgeLedger {
    public static void main(String[] args) { System.exit(run(args)); }

    static int run(String[] a) {
        boolean seal = a.length > 0 && a[0].equals("seal"), rotate = a.length > 0 && a[0].equals("rotate-key");
        if (!(a.length == 5 && (seal || rotate) || a.length == 7 && seal && a[5].equals("--accept-loss") && !a[6].isBlank())) {
            System.err.println("usage: EdgeLedger seal <key dir> <ledger dir> <group> <edge> [--accept-loss <why>] | rotate-key <key dir> <ledger dir> <group> <edge>");
            return 2;
        }
        try {
            LedgerSeal.Sealed s = seal ? LedgerSeal.seal(Path.of(a[1]), Path.of(a[2]), a[3], a[4], a.length == 7 ? a[6] : null, Clock.systemUTC())
                    : LedgerSeal.rotate(Path.of(a[1]), Path.of(a[2]), a[3], a[4]);
            System.out.println(s.registration());
            System.err.println("[LEDGER] sealed at entry " + s.seq() + (s.lost() > 0 ? ", " + s.lost() + " entries accepted as lost" : ""));
            return 0;
        } catch (Exception e) {
            System.err.println("[LEDGER] " + e.getMessage());
            return 1;
        }
    }

    private EdgeLedger() {}
}
