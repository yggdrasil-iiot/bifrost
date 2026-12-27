package yggdrasil.bifrost.gates;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import yggdrasil.bifrost.core.history.LedgerRecord;
import yggdrasil.bifrost.core.history.Samples;
import yggdrasil.bifrost.core.history.TagDeclarations;
import yggdrasil.bifrost.core.history.TagHistory;

import static yggdrasil.bifrost.core.mapping.MappingJson.bytes;
import static yggdrasil.bifrost.core.mapping.MappingJson.object;
import static yggdrasil.bifrost.core.mapping.MappingJson.sha;

/**
 * What was read from a tag, what asked to change it, and which release declared it, on one time axis.
 *
 * <pre>
 *   tag-history &lt;registry&gt; --stream &lt;id&gt; --ledger &lt;dir&gt; --samples &lt;file.jsonl | dir&gt;... [--tag &lt;node&gt;]... --out &lt;dir&gt;
 * </pre>
 *
 * <p>Without {@code --tag} it covers every tag a release of the stream lets a command change. It writes
 * {@code history.jsonl}, one CloudEvents 1.0 event per line, and {@code manifest.json}, which names every input and the
 * output by SHA-256. The same inputs give the same bytes.
 *
 * <p>Exit codes: <b>0</b> every judged change is explained by a command, <b>1</b> at least one is not in the ledger or cannot
 * be decided, <b>2</b> usage, or an input that was refused: a broken ledger chain, a release that does not verify, a sample
 * number used twice with different values, or more samples than the memory holds.
 */
public final class TagHistoryGate {
    private static final String USAGE =
            "usage: tag-history <registry> --stream <id> --ledger <dir> --samples <file.jsonl|dir>... [--tag <node>]... --out <dir>";

    public static int run(String[] a) {
        try {
            if (a.length < 1 || a.length % 2 == 0) throw new IllegalArgumentException(USAGE);
            String stream = null;
            Path ledger = null, out = null;
            List<Path> samples = new ArrayList<>();
            Set<String> wanted = new LinkedHashSet<>();
            for (int i = 1; i < a.length; i += 2) {
                switch (a[i]) {
                    case "--stream" -> stream = a[i + 1];
                    case "--ledger" -> ledger = Path.of(a[i + 1]);
                    case "--samples" -> samples.addAll(LedgerRecord.segments(Path.of(a[i + 1])));
                    case "--tag" -> wanted.add(a[i + 1]);
                    case "--out" -> out = Path.of(a[i + 1]);
                    default -> throw new IllegalArgumentException(USAGE);
                }
            }
            if (stream == null || ledger == null || samples.isEmpty() || out == null) throw new IllegalArgumentException(USAGE);

            TagDeclarations tags = TagDeclarations.load(Path.of(a[0]), stream);
            if (wanted.isEmpty()) wanted.addAll(tags.targets());
            if (wanted.isEmpty()) throw new IllegalArgumentException("tag-history.no-target: no release of " + stream + " lets a command change a tag");
            Samples read = Samples.load(samples, tags, wanted);
            LedgerRecord commands = LedgerRecord.load(ledger, Path.of(a[0]));
            TagHistory history = new TagHistory(tags, commands, read);

            ByteArrayOutputStream lines = new ByteArrayOutputStream();
            ObjectNode manifest = object().put("kind", "tag-history").put("version", "1.0.0").put("stream", stream);
            ArrayNode releases = manifest.putArray("releases"), listed = manifest.putArray("tags");
            for (var r : tags.releases()) releases.addObject().put("id", r.id()).put("version", r.version()).put("sha256", r.sha256()).put("from", r.from().toString());
            boolean clean = true;
            for (String tag : wanted) {
                TagHistory.Result r = history.of(tag);
                clean &= r.clean();
                ObjectNode t = listed.addObject().put("tag", tag).put("samples", r.readings());
                if (r.notJudged() != null) t.put("notJudged", r.notJudged());
                else r.verdicts().forEach(t.putObject("changes")::put);
                for (TagHistory.Entry e : r.entries()) {
                    lines.write(event(stream, tag, e));
                    lines.write('\n');
                }
                System.out.println("[TAG-HISTORY] " + tag + " samples=" + r.readings() + " " + (r.notJudged() != null ? "not judged: " + r.notJudged() : r.verdicts()));
            }
            manifest.put("messages", read.messages()).put("repeatedMessages", read.repeated());
            inputs(manifest.putArray("ledger"), LedgerRecord.files(ledger));
            ArrayNode ends = manifest.putArray("ledgerEnds");
            for (LedgerRecord.Chain c : commands.chains()) ends.addObject().put("group", c.group()).put("edge", c.edge()).put("end", c.end());
            inputs(manifest.putArray("samples"), samples);
            manifest.put("historySha256", sha(lines.toByteArray()));
            Files.createDirectories(out);
            Files.write(out.resolve("history.jsonl"), lines.toByteArray());
            Files.write(out.resolve("manifest.json"), bytes(manifest));
            return clean ? 0 : 1;
        } catch (OutOfMemoryError e) {
            // Left alone it would end the JVM with 1, which here means that a change is not in the ledger.
            System.err.println("[TAG-HISTORY] tag-history.out-of-memory: give java a larger -Xmx, fewer samples, or one --tag");
            return 2;
        } catch (Exception e) {
            System.err.println("[TAG-HISTORY] " + e.getMessage());
            return 2;
        }
    }

    private static void inputs(ArrayNode to, List<Path> files) throws Exception {
        for (Path f : files) to.addObject().put("name", f.getFileName().toString()).put("sha256", sha(f));
    }

    private static byte[] event(String stream, String tag, TagHistory.Entry e) throws Exception {
        String type = TagHistory.TYPE + e.type(), source = "urn:bifrost:tag-history:" + stream;
        Instant time = e.time();
        return bytes(object().put("specversion", "1.0").put("type", type).put("source", source).put("subject", tag).put("time", time.toString())
                .put("id", sha((type + "\n" + time + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8)).substring(0, 16) + sha(bytes(e.data())).substring(0, 16))
                .put("datacontenttype", "application/json").put("dataschema", "urn:bifrost:schema:tag-history:1.0.0").set("data", e.data()));
    }

    private TagHistoryGate() {}
}
