package yggdrasil.bifrost.core.history;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import yggdrasil.bifrost.core.command.CommandEvent;
import yggdrasil.bifrost.core.command.ObservedValue;
import yggdrasil.bifrost.core.history.TagDeclarations.Release;
import yggdrasil.bifrost.core.history.TagDeclarations.Tag;
import yggdrasil.bifrost.core.history.TagDeclarations.Target;

import static yggdrasil.bifrost.core.mapping.MappingJson.object;

/**
 * One tag on one time axis: the values that were read, the commands that asked to change it (refused ones too), and the
 * release that declared it at the time. For a tag a release lets a command change, every change of its value is held against
 * the ledger. Other tags, a torque reading for one, change by themselves: their changes are listed and not judged.
 *
 * <p>The values are the recorded samples and the readings the edge took around its own commands, in the order of the OPC UA
 * server's clock. Two Good values in a row that differ are a change somewhere after the first and no later than the second.
 * A command explains it when the change falls between that command's two readings and ends at the value it left.
 *
 * <p>{@link #NOT_IN_LEDGER} means what it says. It is not a violation: an operator at a panel changes a tag without the edge.
 * Where the evidence cannot say, the change is {@link #UNDECIDED} with the reason, never counted as explained.
 */
public final class TagHistory {
    public static final String EXPLAINED = "explained", NOT_IN_LEDGER = "not-in-ledger", UNDECIDED = "undecided";
    /** Reasons for {@link #UNDECIDED}. */
    static final String NO_DEFINITION = "no-definition", LEDGER_INCOMPLETE = "ledger-incomplete", UNCONFIRMED = "command-unconfirmed",
            UNDECLARED = "effects-undeclared", CLOCK = "clock", NOT_A_TARGET = "not-a-target";
    public static final String TYPE = "bifrost.tag-history.";

    /** One history event: a CloudEvents type suffix, its time, and its data. */
    public record Entry(String type, Instant time, ObjectNode data) {}

    /** {@code notJudged} is null for a tag a command may change, else why its changes carry no verdict: no release lets a
     *  command change it, or its equipment has a Method whose link does not say what it changes. */
    public record Result(String node, String notJudged, List<Entry> entries, Map<String, Integer> verdicts, int readings) {
        public boolean clean() { return !UNDECLARED.equals(notJudged) && verdicts.get(NOT_IN_LEDGER) == 0 && verdicts.get(UNDECIDED) == 0; }
    }

    /** One value at one time on the server's clock. {@code cmdId} is set when the edge read it around a command. */
    private record Reading(Instant at, String value, boolean good, String cmdId, boolean after) {}

    /** What the ledger holds of one command for one tag. */
    private record Command(CommandEvent intent, CommandEvent outcome, ObservedValue before, ObservedValue after, boolean declared) {
        boolean sent() { return isOpen(intent); }
        Instant start() { return before != null && good(before) && before.serverTimestamp() != null ? server(before) : ms(Instant.parse(intent.at())); }
        /** Null while nothing says what the command left. */
        Instant end() { return after != null && good(after) && after.serverTimestamp() != null ? server(after) : null; }
    }

    private final TagDeclarations tags;
    private final LedgerRecord ledger;
    private final Samples samples;

    public TagHistory(TagDeclarations tags, LedgerRecord ledger, Samples samples) {
        this.tags = tags;
        this.ledger = ledger;
        this.samples = samples;
    }

    public Result of(String node) {
        List<Entry> out = new ArrayList<>();
        Tag latest = null;
        boolean target = false, silent = false;
        for (Release r : tags.releases()) {
            Tag t = r.byNode().get(node);
            if (t == null) continue;
            latest = t;
            target |= !t.targets().isEmpty();
            silent |= !t.silentMethods().isEmpty();
            out.add(new Entry("definition", r.from(), definition(r, t)));
        }
        if (latest == null) throw new IllegalArgumentException("tag-history.unknown-tag: " + node);
        List<Command> commands = commands(node);
        for (Command c : commands) out.add(new Entry("command", Instant.parse(c.intent().at()), command(node, c)));
        List<Samples.Sample> read = samples.of(node).stream().sorted(Comparator.comparing(TagHistory::when)).toList();
        runs(node, read, out);
        Map<String, Integer> verdicts = new LinkedHashMap<>();
        for (String v : List.of(EXPLAINED, NOT_IN_LEDGER, UNDECIDED)) verdicts.put(v, 0);
        changes(node, latest.valueType(), read, commands, out, verdicts);
        out.sort(Comparator.comparing(Entry::time));
        return new Result(node, target ? null : silent ? UNDECLARED : NOT_A_TARGET, out, verdicts, read.size());
    }

    // ---- the commands -------------------------------------------------------------------------------------------

    private List<Command> commands(String node) {
        List<Command> out = new ArrayList<>();
        for (LedgerRecord.Chain chain : ledger.chains()) {
            Map<String, CommandEvent> outcomes = new HashMap<>();
            for (CommandEvent e : chain.events()) if (CommandEvent.OUTCOME.equals(e.phase()) && e.cmdId() != null) outcomes.putIfAbsent(e.cmdId(), e);
            for (CommandEvent e : chain.events()) {
                if (!CommandEvent.INTENT.equals(e.phase())) continue;
                CommandEvent outcome = isOpen(e) && e.cmdId() != null ? outcomes.get(e.cmdId()) : null;
                ObservedValue before = on(node, e), after = on(node, outcome);
                Release r = tags.at(Instant.parse(e.at()));
                Tag t = r == null ? null : r.byNode().get(node);
                // A refusal reads nothing, so for a Method only its link can say which tags it was about.
                boolean declared = node.equals(e.command()) || before != null || after != null || t != null && t.targets().stream()
                        .anyMatch(x -> chain.group().equals(x.group()) && chain.edge().equals(x.edge()) && x.method().equals(e.command()));
                boolean silent = !declared && t != null && t.silentMethods().contains(e.command());
                if (declared || silent) out.add(new Command(e, outcome, before, after, declared));
            }
        }
        out.sort(Comparator.comparing(c -> Instant.parse(c.intent().at())));
        return out;
    }

    /** An intent that was not refused: the command went to the plant. */
    private static boolean isOpen(CommandEvent intent) { return "pending".equals(intent.outcome()) || "reserved".equals(intent.outcome()); }

    private static ObservedValue on(String node, CommandEvent e) {
        if (e == null || e.observed() == null) return null;
        return e.observed().stream().filter(o -> o.node().equals(node)).findFirst().orElse(null);
    }

    // ---- the changes -------------------------------------------------------------------------------------------

    private void changes(String node, String type, List<Samples.Sample> read, List<Command> commands, List<Entry> out, Map<String, Integer> verdicts) {
        List<Reading> line = new ArrayList<>();
        for (Samples.Sample s : read) line.add(new Reading(s.serverTime(), key(type, s.value()), good(s.statusCode()) && s.value() != null, null, false));
        List<Reading> timed = new ArrayList<>(line.stream().filter(r -> r.at() != null).toList());
        boolean untimed = timed.size() < line.size();
        for (Command c : commands) {
            for (ObservedValue o : new ObservedValue[]{c.before(), c.after()}) {
                if (o != null && o.serverTimestamp() != null) {
                    timed.add(new Reading(server(o), key(type, o.value()), good(o) && o.value() != null, c.intent().cmdId(), o == c.after()));
                }
            }
        }
        timed.sort(Comparator.comparing(Reading::at));

        List<Command> open = new ArrayList<>(commands.stream().filter(c -> c.sent() && c.end() == null).toList());
        Reading last = null;
        boolean gap = false;
        for (Reading r : timed) {
            if (!r.good()) { gap = true; continue; }
            if (last != null && !last.value().equals(r.value())) {
                Release release = tags.at(r.at());
                Tag t = release == null ? null : release.byNode().get(node);
                ObjectNode d = object().put("tag", node).put("from", last.value()).put("to", r.value()).put("after", last.at().toString())
                        .put("until", r.at().toString()).put("resolutionMs", Duration.between(last.at(), r.at()).toMillis()).put("observedGap", gap);
                if (release != null) d.putObject("release").put("id", release.id()).put("version", release.version());
                if (last.after()) d.put("replaces", last.cmdId());
                if (release == null || t == null || !t.targets().isEmpty()) {
                    verdict(d, type, last, r, t, commands, open, untimed);
                    verdicts.merge(d.path("verdict").asText(), 1, Integer::sum);
                }
                out.add(new Entry("change", r.at(), d));
            }
            last = r;
            gap = false;
        }
    }

    private void verdict(ObjectNode d, String type, Reading from, Reading to, Tag t, List<Command> commands, List<Command> open, boolean untimed) {
        if (t == null) { undecided(d, NO_DEFINITION); return; }
        for (Command c : commands) {
            if (!c.sent() || c.end() == null) continue;
            boolean left = to.value().equals(key(type, c.after().value()))
                    || t.node().equals(c.intent().command()) && to.value().equals(key(type, c.intent().value()));
            if (!left || c.end().isBefore(c.start())) continue;
            if (c.start().isBefore(to.at()) && from.at().isBefore(c.end())) {
                d.put("verdict", EXPLAINED).put("cmdId", c.intent().cmdId());
                return;
            }
            // One instant holds both ends: the clock is too coarse to say on which side of the reading the change was.
            if (from.at().equals(to.at()) && !c.start().isAfter(to.at()) && !from.at().isAfter(c.end())) {
                d.put("cmdId", c.intent().cmdId());
                undecided(d, CLOCK);
                return;
            }
        }
        for (Command c : open) {
            if (!c.start().isBefore(to.at())) continue;
            open.remove(c);
            d.put("cmdId", c.intent().cmdId());
            undecided(d, c.declared() ? UNCONFIRMED : UNDECLARED);
            return;
        }
        if (!covered(t, from.at(), to.at())) { undecided(d, LEDGER_INCOMPLETE); return; }
        if (untimed) { undecided(d, CLOCK); return; }
        d.put("verdict", NOT_IN_LEDGER);
    }

    private static void undecided(ObjectNode d, String reason) { d.put("verdict", UNDECIDED).put("reason", reason); }

    /** Whether the ledgers given here hold everything from {@code since} to {@code until} of every edge the release lets change the tag. */
    private boolean covered(Tag t, Instant since, Instant until) {
        for (Target target : t.targets()) {
            boolean found = false;
            for (LedgerRecord.Chain c : ledger.chains()) {
                if (target.edge() != null && !(target.edge().equals(c.edge()) && target.group().equals(c.group()))) continue;
                if (c.since() != null && since.isBefore(c.since())) return false;
                if (c.missing(since, until)) return false;
                found = true;
            }
            if (!found) return false;
        }
        return true;
    }

    // ---- the data of each event ---------------------------------------------------------------------------------

    private static ObjectNode definition(Release r, Tag t) {
        ObjectNode d = object().put("tag", t.node()).put("device", t.device()).put("metric", t.metric()).put("valueType", t.valueType());
        d.putObject("release").put("id", r.id()).put("version", r.version()).put("sha256", r.sha256());
        d.putObject("source").put("id", t.sourceId()).put("version", t.sourceVersion());
        ArrayNode by = d.putArray("changedBy");
        for (Target x : t.targets()) {
            ObjectNode o = by.addObject().put("kind", x.kind()).put("id", x.id()).put("version", x.version());
            if (x.edge() != null) o.put("group", x.group()).put("edge", x.edge()).put("method", x.method());
        }
        if (!t.silentMethods().isEmpty()) t.silentMethods().forEach(d.putArray("undeclaredMethods")::add);
        return d;
    }

    private static ObjectNode command(String node, Command c) {
        CommandEvent i = c.intent();
        ObjectNode d = object().put("tag", node).put("cmdId", i.cmdId()).put("group", i.group()).put("edge", i.edge()).put("subject", i.subject())
                .put("command", i.command()).put("requested", i.value()).put("outcome", c.outcome() == null ? i.outcome() : c.outcome().outcome());
        String reason = c.outcome() == null ? i.reason() : c.outcome().reason();
        if (reason != null) d.put("reason", reason);
        if (c.outcome() != null) d.put("doneAt", c.outcome().at());
        if (!c.declared()) d.put("effects", "undeclared");
        if (c.before() != null) d.set("before", observed(c.before()));
        if (c.after() != null) d.set("after", observed(c.after()));
        return d;
    }

    private static ObjectNode observed(ObservedValue o) {
        return object().put("value", o.value()).put("statusCode", o.statusCode()).put("sourceTimestamp", o.sourceTimestamp())
                .put("serverTimestamp", o.serverTimestamp()).put("readAt", o.readAt());
    }

    /** The samples, with the ones that repeat a value folded into one entry that says how many there were and over what time. */
    private static void runs(String node, List<Samples.Sample> read, List<Entry> out) {
        Samples.Sample first = null, last = null;
        int n = 0;
        for (Samples.Sample s : read) {
            if (first != null && Objects.equals(first.value(), s.value()) && first.statusCode() == s.statusCode()
                    && Objects.equals(first.definitionSha256(), s.definitionSha256())) {
                last = s;
                n++;
                continue;
            }
            if (first != null) out.add(run(node, first, last, n));
            first = last = s;
            n = 1;
        }
        if (first != null) out.add(run(node, first, last, n));
    }

    private static Entry run(String node, Samples.Sample first, Samples.Sample last, int n) {
        ObjectNode d = object().put("tag", node).put("value", first.value()).put("statusCode", first.statusCode()).put("first", when(first).toString())
                .put("last", when(last).toString()).put("samples", n);
        if (first.sourceTime() != null) d.put("sourceTimestamp", first.sourceTime().toString());
        if (first.definitionSha256() != null) d.put("definitionSha256", first.definitionSha256());
        return new Entry("reading", when(first), d);
    }

    // ---- values and times --------------------------------------------------------------------------------------

    private static Instant when(Samples.Sample s) {
        return s.serverTime() != null ? s.serverTime() : s.sourceTime() != null ? s.sourceTime() : Instant.EPOCH;
    }

    /** One spelling per value, so that a sample's 1500 and the ledger's "1500.0" are the same reading of a number. */
    static String key(String type, String value) {
        if (value == null) return null;
        try {
            return switch (type) {
                case "Boolean", "String" -> value;
                case "Float32" -> new BigDecimal(Float.toString(Float.parseFloat(value))).stripTrailingZeros().toPlainString();
                default -> new BigDecimal(value).stripTrailingZeros().toPlainString();
            };
        } catch (NumberFormatException notANumber) {
            return value;   // NaN and the infinities
        }
    }

    private static boolean good(long statusCode) { return (statusCode >>> 30 & 3) == 0; }

    private static boolean good(ObservedValue o) { return o.statusCode() != null && good(o.statusCode()); }

    /** Samples carry milliseconds, so both are held to them. */
    private static Instant ms(Instant t) { return t.truncatedTo(ChronoUnit.MILLIS); }

    private static Instant server(ObservedValue o) { return ms(Instant.parse(o.serverTimestamp())); }
}
