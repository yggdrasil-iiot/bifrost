package yggdrasil.bifrost.core.command;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import yggdrasil.bifrost.core.acl.*;
import yggdrasil.bifrost.core.activation.*;
import yggdrasil.bifrost.core.identity.AuthorizedKeys;
import yggdrasil.bifrost.core.mapping.*;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.cert.*;
import java.time.*;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** The folder one command edge is installed from, derived from the published release: its environment, the certificates
 *  its server may present, and a table of the equipment it may command. What the release does not say stays for a person
 *  to fill in: the two addresses, who may command each piece of equipment and with which values, and which candidate
 *  certificate is the plant's. A new kit therefore starts nothing and permits nothing. It never writes a key.
 *  Refusals are IllegalArgumentExceptions whose message is the reason code. */
public final class EdgeKit {
    static final String UNFILLED = "FILL-IN";
    static final List<String> COLUMNS = List.of("equipment", "method", "principal", "allowed");
    private static final Set<String> ON = Set.of("on", "true", "1");

    private EdgeKit() {}

    /** What the current release says about one command edge. {@code notCovered} are its links of an older contract. */
    record Edge(JsonNode head, List<WorkOrderCommand.Link> links, List<String> notCovered, String serverUri, Map<String, byte[]> certificates) {}

    /** The OPC UA application URI a command edge announces and its certificate carries. Each part is folded before joining,
     *  because a Sparkplug group may contain the separator. */
    public static String applicationUri(String group, String edge) {return "urn:bifrost:heimdall:" + fold(group) + ":" + fold(edge);}
    private static String fold(String s) {return s == null ? "" : s.replaceAll("[:/]", "-");}

    static Edge read(Path registry, String stream, String group, String edge, Clock clock) throws Exception {
        JsonNode head = new MappingRegistry(registry, clock, () -> {}).verifyHead(stream);
        CommandLink.Release release = CommandLink.Release.of(registry, head.path("head"));
        List<WorkOrderCommand.Link> links = new ArrayList<>();
        for (WorkOrderCommand.Link l : WorkOrderCommand.links(release)) if (l.group().equals(group) && l.edge().equals(edge)) links.add(l);
        links.sort(Comparator.comparing(WorkOrderCommand.Link::device).thenComparing(WorkOrderCommand.Link::methodNodeId));
        List<String> older = CommandLink.olderMethods(release, group, edge);
        require(!links.isEmpty() || !older.isEmpty(), "edge-kit.edge-unknown");
        require(!links.isEmpty(), "edge-kit.no-work-order-commands");
        // Heimdall opens one OPC UA session, so an edge whose equipment sits on two servers is two edges.
        require(links.stream().map(l -> l.endpoint().applicationUri()).distinct().count() == 1, "edge-kit.servers");
        Map<String, byte[]> certs = new TreeMap<>();
        for (var l : links) for (var c : l.endpoint().certificates()) certs.put(c.thumbprintSha1(), c.der());
        return new Edge(head, links, older, links.get(0).endpoint().applicationUri(), certs);
    }

    /** Write the kit into a new folder. {@code grants} is an earlier kit's table: its answers are carried over for each
     *  equipment and Method the release still has, and the rest is reported, never dropped silently. */
    public static ObjectNode build(Path registry, String stream, String group, String edge, Path out, String broker, String server,
                                   Path grants, Clock clock) throws Exception {
        require(!Files.exists(out), "edge-kit.out-exists");
        Edge e = read(registry, stream, group, edge, clock);
        Map<List<String>, String[]> earlier = new LinkedHashMap<>();
        if (grants != null) for (String[] row : table(grants)) earlier.put(List.of(row[0], row[1]), row);
        ArrayNode added = JSON.createArrayNode();
        StringBuilder csv = new StringBuilder(String.join(",", COLUMNS)).append('\n');
        for (var l : e.links()) {
            String[] row = earlier.remove(List.of(l.device(), l.methodNodeId()));
            if (row == null) {row = new String[]{l.device(), l.methodNodeId(), "", ""}; added.add(l.device());}
            csv.append(String.join(",", Arrays.stream(row).map(EdgeKit::quoted).toList())).append('\n');
        }
        Path parent = out.toAbsolutePath().normalize().getParent();
        Files.createDirectories(parent);
        Path staging = Files.createTempDirectory(parent, ".edge-kit-");
        Files.createDirectories(staging.resolve("policy"));
        Files.createDirectories(staging.resolve("trust/trusted/certs"));
        Files.createDirectories(staging.resolve("trust/candidates"));
        for (var c : e.certificates().entrySet()) Files.write(staging.resolve("trust/candidates/" + c.getKey() + ".der"), c.getValue());
        Files.writeString(staging.resolve("policy/grants.csv"), csv);
        Files.writeString(staging.resolve("edge.env"), env(registry, group, edge, broker, server));
        ObjectNode kit = object().put("kind", "edge-kit").put("schemaVersion", "1.0.0").put("streamId", stream).put("group", group).put("edge", edge)
            .put("applicationUri", applicationUri(group, edge)).put("serverApplicationUri", e.serverUri());
        kit.set("head", e.head().path("head"));
        Files.write(staging.resolve("kit.json"), bytes(kit));
        Files.writeString(staging.resolve("CHECKLIST.md"), checklist(kit, e));
        Files.move(staging, out);
        ObjectNode r = object().put("kind", "edge-kit-build").put("streamId", stream).put("group", group).put("edge", edge).put("equipment", e.links().size())
            .put("carriedOver", grants == null ? 0 : e.links().size() - added.size());
        r.set("added", grants == null ? JSON.createArrayNode() : added);
        ArrayNode gone = r.putArray("noLongerReleased");
        for (var k : earlier.keySet()) gone.add(k.get(0));
        r.set("notCovered", JSON.valueToTree(e.notCovered()));
        return r;
    }

    /** Turn the filled table into the edge's command policy. A row with neither column filled grants nothing and is
     *  counted; a half-filled row is refused, as is anything the release or the registry does not know. */
    public static ObjectNode policy(Path kit, boolean replace, Clock clock) throws Exception {
        JsonNode k = kit(kit);
        Map<String, String> env = env(kit);
        Path registry = registry(kit, env), to = kit.resolve("policy/policy.json");
        require(replace || !Files.exists(to), "edge-kit.policy-exists");
        Edge e = read(registry, text(k, "streamId"), text(k, "group"), text(k, "edge"), clock);
        AuthorizedKeys keys = AuthorizedKeys.load(registry);
        Map<List<String>, WorkOrderCommand.Link> known = new HashMap<>();
        for (var l : e.links()) known.put(List.of(l.device(), l.methodNodeId()), l);
        ArrayNode rules = JSON.createArrayNode();
        int empty = 0;
        Set<List<String>> seen = new HashSet<>();
        for (String[] row : table(kit.resolve("policy/grants.csv"))) {
            var l = known.get(List.of(row[0], row[1]));
            require(l != null, "edge-kit.grant-outside-release:" + row[0]);
            require(seen.add(List.of(row[0], row[1])), "edge-kit.grant-duplicate:" + row[0]);
            List<String> allowed = Arrays.stream(row[3].split(";")).map(String::strip).filter(s -> !s.isEmpty()).distinct().toList();
            String who = row[2].strip();
            if (who.isEmpty() && allowed.isEmpty()) {empty++; continue;}
            require(!who.isEmpty() && !allowed.isEmpty(), "edge-kit.grant-incomplete:" + row[0]);
            require(!keys.declaredFor(who).isEmpty(), "edge-kit.principal-unregistered:" + who);
            ObjectNode rule = rules.addObject().put("id", l.id()).put("principal", who);
            rule.putObject("target").put("group", l.group()).put("edge", l.edge()).put("device", l.device());
            rule.put("command", l.methodNodeId()).putObject("constraint").put("type", "String").set("allowed", JSON.valueToTree(allowed));
        }
        ObjectNode doc = object().put("version", "1.0.0").put("default", "deny");
        doc.set("rules", rules);
        Path pending = Files.createTempFile(to.getParent(), ".policy-", ".json");
        Files.writeString(pending, yggdrasil.bifrost.core.schema.JsonMapperFactory.prettyWriter(JSON).writeValueAsString(doc) + "\n");
        Files.move(pending, to, StandardCopyOption.REPLACE_EXISTING);
        return object().put("kind", "edge-kit-policy").put("equipment", e.links().size()).put("granted", rules.size()).put("notGranted", e.links().size() - rules.size())
            .put("emptyRows", empty);
    }

    /** Whether the edge may be started from this folder, read from files only: against the release that is current now, not
     *  the one the kit was built from. Equipment without a grant is counted, not a finding, so an edge can start with one. */
    public static ObjectNode check(Path kit, Clock clock) throws Exception {
        JsonNode k = kit(kit);
        Map<String, String> env = env(kit);
        List<String> found = new ArrayList<>();
        for (String key : List.of("MQTT_URL", "OPCUA_URL")) if (env.getOrDefault(key, UNFILLED).equals(UNFILLED)) found.add("env.unfilled:" + key);
        if (!text(k, "group").equals(env.get("SPB_GROUP")) || !text(k, "edge").equals(env.get("SPB_EDGE"))) found.add("env.edge");
        for (String key : List.of("REQUIRE_SIGNED_COMMAND", "REQUIRE_SIGNED_ACTIVATION"))
            if (!ON.contains(env.getOrDefault(key, "on").toLowerCase(Locale.ROOT))) found.add("env.signing-off:" + key);
        Path registry = registry(kit, env);
        Edge e = read(registry, text(k, "streamId"), text(k, "group"), text(k, "edge"), clock);
        ObjectNode r = object().put("kind", "edge-kit-check").put("streamId", text(k, "streamId")).put("group", text(k, "group")).put("edge", text(k, "edge"));
        r.set("head", e.head().path("head"));
        r.put("headExpires", text(e.head(), "expires")).put("releasedSinceBuild", !e.head().path("head").equals(k.path("head")))
            .put("logOnly", ON.contains(env.getOrDefault("ENFORCEMENT_LOG_ONLY", "off").toLowerCase(Locale.ROOT)));
        identity(kit, env, k, clock, found, r);
        trust(kit, env, e, found);
        ActivationPolicy duties = ActivationPolicyStore.load(registry);
        AuthorizedKeys keys = AuthorizedKeys.load(registry);
        r.put("equipment", e.links().size()).put("granted", grants(kit, env, text(k, "streamId"), duties, keys, e, found));
        for (String issuer : new TreeSet<>(e.links().stream().map(WorkOrderCommand.Link::issuer).toList()))
            if (duties.rules().stream().noneMatch(x -> WorkOrderCommand.mayAttest(duties, x.principal(), issuer, text(k, "streamId")) && !keys.declaredFor(x.principal()).isEmpty()))
                found.add("work-order.no-attester:" + issuer);
        ledger(kit, env, k, registry, found, r);
        r.set("notCovered", JSON.valueToTree(e.notCovered()));
        r.put("ready", found.isEmpty()).set("findings", JSON.valueToTree(found));
        return r;
    }

    private static void identity(Path kit, Map<String, String> env, JsonNode k, Clock clock, List<String> found, ObjectNode r) throws Exception {
        r.putNull("identityThumbprint");
        String dir = env.get("HEIMDALL_IDENTITY_DIR");
        Path cert = dir == null ? null : kit.resolve(dir).resolve("edge-cert.der");
        if (cert == null || !Files.isRegularFile(cert)) {found.add("identity.missing"); return;}
        byte[] der = Files.readAllBytes(cert);
        ServerCertificates.Parsed p;
        X509Certificate x;
        try {p = ServerCertificates.parse(der); x = x509(der);} catch (IllegalArgumentException | CertificateException bad) {found.add("identity.unreadable"); return;}
        r.put("identityThumbprint", p.thumbprintSha1()).put("identityNotAfter", x.getNotAfter().toInstant().toString());
        if (!p.applicationUri().equals(env.getOrDefault("HEIMDALL_APPLICATION_URI", text(k, "applicationUri")))) found.add("identity.uri");
        if (!clock.instant().isBefore(x.getNotAfter().toInstant())) found.add("identity.expired");
    }

    /** The command ledger's head: signed, by a key the registry has, and nothing missing. A kit from before heads existed has none. */
    private static void ledger(Path kit, Map<String, String> env, JsonNode k, Path registry, List<String> found, ObjectNode r) throws Exception {
        boolean on = ON.contains(env.getOrDefault("REQUIRE_COMMAND_LEDGER_HEAD", "off").toLowerCase(Locale.ROOT));
        r.put("ledgerSealed", on);
        if (!on) return;
        if (!env.containsKey("COMMAND_LEDGER_PATH")) {found.add("ledger.unset"); return;}
        try {
            LedgerAudit a = LedgerAudit.of(CommandLedger.directory(kit.resolve(env.get("COMMAND_LEDGER_PATH")), text(k, "group"), text(k, "edge")), registry);
            if (a.head() == null) found.add("ledger.not-sealed");
            else if (a.finding() != null) found.add("ledger.untrusted:" + a.finding());
        } catch (LedgerUntrusted bad) {found.add("ledger.untrusted:" + bad.getMessage());}
    }

    private static void trust(Path kit, Map<String, String> env, Edge e, List<String> found) throws Exception {
        Path dir = env.get("HEIMDALL_SERVER_TRUST_DIR") == null ? null : kit.resolve(env.get("HEIMDALL_SERVER_TRUST_DIR")).resolve("trusted/certs");
        Set<String> trusted = new TreeSet<>();
        if (dir != null && Files.isDirectory(dir)) try (var files = Files.list(dir)) {
            for (Path f : files.sorted().toList()) {
                try {trusted.add(ServerCertificates.parse(Files.readAllBytes(f)).thumbprintSha1());}
                catch (IllegalArgumentException bad) {found.add("trust.unreadable:" + f.getFileName());}
            }
        }
        for (String t : e.certificates().keySet()) if (!trusted.contains(t)) found.add("trust.missing:" + t);
        for (String t : trusted) if (!e.certificates().containsKey(t)) found.add("trust.unlisted:" + t);
    }

    private static int grants(Path kit, Map<String, String> env, String stream, ActivationPolicy duties, AuthorizedKeys keys, Edge e, List<String> found) throws Exception {
        Path file = env.get("POLICY_PATH") == null ? null : kit.resolve(env.get("POLICY_PATH"));
        if (file == null || !Files.isRegularFile(file)) {found.add("policy.missing"); return 0;}
        CommandPolicy policy;
        try {policy = AclMapperFactory.create().readValue(Files.readAllBytes(file), CommandPolicy.class);}
        catch (java.io.IOException bad) {found.add("policy.invalid"); return 0;}
        if (policy == null || policy.rules() == null || !"deny".equals(policy.defaultEffect())) {found.add("policy.invalid"); return 0;}
        Set<String> granted = new HashSet<>();
        for (Rule rule : policy.rules()) {
            if (e.notCovered().contains(rule.command())) continue;
            Target t = rule.target();
            var link = t == null ? null : e.links().stream().filter(l -> l.group().equals(t.group()) && l.edge().equals(t.edge())
                && l.device().equals(t.device()) && l.methodNodeId().equals(rule.command())).findFirst().orElse(null);
            Constraint c = rule.constraint();
            if (link == null) found.add("policy.outside-release:" + rule.id());
            else if (rule.principal() == null || keys.declaredFor(rule.principal()).isEmpty()) found.add("policy.principal-unregistered:" + rule.id());
            else if (!new ActivationAuthorizer().authorize(duties, rule.principal(), ActivationAction.PROPOSE_COMMAND, CommandProposal.GRANT_TARGET,
                CommandProposal.GRANT_KIND, stream).allowed()) found.add("policy.principal-not-granted:" + rule.id());
            else if (c == null || !"String".equals(c.type()) || c.allowed() == null || c.allowed().isEmpty()) found.add("policy.no-values:" + rule.id());
            else granted.add(link.id());
        }
        return granted.size();
    }

    private static X509Certificate x509(byte[] der) throws CertificateException {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
    }
    private static JsonNode kit(Path dir) throws Exception {
        require(Files.isRegularFile(dir.resolve("kit.json")), "edge-kit.not-a-kit");
        JsonNode k = MappingJson.read(dir.resolve("kit.json"));
        require(text(k, "kind").equals("edge-kit") && text(k, "schemaVersion").equals("1.0.0"), "edge-kit.not-a-kit");
        return k;
    }
    private static Path registry(Path kit, Map<String, String> env) {
        require(env.containsKey("REGISTRY_PATH"), "edge-kit.registry");
        Path r = kit.resolve(env.get("REGISTRY_PATH"));
        require(Files.isDirectory(r), "edge-kit.registry");
        return r;
    }

    private static String env(Path registry, String group, String edge, String broker, String server) {
        String[][] lines = {
            {"MQTT_URL", broker == null ? UNFILLED : broker}, {"OPCUA_URL", server == null ? UNFILLED : server},
            {"SPB_GROUP", group}, {"SPB_EDGE", edge}, {"REGISTRY_PATH", registry.toAbsolutePath().normalize().toString().replace('\\', '/')},
            {"POLICY_PATH", "policy/policy.json"}, {"COMMAND_LEDGER_PATH", "ledger"}, {"REQUIRE_COMMAND_LEDGER", "on"}, {"REQUIRE_COMMAND_LEDGER_HEAD", "on"},
            {"HEIMDALL_IDENTITY_DIR", "identity"}, {"HEIMDALL_SERVER_TRUST_DIR", "trust"},
            {"REQUIRE_SIGNED_COMMAND", "on"}, {"REQUIRE_SIGNED_ACTIVATION", "on"}};
        StringBuilder b = new StringBuilder("# Relative paths start at this folder: run Heimdall from here.\n");
        for (String[] l : lines) {require(!l[1].contains("\n") && !l[1].contains("\r"), "edge-kit.value"); b.append(l[0]).append('=').append(l[1]).append('\n');}
        return b.toString();
    }
    private static Map<String, String> env(Path kit) throws Exception {
        Map<String, String> env = new HashMap<>();
        for (String line : Files.readString(kit.resolve("edge.env")).lines().toList()) {
            int eq = line.indexOf('=');
            // A blank value is an unset one to Heimdall too, which then falls back to its demo defaults.
            if (!line.startsWith("#") && eq > 0 && !line.substring(eq + 1).isBlank()) env.put(line.substring(0, eq).strip(), line.substring(eq + 1).strip());
        }
        return env;
    }

    private static String checklist(JsonNode kit, Edge e) {
        return """
            # Edge %s / %s

            From release %s %s: %d pieces of equipment, OPC UA server `%s`.

            1. Mint the edge's key here; it never leaves this folder.
               `java -cp bifrost-heimdall.jar yggdrasil.bifrost.heimdall.EdgeIdentity --print-thumbprint identity %s`
            2. Give the printed thumbprint to the OPC UA server's administrator, who lets only that certificate call the Methods.
            3. Make the key that signs this edge's command ledger, and its first signature. Add the printed line to the registry's `identity/edge-keys.jsonl`.
               `java -cp bifrost-heimdall.jar yggdrasil.bifrost.heimdall.EdgeLedger seal identity ledger %s %s`
            4. Compare each file in `trust/candidates` with the certificate the server shows on site, and move the matching ones to `trust/trusted/certs`.
            5. Set `MQTT_URL` and `OPCUA_URL` in `edge.env`.
            6. `gates edge-kit policy .` with `policy/grants.csv` still empty: a policy that permits nothing.
            7. `gates edge-kit check .` until it says `"ready": true`, then start Heimdall and see that a command is refused.
            8. Fill `principal` and `allowed` (values separated by `;`) for one piece of equipment, run `gates edge-kit policy . --replace` and `check`, restart, and command it once.
            9. Fill in the rest of the line and repeat.
            """.formatted(text(kit, "group"), text(kit, "edge"), text(kit.path("head"), "id"), text(kit.path("head"), "version"), e.links().size(),
            e.serverUri(), text(kit, "applicationUri"), text(kit, "group"), text(kit, "edge"));
    }

    private static String quoted(String s) {return s.matches("(?s).*[\",\r\n].*") ? '"' + s.replace("\"", "\"\"") + '"' : s;}

    /** RFC 4180 rows under the known header; a spreadsheet's byte order mark and CRLF are accepted, empty lines skipped. */
    static List<String[]> table(Path file) throws Exception {
        String s = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        if (s.startsWith("\uFEFF")) s = s.substring(1);
        List<String[]> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder cell = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i <= s.length(); i++) {
            char c = i == s.length() ? '\n' : s.charAt(i);
            if (quoted) {
                require(i < s.length(), "edge-kit.table");
                if (c != '"') cell.append(c);
                else if (i + 1 < s.length() && s.charAt(i + 1) == '"') {cell.append('"'); i++;}
                else quoted = false;
            } else if (c == '"' && cell.isEmpty()) quoted = true;
            else if (c == ',' || c == '\n') {
                row.add(cell.toString().strip());
                cell.setLength(0);
                if (c == ',') continue;
                if (row.stream().anyMatch(v -> !v.isEmpty())) rows.add(row.toArray(String[]::new));
                row.clear();
            } else if (c != '\r') cell.append(c);
        }
        require(!rows.isEmpty() && Arrays.asList(rows.get(0)).equals(COLUMNS), "edge-kit.table");
        rows.remove(0);
        for (String[] r : rows) require(r.length == COLUMNS.size(), "edge-kit.table");
        return rows;
    }
}
