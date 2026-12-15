package yggdrasil.bifrost.gates;

import com.fasterxml.jackson.databind.node.ObjectNode;
import yggdrasil.bifrost.core.acl.AclMapperFactory;
import yggdrasil.bifrost.core.acl.CommandAuthorizer;
import yggdrasil.bifrost.core.acl.CommandPolicy;
import yggdrasil.bifrost.core.acl.CommandRequest;
import yggdrasil.bifrost.core.acl.Decision;
import yggdrasil.bifrost.core.acl.Target;
import yggdrasil.bifrost.core.identity.AuthorizedKeys;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import static yggdrasil.bifrost.core.mapping.MappingJson.object;

/**
 * Shows the verdict a command policy would give one command, before any edge runs it. Reads files only and
 * publishes nothing.
 *
 * <p>Distinct from {@code policy}, which lints the policy file's form, and from {@code command}, which verifies,
 * approves and publishes command envelopes. The verdict comes from the edge's own {@link CommandAuthorizer}
 * over the same policy parser, so the two cannot disagree on the rules. With {@code --registry} the principal
 * must also hold a key in {@code identity/authorized-keys.jsonl}; a principal without one is refused, because
 * the edge with {@code REQUIRE_SIGNED_COMMAND} on would refuse its commands before the policy is consulted.
 *
 * <p>Not checked here, and named in the output's {@code notChecked}: the activation the running edge has bound,
 * the conformance range, the device state, and the signature of a real envelope.
 *
 * <p>Exit codes: 0 allowed, 1 refused by the policy or the trust anchor, 2 usage or configuration error.
 */
public final class PolicyEvalGate {

    static final String USAGE = "usage: policy-eval --policy <policy.json> [--registry <dir>] --group <group>"
            + " --edge <edge> [--device <device>] --principal <id> --command <nodeId> [--type <type>] [--value <v>]";

    private PolicyEvalGate() {}

    public static int run(String[] args) {
        Map<String, String> a;
        try {
            a = parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            return 2;
        }
        Path policyFile = Path.of(a.get("--policy"));
        if (!Files.isRegularFile(policyFile) || !Files.isReadable(policyFile)) {
            System.err.println("[POLICY-EVAL] ERROR policy.unreadable: " + a.get("--policy"));
            return 2;
        }
        CommandPolicy policy;
        try {
            policy = AclMapperFactory.create().readValue(policyFile.toFile(), CommandPolicy.class);
        } catch (Exception e) {
            System.err.println("[POLICY-EVAL] ERROR policy.invalid: " + a.get("--policy") + ": " + e.getMessage());
            return 2;
        }
        if (policy.rules() == null) {
            System.err.println("[POLICY-EVAL] ERROR policy.invalid: no rules array in " + a.get("--policy"));
            return 2;
        }
        AuthorizedKeys keys = null;
        String registry = a.get("--registry");
        if (registry != null) {
            if (!Files.isDirectory(Path.of(registry))) {
                System.err.println("[POLICY-EVAL] ERROR registry.missing: " + registry);
                return 2;
            }
            try {
                keys = AuthorizedKeys.load(Path.of(registry));
            } catch (IllegalStateException e) {
                System.err.println("[POLICY-EVAL] ERROR " + e.getMessage());
                return 2;
            }
        }
        String type = a.get("--type");
        Object value;
        try {
            value = value(a.get("--value"), type);
        } catch (IllegalArgumentException e) {
            System.err.println("[POLICY-EVAL] ERROR " + e.getMessage());
            return 2;
        }
        String principal = a.get("--principal");
        CommandRequest req = new CommandRequest(new Target(a.get("--group"), a.get("--edge"), a.get("--device")),
                a.get("--command"), value, type, principal);

        ObjectNode out = object().put("kind", "policy-eval");
        Boolean keyRegistered = keys == null ? null : !keys.allForPrincipal(principal).isEmpty();
        Decision d = new CommandAuthorizer().authorize(policy, req);
        boolean allowed = d.allowed() && !Boolean.FALSE.equals(keyRegistered);
        out.put("decision", allowed ? "allow" : "deny");
        if (Boolean.FALSE.equals(keyRegistered)) {
            out.put("reason", "principal-not-registered");
        } else {
            out.put("reason", d.reason());
        }
        if (d.ruleId() != null) out.put("matchedRuleId", d.ruleId()); else out.putNull("matchedRuleId");
        ObjectNode checked = out.putObject("checked");
        checked.put("policy", a.get("--policy"));
        checked.put("principal", principal);
        checked.put("command", a.get("--command"));
        checked.put("type", type);
        checked.put("value", String.valueOf(value));
        if (keyRegistered == null) checked.put("trustedKey", "not-checked (no --registry)");
        else checked.put("trustedKey", keyRegistered ? "registered" : "not-registered");
        out.putArray("notChecked").add("bound-activation").add("conformance-range").add("device-state")
                .add("envelope-signature");
        try {
            MappingGate.emit(out);
        } catch (Exception e) {
            System.err.println("[POLICY-EVAL] ERROR " + e.getMessage());
            return 2;
        }
        return allowed ? 0 : 1;
    }

    /** Booleans and numbers are typed by {@code --type}; without one a value is passed as written. */
    static Object value(String raw, String type) {
        if (raw == null) return null;
        if (type == null) return raw;
        switch (type) {
            case "Boolean":
                if (!raw.equals("true") && !raw.equals("false"))
                    throw new IllegalArgumentException("value.invalid: Boolean value must be true or false: " + raw);
                return Boolean.valueOf(raw);
            case "Double": case "Float":
                try { return Double.valueOf(raw); }
                catch (NumberFormatException e) { throw new IllegalArgumentException("value.invalid: not a number: " + raw); }
            case "Int16": case "Int32": case "Int64": case "UInt16": case "UInt32": case "UInt64":
                try { return Long.valueOf(raw); }
                catch (NumberFormatException e) { throw new IllegalArgumentException("value.invalid: not an integer: " + raw); }
            default:
                return raw;
        }
    }

    private static Map<String, String> parse(String[] args) {
        Map<String, String> a = new HashMap<>();
        for (int i = 0; i < args.length; i += 2) {
            String k = args[i];
            if (!k.startsWith("--") || i + 1 >= args.length) throw new IllegalArgumentException(USAGE);
            switch (k) {
                case "--policy", "--registry", "--group", "--edge", "--device", "--principal", "--command",
                        "--type", "--value" -> {
                    if (a.put(k, args[i + 1]) != null) throw new IllegalArgumentException("repeated option " + k);
                }
                default -> throw new IllegalArgumentException("unknown option " + k + "\n" + USAGE);
            }
        }
        for (String required : new String[]{"--policy", "--group", "--edge", "--principal", "--command"})
            if (a.get(required) == null || a.get(required).isBlank()) throw new IllegalArgumentException(USAGE);
        return a;
    }
}
