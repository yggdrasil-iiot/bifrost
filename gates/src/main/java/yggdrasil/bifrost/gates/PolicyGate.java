package yggdrasil.bifrost.gates;

import com.fasterxml.jackson.databind.ObjectMapper;
import yggdrasil.bifrost.core.acl.AclMapperFactory;
import yggdrasil.bifrost.core.acl.CommandPolicy;
import yggdrasil.bifrost.core.acl.Constraint;
import yggdrasil.bifrost.core.acl.Rule;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Pre-deployment command policy gate for CI. Exit codes: 0=pass, 1=semantic lint violation, 2=error/parse/usage.
 * Usage: PolicyGate &lt;policyJson&gt;
 */
public final class PolicyGate {

    public static void main(String[] args) { System.exit(run(args)); }

    public static int run(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: PolicyGate <policyJson>");
            return 2;
        }
        CommandPolicy policy;
        try {
            ObjectMapper m = AclMapperFactory.create();  // FAIL_ON_UNKNOWN_PROPERTIES
            policy = m.readValue(Path.of(args[0]).toFile(), CommandPolicy.class);
        } catch (Exception e) {
            System.err.println("[ACL-GATE] ERROR (parse/IO): " + e.getMessage());
            return 2;  // covers unknown-field rejection and malformed JSON
        }
        List<String> v = lint(policy);
        if (v.isEmpty()) {
            System.out.println("[ACL-GATE] PASS (rules=" + policy.rules().size() + ")");
            return 0;
        }
        System.out.println("[ACL-GATE] FAIL - violations:");
        for (String s : v) System.out.println("  - " + s);
        return 1;
    }

    private static List<String> lint(CommandPolicy p) {
        List<String> v = new ArrayList<>();
        // default must be "deny" — deny-by-default is mandatory
        if (!"deny".equals(p.defaultEffect())) v.add("[lint-1] default must be \"deny\" (got " + p.defaultEffect() + ")");
        // duplicate rule ids produce ambiguous first-match ordering
        Set<String> seen = new HashSet<>();
        for (Rule r : p.rules()) {
            if (!seen.add(r.id())) v.add("[lint-2] duplicate rule id: " + r.id());
        }
        for (Rule r : p.rules()) {
            Constraint c = r.constraint();
            // an ENTIRELY empty constraint (no type, no bounds) is meaningless and likely a mistake.
            // Value RANGES now live in the governed conformance model (migrated out of policy.json in
            // a98e3cf), so a type-only constraint is VALID — it type-checks the value while conformance
            // enforces the range. Only flag when there is neither a type nor bounds.
            if (c != null && c.type() == null && c.min() == null && c.max() == null && c.allowed() == null) {
                v.add("[lint-3] empty constraint (no type / min / max): rule " + r.id());
            }
            // A list of strings and a numeric range are two different constraints; the edge admits nothing under a mix.
            if (c != null && c.allowed() != null && (!"String".equals(c.type()) || c.allowed().isEmpty() || c.min() != null || c.max() != null)) {
                v.add("[lint-6] allowed takes type String, at least one value and no min / max: rule " + r.id());
            }
            // over-grant: group=* and edge=* with no value constraint allows any payload value
            if (c == null && "*".equals(r.target().group()) && "*".equals(r.target().edge())) {
                v.add("[lint-4] over-grant (group=* edge=* with no constraint): rule " + r.id());
            }
            // A rule with no principal (or "*") admits EVERY signed principal once the edge is
            // matching on it. Without this check the command-identity enforcement is one missing
            // JSON key away from nothing, and the key is easy to leave out because it was inert
            // for as long as CommandAuthorizer ignored the field.
            if (r.principal() == null || r.principal().isBlank() || "*".equals(r.principal())) {
                v.add("[lint-5] rule must name a principal (got "
                        + (r.principal() == null ? "none" : "\"" + r.principal() + "\"")
                        + "): rule " + r.id());
            }
        }
        return v;
    }
}
