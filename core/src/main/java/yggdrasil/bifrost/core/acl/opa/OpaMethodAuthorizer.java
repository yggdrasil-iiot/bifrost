package yggdrasil.bifrost.core.acl.opa;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import yggdrasil.bifrost.core.acl.Decision;
import yggdrasil.bifrost.core.acl.Target;
import java.time.Instant;
import java.util.*;

/** The OPA half of the governed Method check: evaluates command_method.wasm in-process (Chicory) over facts the
 *  caller has already verified, after CommandAuthorizer has admitted the call. Fail-closed: an evaluation error,
 *  an empty result or any violation is a deny whose reason lists the violations, sorted. */
public final class OpaMethodAuthorizer {
    private static final ObjectMapper M = new ObjectMapper();
    private final OpaPolicy policy;

    public OpaMethodAuthorizer() { this.policy = OpaPolicy.fromResource("/opa/command_method.wasm"); }
    OpaMethodAuthorizer(OpaPolicy policy) { this.policy = policy; }   // test seam

    /** One Method the call may reach: its one input, by name and type, and either the inclusive bounds on its value or,
     *  for a Method that needs a work order, the strings it may be. */
    public record MethodEntry(String input, String type, Double min, Double max, List<String> allowed) {
        public MethodEntry(String input, String type, double min, double max) {this(input, type, min, max, null);}
        public static MethodEntry workOrder(String input, List<String> allowed) {return new MethodEntry(input, "String", null, null, allowed);}
    }

    /** What the policy sees. Grants are the ActivationAction JSON names each principal holds on the stream;
     *  distinctKeys and headMatch are the caller's own verification results. methods is the table the caller built for
     *  this call (input.methods); a Method missing from it is denied. */
    public record MethodFacts(String proposer, Collection<String> proposerGrants, String approver, Collection<String> approverGrants,
                              boolean distinctKeys, Instant notBefore, Instant notAfter, Instant now, boolean headMatch,
                              boolean evidenceUsable, Target target, String methodNodeId, String inputName, String inputType, Object value,
                              Map<String, MethodEntry> methods) {}

    public Decision authorize(MethodFacts f) {
        try {
            ObjectNode input = M.createObjectNode();
            ObjectNode p = input.putObject("proposer");
            p.put("principal", f.proposer());
            f.proposerGrants().forEach(p.putArray("grants")::add);
            ObjectNode a = input.putObject("approver");
            a.put("principal", f.approver());
            f.approverGrants().forEach(a.putArray("grants")::add);
            input.put("distinctKeys", f.distinctKeys());
            input.putObject("window").put("notBefore", f.notBefore().getEpochSecond()).put("notAfter", f.notAfter().getEpochSecond());
            input.put("now", f.now().getEpochSecond());
            input.put("headMatch", f.headMatch());
            input.putObject("evidence").put("usable", f.evidenceUsable());
            input.putObject("target").put("group", f.target().group()).put("edge", f.target().edge()).put("device", f.target().device());
            input.put("method", f.methodNodeId());
            input.putArray("inputs").addObject().put("name", f.inputName()).put("type", f.inputType()).set("value", M.valueToTree(f.value()));
            ObjectNode methods = input.putObject("methods");
            f.methods().forEach((id, m) -> {
                ObjectNode e = methods.putObject(id).put("input", m.input()).put("type", m.type());
                if (m.allowed() == null) e.put("min", m.min()).put("max", m.max());
                else m.allowed().forEach(e.put("workOrder", true).putArray("allowed")::add);
            });

            JsonNode dec = M.readTree(policy.eval(M.writeValueAsString(input))).path(0).path("result");
            if (dec.isMissingNode()) return Decision.deny("opa: empty result set (deny-by-default)");
            if (dec.path("allow").asBoolean(false)) return Decision.allow("command_method");
            List<String> v = new ArrayList<>();
            dec.path("violations").forEach(x -> v.add(x.asText()));
            Collections.sort(v);                                              // a set: no order from the module
            return Decision.deny("opa: " + (v.isEmpty() ? "deny" : String.join(",", v)));
        } catch (Exception e) {
            return Decision.deny("opa-eval-error: " + e.getMessage());       // fail-closed
        }
    }
}
