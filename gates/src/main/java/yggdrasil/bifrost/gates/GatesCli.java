package yggdrasil.bifrost.gates;

import java.util.Arrays;

/**
 * Single dispatcher entrypoint for the Bifrost CI gate CLIs.
 * Usage: gates &lt;mapping|command|edge-kit|schema|spec|template|adapt-template|policy|policy-eval|provenance|activate|active|activation-log|activation|identity|federation|acl-project|command-log|tag-history|model-reconcile|conduit-project&gt; &lt;args...&gt;
 */
public final class GatesCli {

    public static void main(String[] args) { System.exit(run(args)); }

    public static int run(String[] args) {
        if (args.length == 0) {
            System.err.println("Usage: gates <mapping|command|edge-kit|schema|spec|template|adapt-template|policy|policy-eval|provenance|activate|active|activation-log|activation|identity|federation|acl-project|command-log|tag-history|model-reconcile|conduit-project> <args...>");
            return 2;
        }
        String sub = args[0];
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        switch (sub) {
            case "mapping":
                return MappingGate.run(rest);
            case "command":
                return CommandGate.run(rest);
            case "schema":
                return SchemaGate.run(rest);
            case "spec":
                return SpecGate.run(rest);
            case "template":
                return TemplateGate.run(rest);
            case "adapt-template":
                return AdaptTemplate.run(rest);
            case "policy":
                return PolicyGate.run(rest);
            case "policy-eval":
                return PolicyEvalGate.run(rest);
            case "provenance":
                return ProvenancePublish.run(rest);
            case "activate":
            case "active":
            case "activation-log":
                return ActivateGate.run(args);
            case "activation":
                return ActivateGate.run(args);
            case "identity":
                return IdentityGate.run(rest);
            case "acl-project":
                return AclProjectGate.run(rest);
            case "command-log":
                return CommandLogGate.run(rest);
            case "tag-history":
                return TagHistoryGate.run(rest);
            case "model-reconcile":
                return ModelReconcileGate.run(rest);
            case "conduit-project":
                return ConduitProjectGate.run(rest);
            case "edge-kit":
                return EdgeKitGate.run(rest);
            case "federation":
                return FederationGate.run(rest);
            default:
                System.err.println("unknown subcommand: " + sub);
                return 2;
        }
    }
}
