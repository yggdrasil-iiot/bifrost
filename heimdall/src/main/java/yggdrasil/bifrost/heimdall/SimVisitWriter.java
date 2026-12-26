package yggdrasil.bifrost.heimdall;

import java.util.List;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.stack.core.security.SecurityPolicy;
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.StatusCode;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;

/**
 * Gate support: puts a unit on one of the sim's line 2 stations or tools, or takes it off. The three
 * {@code Sim/} controls go in one Write request, so they reach the members in one scan. Like
 * {@link SimStatusWriter} it stands for the controller, not for a governed write.
 *
 * <pre>
 *   java -cp bifrost-heimdall.jar ...SimVisitWriter Line2/Station1/Nutrunner1 UNIT0000000000001 visit-7 true
 * </pre>
 */
public final class SimVisitWriter {

    public static void main(String[] args) throws Exception {
        if (args.length != 4) {
            System.err.println("usage: SimVisitWriter <station or tool> <unitId> <visitId> <present>");
            System.exit(2);
        }
        String endpoint = System.getenv().getOrDefault("OPCUA_URL", "opc.tcp://localhost:48400");
        OpcUaClient client = OpcUaClient.create(
                endpoint,
                endpoints -> endpoints.stream()
                        .filter(e -> SecurityPolicy.None.getUri().equals(e.getSecurityPolicyUri()))
                        .findFirst(),
                transport -> { },
                cfg -> { });
        client.connect();
        try {
            String control = "ns=2;s=Sim/" + args[0] + ".";
            List<StatusCode> wrote = client.writeValues(
                    List.of(NodeId.parse(control + "UnitId.Value"), NodeId.parse(control + "VisitId.Value"),
                            NodeId.parse(control + "VisitPresent.Value")),
                    List.of(value(args[1]), value(args[2]), value(Boolean.parseBoolean(args[3]))));
            boolean good = wrote.stream().allMatch(StatusCode::isGood);
            System.out.println("[SIMVISIT] " + args[0] + " unit=" + args[1] + " visit=" + args[2] + " present=" + args[3]
                    + " status=" + (good ? "good" : wrote));
            if (!good) {
                System.exit(1);
            }
        } finally {
            client.disconnect();
        }
    }

    private static DataValue value(Object v) {
        return new DataValue(new Variant(v));
    }

    private SimVisitWriter() {
    }
}
