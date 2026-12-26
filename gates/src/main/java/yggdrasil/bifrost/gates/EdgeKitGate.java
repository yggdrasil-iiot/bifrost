package yggdrasil.bifrost.gates;

import com.fasterxml.jackson.databind.JsonNode;
import yggdrasil.bifrost.core.command.EdgeKit;
import java.nio.file.Path;
import java.time.Clock;
import java.util.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.*;

/** The folder a command edge is installed from: build it from a release, turn its table into a policy, check it. Files only;
 *  it connects to nothing. Exit codes: 0 done or ready, 1 refused or not ready, 2 usage. */
public final class EdgeKitGate {
    private EdgeKitGate() {}
    static final String USAGE = "usage: edge-kit build <registry> --stream <id> --group <id> --edge <id> --out <dir> [--broker <url>] [--server <opc.tcp url>] [--grants <earlier grants.csv>]"
        + " | edge-kit policy <kit> [--replace] | edge-kit check <kit>";
    private static final Set<String> REQUIRED = Set.of("--stream", "--group", "--edge", "--out"), OPTIONAL = Set.of("--broker", "--server", "--grants");

    public static int run(String[] a) {
        try {
            require(a.length >= 2, USAGE);
            Path at = Path.of(a[1]);
            Clock clock = Clock.systemUTC();
            JsonNode result;
            switch (a[0]) {
                case "build" -> {
                    Map<String, String> o = new HashMap<>();
                    for (int i = 2; i < a.length; i += 2)
                        require(i + 1 < a.length && (REQUIRED.contains(a[i]) || OPTIONAL.contains(a[i])) && o.put(a[i], a[i + 1]) == null, USAGE);
                    require(o.keySet().containsAll(REQUIRED), USAGE);
                    result = EdgeKit.build(at, o.get("--stream"), o.get("--group"), o.get("--edge"), Path.of(o.get("--out")), o.get("--broker"), o.get("--server"),
                        o.containsKey("--grants") ? Path.of(o.get("--grants")) : null, clock);
                }
                case "policy" -> {
                    require(a.length == 2 || a.length == 3 && a[2].equals("--replace"), USAGE);
                    result = EdgeKit.policy(at, a.length == 3, clock);
                }
                case "check" -> {
                    require(a.length == 2, USAGE);
                    result = EdgeKit.check(at, clock);
                }
                default -> throw new IllegalArgumentException(USAGE);
            }
            System.out.println(JSON.writeValueAsString(result));
            return result.path("ready").asBoolean(true) ? 0 : 1;
        } catch (Exception e) {
            String code = e.getMessage() == null ? "edge-kit.invalid" : e.getMessage();
            System.out.println(object().put("kind", "edge-kit-error").put("error", code));
            return code.startsWith("usage") ? 2 : 1;
        }
    }
}
