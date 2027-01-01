package yggdrasil.bifrost.heimdall;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import org.junit.jupiter.api.Test;

/** A plant that was away when the edge started. Whether a session comes of it is for {@code scripts/run-edge-resilience-gate.sh}. */
class OpcUaApplierRetryTest {

    @Test
    void triesAgainWithoutACommandAndStopsWhenClosed() throws Exception {
        int port;
        try (ServerSocket free = new ServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            port = free.getLocalPort();
        }
        OpcUaApplier applier = new OpcUaApplier("opc.tcp://127.0.0.1:" + port);
        try {
            assertThrows(PlantUnreachableException.class, applier::connect);
            applier.keepTrying();
            try (ServerSocket plant = new ServerSocket(port, 10, InetAddress.getLoopbackAddress())) {
                plant.setSoTimeout(15_000);
                plant.accept().close();   // nobody has sent a command
                applier.close();
                // What was under way when it closed may still come; after that it has to be quiet for longer than the backoff.
                plant.setSoTimeout(7_000);
                int late = 0;
                try {
                    while (late < 10) {
                        plant.accept().close();
                        late++;
                    }
                } catch (SocketTimeoutException quiet) {
                    // as it has to be
                }
                assertTrue(late < 10, "it goes on after close");
            }
        } finally {
            applier.close();
        }
    }
}
