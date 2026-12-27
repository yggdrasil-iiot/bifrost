package yggdrasil.bifrost.heimdall;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;

import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttConnectOptions;
import org.eclipse.paho.client.mqttv3.MqttException;
import org.eclipse.paho.client.mqttv3.persist.MemoryPersistence;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UnhurriedEndSocketsTest {
    /** A broker's proxy while the broker restarts: it takes the connection and closes it. */
    @Test void aBrokerThatHangsUpLeavesNoThreadBehind() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            Thread hangUp = new Thread(() -> {
                try { while (true) try (Socket s = server.accept()) { } } catch (Exception closed) { }
            });
            hangUp.setDaemon(true);
            hangUp.start();
            String id = "hang-up-" + System.nanoTime();
            MqttClient client = new MqttClient("tcp://127.0.0.1:" + server.getLocalPort(), id, new MemoryPersistence());
            MqttConnectOptions opts = new MqttConnectOptions();
            NcmdOpcUaBridge.unhurried(opts, client.getServerURI());
            for (int i = 0; i < 3; i++) assertThrows(MqttException.class, () -> client.connect(opts));
            long left = 1;
            for (int i = 0; i < 30 && left > 0; i++) {
                Thread.sleep(100);
                left = Thread.getAllStackTraces().keySet().stream().filter(t -> t.getName().startsWith("MQTT Con: " + id)).count();
            }
            assertEquals(0, left);
            client.close();
        }
    }
    @Test void aTlsBrokerKeepsPahosOwnSockets() {
        MqttConnectOptions opts = new MqttConnectOptions();
        NcmdOpcUaBridge.unhurried(opts, "ssl://broker:8883");
        assertNull(opts.getSocketFactory());
    }
}
