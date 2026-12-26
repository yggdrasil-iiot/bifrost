package yggdrasil.bifrost.core.command;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;
import static yggdrasil.bifrost.core.mapping.MappingJson.object;

/** Commands that arrive together share one check of the head, and never one that began before they asked. */
class HeadChecksTest {
    @Test void aCheckThatIsAlreadyRunningIsNotSharedAndTheNextOneIs() throws Exception {
        AtomicInteger state = new AtomicInteger(1), checks = new AtomicInteger();
        CountDownLatch began = new CountDownLatch(1), release = new CountDownLatch(1);
        HeadChecks.Check check = () -> {
            int seen = state.get();
            if (checks.incrementAndGet() == 1) {began.countDown(); release.await();}
            return object().put("seen", seen);
        };
        var pool = Executors.newFixedThreadPool(21);
        try {
            Future<JsonNode> first = pool.submit(() -> HeadChecks.share("line", check));
            assertTrue(began.await(10, TimeUnit.SECONDS));
            state.set(2);   // the head changes after the first check read it
            CountDownLatch asking = new CountDownLatch(20);
            List<Future<JsonNode>> later = new ArrayList<>();
            for (int i = 0; i < 20; i++) later.add(pool.submit(() -> {asking.countDown(); return HeadChecks.share("line", check);}));
            assertTrue(asking.await(10, TimeUnit.SECONDS));
            release.countDown();
            assertEquals(1, first.get(10, TimeUnit.SECONDS).path("seen").asInt());
            for (Future<JsonNode> f : later) assertEquals(2, f.get(10, TimeUnit.SECONDS).path("seen").asInt(), "a command sees the head as it was after it asked");
            assertTrue(checks.get() >= 2 && checks.get() < 21, "checks " + checks.get());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test void aRefusalReachesTheCallerAndNothingIsKept() throws Exception {
        assertEquals("mapping.head-expired", assertThrows(IllegalArgumentException.class,
            () -> HeadChecks.share("expired", () -> {throw new IllegalArgumentException("mapping.head-expired");})).getMessage());
        assertEquals("ok", HeadChecks.share("expired", () -> object().put("v", "ok")).path("v").asText());
    }
}
