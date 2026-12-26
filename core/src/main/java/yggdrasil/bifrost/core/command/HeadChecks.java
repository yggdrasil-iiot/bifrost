package yggdrasil.bifrost.core.command;

import com.fasterxml.jackson.databind.JsonNode;
import yggdrasil.bifrost.core.mapping.MappingRegistry;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.locks.ReentrantLock;

/** The check of a stream's head and release, shared by commands that arrive together. A check hashes and validates every
 *  file of the release, so a hundred commands at once must not mean a hundred checks. A command only ever takes the result
 *  of a check that began after the command asked: it never sees a check that was already running, and nothing is kept once
 *  a check ends. What a command is judged on is therefore as fresh as if it had checked alone. */
final class HeadChecks {
    interface Check {JsonNode run() throws Exception;}
    private record Key(Path registry, String stream, Clock clock) {}

    /** One stream's checks: the one that runs, and the one that the commands arriving meanwhile wait for. */
    private static final class Line {
        final ReentrantLock running = new ReentrantLock(true);
        CompletableFuture<JsonNode> next;
        int users;
    }

    private static final Map<Object, Line> LINES = new ConcurrentHashMap<>();

    private HeadChecks() {}

    static JsonNode verify(Path registry, String stream, Clock clock) throws Exception {
        return share(new Key(registry.toAbsolutePath().normalize(), stream, clock), () -> new MappingRegistry(registry, clock, () -> {}).verifyHead(stream));
    }

    static JsonNode share(Object key, Check check) throws Exception {
        Line line = LINES.compute(key, (k, l) -> {Line x = l == null ? new Line() : l; x.users++; return x;});
        try {
            CompletableFuture<JsonNode> mine;
            boolean leads;
            synchronized (line) {
                leads = line.next == null;
                if (leads) line.next = new CompletableFuture<>();
                mine = line.next;
            }
            if (leads) lead(line, mine, check);
            try {
                return mine.get();
            } catch (ExecutionException e) {
                if (e.getCause() instanceof Exception x) throw x;
                throw e;
            }
        } finally {
            LINES.compute(key, (k, l) -> --l.users == 0 ? null : l);
        }
    }

    private static void lead(Line line, CompletableFuture<JsonNode> mine, Check check) {
        line.running.lock();
        try {
            // Closed before the check begins: whoever asks from here on waits for the one after it.
            synchronized (line) {line.next = null;}
            mine.complete(check.run());
        } catch (Throwable t) {
            mine.completeExceptionally(t);
        } finally {
            line.running.unlock();
        }
    }
}
