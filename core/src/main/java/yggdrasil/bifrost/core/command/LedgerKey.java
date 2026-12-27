package yggdrasil.bifrost.core.command;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

import com.fasterxml.jackson.databind.ObjectMapper;

import yggdrasil.bifrost.core.identity.AuthorizedKey;
import yggdrasil.bifrost.core.identity.Ed25519Keys;
import yggdrasil.bifrost.core.schema.JsonMapperFactory;

/**
 * The key one command edge signs its ledger head with, and the registry file that says which key is whose.
 *
 * <p>Registered in {@code identity/edge-keys.jsonl}, never in {@code authorized-keys.jsonl}: a key that sits on an
 * unattended machine must not be able to approve, activate or sign a command, and no check of those reads this file.
 */
public final class LedgerKey {
    static final String PRIVATE = "ledger-key.pkcs8.b64", PUBLIC = "ledger-key.json", PREVIOUS = "ledger-key.previous.json";
    private static final ObjectMapper JSON = JsonMapperFactory.create();

    private final String principal;
    private final PrivateKey key;
    private final PublicKey publicKey;
    /** The key before this one: the head it signed is still the ledger's until the next entry. Null without one. */
    private final PublicKey previous;

    private LedgerKey(String principal, PrivateKey key, PublicKey publicKey, PublicKey previous) {
        this.principal = principal;
        this.key = key;
        this.publicKey = publicKey;
        this.previous = previous;
    }

    /** What the registry calls this edge's ledger key. */
    public static String principal(String group, String edge) { return "ledger:" + group + "/" + edge; }

    /** The key in {@code dir}, for the edge it was made for. */
    public static LedgerKey load(Path dir, String group, String edge) throws IOException {
        if (!Files.isRegularFile(dir.resolve(PRIVATE)) || !Files.isRegularFile(dir.resolve(PUBLIC))) throw new LedgerUntrusted("command.ledger.key-missing");
        AuthorizedKey declared = JSON.readValue(Files.readString(dir.resolve(PUBLIC)), AuthorizedKey.class);
        if (!principal(group, edge).equals(declared.principal())) throw new LedgerUntrusted("command.ledger.key-other-edge");
        LedgerKey k = new LedgerKey(declared.principal(), Ed25519Keys.privateKey(Files.readString(dir.resolve(PRIVATE)).strip()), Ed25519Keys.publicKey(declared.publicKey()),
                Files.isRegularFile(dir.resolve(PREVIOUS)) ? Ed25519Keys.publicKey(JSON.readValue(Files.readString(dir.resolve(PREVIOUS)), AuthorizedKey.class).publicKey()) : null);
        if (!k.verifies(new byte[] {1}, k.sign(new byte[] {1}))) throw new LedgerUntrusted("command.ledger.key-mismatch");
        return k;
    }

    static boolean exists(Path dir) { return Files.exists(dir.resolve(PRIVATE)); }

    static LedgerKey loadOrCreate(Path dir, String group, String edge) throws IOException {
        if (Files.exists(dir.resolve(PRIVATE))) return load(dir, group, edge);
        Files.createDirectories(dir);
        KeyPair pair = Ed25519Keys.generate();
        Files.writeString(dir.resolve(PUBLIC), JSON.writeValueAsString(new AuthorizedKey(principal(group, edge), Ed25519Keys.publicKeyB64(pair.getPublic()))) + "\n");
        byte[] secret = (Ed25519Keys.privateKeyB64(pair.getPrivate()) + "\n").getBytes(StandardCharsets.UTF_8);
        try (FileChannel ch = FileChannel.open(dir.resolve(PRIVATE), EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
            ch.write(ByteBuffer.wrap(secret));
        } catch (UnsupportedOperationException notPosix) {
            Files.write(dir.resolve(PRIVATE), secret, StandardOpenOption.CREATE_NEW);
            System.err.println("WARN: " + dir.resolve(PRIVATE) + " is a private key and this file system has no POSIX permissions: restrict it by ACL");
        }
        return load(dir, group, edge);
    }

    /** Replace the key in {@code dir}. Repeating it after an interruption finishes it. */
    static LedgerKey rotate(Path dir, String group, String edge) throws IOException {
        if (Files.exists(dir.resolve(PRIVATE))) {
            load(dir, group, edge);
            Files.copy(dir.resolve(PUBLIC), dir.resolve(PREVIOUS), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            Files.delete(dir.resolve(PRIVATE));
        } else if (!Files.exists(dir.resolve(PREVIOUS))) {
            throw new LedgerUntrusted("command.ledger.key-missing");
        }
        return loadOrCreate(dir, group, edge);
    }

    String sign(byte[] message) { return Ed25519Keys.sign(message, key); }

    boolean verifies(byte[] message, String signature) { return signature != null && Ed25519Keys.verify(message, signature, publicKey); }

    /** The line that registers this key in {@code identity/edge-keys.jsonl}. */
    public String registration() throws IOException {
        return JSON.writeValueAsString(new AuthorizedKey(principal, Ed25519Keys.publicKeyB64(publicKey)));
    }

    /** Who can say that a head is an edge's own: its key on the edge, the registry anywhere else. */
    interface Verifier { boolean verifies(LedgerHead head); }

    Verifier own() { return h -> verifies(h.preimage(), h.sig()) || h.sig() != null && previous != null && Ed25519Keys.verify(h.preimage(), h.sig(), previous); }

    /** The registered ledger keys. A successor is a second line for the same edge; the first one stays, for the heads it signed. */
    static Verifier registered(Path registry) throws IOException {
        Path file = registry.resolve("identity").resolve("edge-keys.jsonl");
        List<AuthorizedKey> keys = new ArrayList<>();
        if (Files.isRegularFile(file)) {
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) if (!line.isBlank()) keys.add(JSON.readValue(line, AuthorizedKey.class));
        }
        return h -> h.sig() != null && keys.stream().filter(k -> principal(h.group(), h.edge()).equals(k.principal()))
                .anyMatch(k -> Ed25519Keys.verify(h.preimage(), h.sig(), Ed25519Keys.publicKey(k.publicKey())));
    }
}
