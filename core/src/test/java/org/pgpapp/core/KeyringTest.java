package org.pgpapp.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pgpapp.core.PgpAppException.Kind;

class KeyringTest {
    private static final char[] PASSWORD = "pass".toCharArray();
    private final KeyService keys = new KeyService();

    @Test
    void keysAreStillThereAfterReopening(@TempDir Path dir) throws Exception {
        KeyEntry mine = keys.generate(KeyProfile.V6_STANDARD, "Zoe", "zoe@example.com", PASSWORD);
        KeyEntry friend = keys.generate(KeyProfile.V4_CLASSIC, "Al", "al@example.com", PASSWORD);
        Keyring keyring = new Keyring(dir);
        keyring.add(mine);
        keyring.importKeys(keys.exportPublic(friend));

        List<KeyEntry> list = new Keyring(dir).list();
        assertEquals(List.of("Zoe <zoe@example.com>", "Al <al@example.com>"),
                List.of(list.get(0).userId(), list.get(1).userId()));
        assertTrue(list.get(0).hasPrivateKey());
        assertFalse(list.get(1).hasPrivateKey());

        // Importing one's own public key must not lose the private one
        assertTrue(keyring.importKeys(keys.exportPublic(mine)).get(0).hasPrivateKey());
        // Importing the private key later upgrades a contact
        keyring.importKeys(keys.exportPrivate(friend));
        assertTrue(new Keyring(dir).list().stream().allMatch(KeyEntry::hasPrivateKey));
        assertEquals(2, dir.toFile().list().length);

        keyring.remove(mine);
        assertEquals(1, new Keyring(dir).list().size());
    }

    @Test
    void severalKeysInOneTextAreAllImported(@TempDir Path dir) throws Exception {
        KeyEntry a = keys.generate(KeyProfile.V4_CLASSIC, "A", "a@example.com", PASSWORD);
        KeyEntry b = keys.generate(KeyProfile.V6_STANDARD, "B", "b@example.com", PASSWORD);
        assertEquals(2, new Keyring(dir).importKeys(keys.exportPublic(a) + "\n" + keys.exportPublic(b)).size());
    }

    @Test
    void unprotectedPrivateKeysAreRefused(@TempDir Path dir) throws Exception {
        String unprotected = Rfc9980VectorsTest.resource("A.3.1-private-key-block.asc");
        Keyring keyring = new Keyring(dir);
        assertEquals(Kind.UNUSABLE_KEY,
                assertThrows(PgpAppException.class, () -> keyring.importKeys(unprotected)).kind());
        assertEquals(0, dir.toFile().list().length);
    }

    @Test
    void aBrokenFileDoesNotHideOtherKeys(@TempDir Path dir) throws Exception {
        new Keyring(dir).add(keys.generate(KeyProfile.V4_CLASSIC, "A", "a@example.com", PASSWORD));
        Files.write(dir.resolve("broken.pub"), "rubbish".getBytes(StandardCharsets.UTF_8));
        Keyring keyring = new Keyring(dir);
        assertEquals(1, keyring.list().size());
        assertEquals(List.of("broken.pub"), keyring.unreadableFiles());
        assertTrue(Files.exists(dir.resolve("broken.pub")));
    }
}
