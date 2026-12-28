package org.pgpapp.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pgpapp.core.PgpAppException.Kind;

/** Wrong keys, wrong passwords and altered data must fail with a clear reason and leave no output behind. */
class TamperTest {
    private static final char[] PASSWORD = "pass".toCharArray();
    private static final MessageService MESSAGES = new MessageService();
    private static KeyEntry standard;
    private static KeyEntry classic;

    @BeforeAll
    static void createKeys() throws Exception {
        KeyService keys = new KeyService();
        standard = keys.generate(KeyProfile.V6_STANDARD, "Bob", "bob@example.com", PASSWORD);
        classic = keys.generate(KeyProfile.V4_CLASSIC, "Carol", "carol@example.com", PASSWORD);
    }

    private static byte[] message(KeyEntry recipient, int size) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        MESSAGES.encrypt(new ByteArrayInputStream(new byte[size]), out, "a.bin", List.of(recipient), recipient,
                SignatureChoice.DEFAULT, PASSWORD, false);
        return out.toByteArray();
    }

    private static Kind failure(byte[] message, KeyEntry key, char[] password) {
        return assertThrows(PgpAppException.class, () -> MESSAGES.decrypt(new ByteArrayInputStream(message),
                new ByteArrayOutputStream(), List.of(key), password)).kind();
    }

    @Test
    void wrongPasswordAndWrongKeyAreToldApart() throws Exception {
        byte[] message = message(standard, 100);
        assertEquals(Kind.WRONG_PASSWORD, failure(message, standard, "nope".toCharArray()));
        assertEquals(Kind.NO_MATCHING_KEY, failure(message, classic, PASSWORD));
        assertEquals(Kind.WRONG_PASSWORD, assertThrows(PgpAppException.class, () -> MESSAGES.encryptText("x",
                List.of(classic), standard, SignatureChoice.DEFAULT, "nope".toCharArray())).kind());
    }

    @Test
    void anyChangedByteIsDetected() throws Exception {
        for (KeyEntry key : List.of(standard, classic)) {
            byte[] message = message(key, 5000);
            for (int position = 200; position < message.length; position += message.length / 12) {
                byte[] altered = message.clone();
                altered[position] ^= 0x10;
                failure(altered, key, PASSWORD);
            }
            byte[] lastByte = message.clone();
            lastByte[lastByte.length - 1] ^= 1;
            failure(lastByte, key, PASSWORD);
        }
    }

    @Test
    void truncationIsDetectedAndLeavesNoFile(@TempDir Path dir) throws Exception {
        byte[] message = message(standard, 300_000);
        for (int length : new int[] {message.length - 1, message.length - 40, message.length / 2, 1500}) {
            Path file = Files.write(dir.resolve("cut.pgp"), Arrays.copyOf(message, length));
            assertThrows(PgpAppException.class, () -> MESSAGES.decryptFile(file, dir, List.of(standard), PASSWORD));
            assertEquals(Set.of("cut.pgp"), Set.of(dir.toFile().list()));
        }
    }

    @Test
    void nonsenseInputIsRefused() {
        for (String text : new String[] {"", "hello", "-----BEGIN PGP MESSAGE-----\n\nabcd\n-----END PGP MESSAGE-----",
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nhi\n-----BEGIN PGP SIGNATURE-----\n"}) {
            assertThrows(PgpAppException.class, () -> MESSAGES.decryptText(text, List.of(standard), PASSWORD), text);
            assertThrows(PgpAppException.class,
                    () -> MESSAGES.verifyDetached(new ByteArrayInputStream(new byte[3]), MessageService.textInput(text),
                            List.of(standard)), text);
        }
    }

    @Test
    void fullDiskIsNotReportedAsDamage() throws Exception {
        OutputStream full = new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw new IOException("No space left on device");
            }
        };
        byte[] message = message(standard, 10);
        assertEquals(Kind.STORAGE, assertThrows(PgpAppException.class, () -> MESSAGES.decrypt(
                new ByteArrayInputStream(message), full, List.of(standard), PASSWORD)).kind());
    }

    @Test
    void namesFromStrangersAreMadeSafe() {
        assertEquals("passwd", FileNames.safe("../../etc/passwd", "x"));
        assertEquals("evil.exe", FileNames.safe("C:\\Windows\\evil.exe", "x"));
        assertEquals("_CON.txt", FileNames.safe("CON.txt", "x"));
        assertEquals("photognp.exe", FileNames.safe("photo\u202Egnp.exe", "x"));
        assertEquals("a_b", FileNames.safe("a:b. ", "x"));
        for (String empty : new String[] {null, "", "..", "/", " . "}) {
            assertEquals("x", FileNames.safe(empty, "x"));
        }
        assertTrue(FileNames.safe("n".repeat(500) + ".pdf", "x").endsWith(".pdf"));
        assertEquals("report.pdf", FileNames.forDecrypted("", "report.pdf.PGP"));
        assertEquals("data.decrypted", FileNames.forDecrypted(null, "data"));
    }
}
