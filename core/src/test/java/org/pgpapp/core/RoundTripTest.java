package org.pgpapp.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pgpapp.core.PgpAppException.Kind;
import org.pgpapp.core.SignatureReport.Status;

class RoundTripTest {
    static final char[] PASSWORD = "correct horse é".toCharArray();
    private static final String TEXT = "Hello, wörld €\nsecond line";
    private static final KeyService KEYS = new KeyService();
    private static final MessageService MESSAGES = new MessageService();
    private static KeyEntry high;
    private static KeyEntry standard;
    private static KeyEntry classic;

    @BeforeAll
    static void createKeys() throws Exception {
        high = KEYS.generate(KeyProfile.V6_HIGH, "Alice High", "alice@example.com", PASSWORD);
        standard = KEYS.generate(KeyProfile.V6_STANDARD, "Bob Standard", "bob@example.com", PASSWORD);
        classic = KEYS.generate(KeyProfile.V4_CLASSIC, "Carol Classic", "carol@example.com", PASSWORD);
    }

    private static KeyEntry key(KeyProfile profile) {
        return profile == KeyProfile.V6_HIGH ? high : profile == KeyProfile.V6_STANDARD ? standard : classic;
    }

    private static KeyEntry publicOnly(KeyEntry entry) throws Exception {
        String armored = KEYS.exportPublic(entry);
        KeyEntry read = KEYS.read(MessageService.textInput(armored)).get(0);
        assertFalse(read.hasPrivateKey());
        assertFalse(armored.contains("PRIVATE"));
        return read;
    }

    @Test
    void keysHaveTheRequestedVersionsAndAlgorithms() {
        assertEquals(List.of(31, 31, 34, 36), algorithms(high));
        assertEquals(List.of(30, 30, 35), algorithms(standard));
        assertEquals(List.of(27, 27, 25), algorithms(classic));
        assertVersion(6, high);
        assertVersion(6, standard);
        assertVersion(4, classic);
        assertEquals("Alice High <alice@example.com>", high.userId());
    }

    private static List<Integer> algorithms(KeyEntry entry) {
        List<Integer> ids = new ArrayList<>();
        for (OpenPGPComponentKey key : entry.certificate().getKeys()) {
            ids.add(key.getAlgorithm());
        }
        int encryption = entry.certificate().getEncryptionKeys().get(0).getAlgorithm();
        ids.sort((a, b) -> Boolean.compare(a == encryption, b == encryption));
        return ids;
    }

    private static void assertVersion(int version, KeyEntry entry) {
        for (OpenPGPComponentKey key : entry.certificate().getKeys()) {
            assertEquals(version, key.getVersion());
        }
        assertEquals(entry.certificate().getKeys().size(), entry.certificate().getValidKeys().size());
    }

    @ParameterizedTest
    @EnumSource(KeyProfile.class)
    void everyPrivatePartIsLockedWithAeadAndArgon2(KeyProfile profile) {
        for (OpenPGPKey.OpenPGPSecretKey part : key(profile).privateKey().getSecretKeys().values()) {
            assertTrue(part.isLocked());
            assertEquals(253, part.getPGPSecretKey().getS2KUsage());
            assertEquals(4, part.getPGPSecretKey().getS2K().getType());
            assertTrue(part.isPassphraseCorrect(PASSWORD.clone()));
            assertFalse(part.isPassphraseCorrect("wrong".toCharArray()));
        }
    }

    @ParameterizedTest
    @EnumSource(KeyProfile.class)
    void textSurvivesExportImportEncryptSignDecryptVerify(KeyProfile profile) throws Exception {
        KeyEntry owner = KEYS.read(MessageService.textInput(KEYS.exportPrivate(key(profile)))).get(0);
        String message = MESSAGES.encryptText(TEXT, List.of(publicOnly(owner)), owner, SignatureChoice.DEFAULT, PASSWORD);
        assertTrue(message.startsWith("-----BEGIN PGP MESSAGE-----"));

        List<KeyEntry> keyring = List.of(high, standard, classic);
        assertEquals(List.of(key(profile)), MESSAGES.keysFor(MessageService.textInput(message), keyring));
        MessageService.DecryptedText opened = MESSAGES.decryptText("\n  " + message + "\n", keyring, PASSWORD);
        assertEquals(TEXT, opened.text());
        assertTrue(opened.result().wasEncrypted());
        assertEquals(1, opened.result().signatures().size());
        assertEquals(Status.VALID, opened.result().signatures().get(0).status());
        assertEquals(owner.userId(), opened.result().signatures().get(0).signer());
        assertEquals("correct horse é", new String(PASSWORD), "the caller's password must not be changed");
    }

    @Test
    void eachRecipientOfAMixedMessageCanOpenItAlone() throws Exception {
        List<KeyEntry> all = List.of(publicOnly(high), publicOnly(standard), publicOnly(classic));
        String message = MESSAGES.encryptText(TEXT, all, null, SignatureChoice.DEFAULT, null);
        for (KeyEntry recipient : List.of(high, standard, classic)) {
            MessageService.DecryptedText opened = MESSAGES.decryptText(message, List.of(recipient), PASSWORD);
            assertEquals(TEXT, opened.text());
            assertTrue(opened.result().signatures().isEmpty());
        }
        assertFalse(MessageService.isQuantumSafe(all));
        assertTrue(MessageService.isQuantumSafe(all.subList(0, 2)));
    }

    @Test
    void highKeyCanSignWithSlhDsaOrBoth() throws Exception {
        for (SignatureChoice choice : new SignatureChoice[] {SignatureChoice.SLH_DSA, SignatureChoice.BOTH}) {
            long start = System.nanoTime();
            String message = MESSAGES.encryptText(TEXT, List.of(standard), high, choice, PASSWORD);
            System.out.println(choice.name() + " sign ms: " + (System.nanoTime() - start) / 1_000_000);
            List<SignatureReport> reports =
                    MESSAGES.decryptText(message, List.of(standard, publicOnly(high)), PASSWORD).result().signatures();
            assertEquals(choice == SignatureChoice.BOTH ? 2 : 1, reports.size());
            assertTrue(reports.stream().allMatch(r -> r.status() == Status.VALID));
            assertTrue(reports.stream().anyMatch(r -> r.algorithm().equals("SLH-DSA-SHAKE-256s")));
        }
        PgpAppException e = assertThrows(PgpAppException.class,
                () -> MESSAGES.encryptText(TEXT, List.of(high), standard, SignatureChoice.SLH_DSA, PASSWORD));
        assertEquals(Kind.UNUSABLE_KEY, e.kind());
    }

    @Test
    void signedOnlyTextIsReportedAsNotEncrypted() throws Exception {
        String message = MESSAGES.encryptText(TEXT, List.of(), standard, SignatureChoice.DEFAULT, PASSWORD);
        MessageService.DecryptedText opened = MESSAGES.decryptText(message, List.of(standard), null);
        assertEquals(TEXT, opened.text());
        assertFalse(opened.result().wasEncrypted());
        assertEquals(Status.VALID, opened.result().signatures().get(0).status());
    }

    @Test
    void unknownSignerIsReported() throws Exception {
        String message = MESSAGES.encryptText(TEXT, List.of(classic), standard, SignatureChoice.DEFAULT, PASSWORD);
        List<SignatureReport> reports = MESSAGES.decryptText(message, List.of(classic), PASSWORD).result().signatures();
        assertEquals(1, reports.size());
        assertEquals(Status.UNKNOWN_SIGNER, reports.get(0).status());
    }

    @ParameterizedTest
    @EnumSource(KeyProfile.class)
    void detachedSignature(KeyProfile profile) throws Exception {
        KeyEntry signer = key(profile);
        byte[] data = TEXT.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream signature = new ByteArrayOutputStream();
        SignatureChoice choice = signer.hasSlhDsa() ? SignatureChoice.BOTH : SignatureChoice.DEFAULT;
        MESSAGES.signDetached(new ByteArrayInputStream(data), signature, signer, choice, PASSWORD);

        assertEquals(signer.hasSlhDsa() ? 2 : 1, verify(data, signature, signer, Status.VALID));
        data[3] ^= 1;
        verify(data, signature, signer, Status.INVALID);
        verify(data, signature, profile == KeyProfile.V6_STANDARD ? high : standard, Status.UNKNOWN_SIGNER);
    }

    private static int verify(byte[] data, ByteArrayOutputStream signature, KeyEntry known, Status expected)
            throws Exception {
        List<SignatureReport> reports = MESSAGES.verifyDetached(new ByteArrayInputStream(data),
                new ByteArrayInputStream(signature.toByteArray()), List.of(known));
        assertFalse(reports.isEmpty());
        assertTrue(reports.stream().allMatch(r -> r.status() == expected), () -> reports.get(0).describe());
        return reports.size();
    }

    @Test
    void filesOfAllSizesKeepNameAndContentAndNeverOverwrite(@TempDir Path dir) throws Exception {
        Random random = new Random(1);
        for (int size : new int[] {0, 1, 65_536, 20_000_003}) {
            byte[] content = new byte[size];
            random.nextBytes(content);
            Path source = Files.write(dir.resolve("photo é " + size + ".jpg"), content);
            Path encrypted = MESSAGES.encryptFile(source, dir, List.of(high, classic), standard,
                    SignatureChoice.DEFAULT, PASSWORD);
            assertEquals(source.getFileName() + ".pgp", encrypted.getFileName().toString());

            MessageService.DecryptedFile opened =
                    MESSAGES.decryptFile(encrypted, dir, List.of(high, standard), PASSWORD);
            assertEquals("photo é " + size + " (1).jpg", opened.path().getFileName().toString());
            assertArrayEquals(content, Files.readAllBytes(opened.path()));
            assertEquals(Status.VALID, opened.result().signatures().get(0).status());
            assertEquals(size, Files.size(source));
        }
        assertEquals(0, Arrays.stream(dir.toFile().list()).filter(n -> n.endsWith(".tmp")).count());
    }

    @Test
    void passwordCanBeChanged() throws Exception {
        char[] changed = "new password".toCharArray();
        for (KeyEntry before : List.of(standard, classic)) {
            KeyEntry after = KEYS.changePassword(before, PASSWORD, changed);
            String message = MESSAGES.encryptText(TEXT, List.of(before), after, SignatureChoice.DEFAULT, changed);
            assertEquals(TEXT, MESSAGES.decryptText(message, List.of(after), changed).text());
            assertEquals(TEXT, MESSAGES.decryptText(message, List.of(before), PASSWORD).text());
            assertEquals(Kind.WRONG_PASSWORD, assertThrows(PgpAppException.class,
                    () -> MESSAGES.decryptText(message, List.of(after), PASSWORD)).kind());
            assertEquals(Kind.WRONG_PASSWORD, assertThrows(PgpAppException.class,
                    () -> KEYS.changePassword(before, changed, PASSWORD)).kind());
        }
    }

    @Test
    void badNamesEmailsAndPasswordsAreRefused() {
        String[][] bad = {{"", "a@b.c"}, {"A", ""}, {"A", "nobody"}, {"A <x@y>", "a@b.c"}, {"A\nB", "a@b.c"}, {"A", "a@b>c"}};
        for (String[] input : bad) {
            assertEquals(Kind.BAD_INPUT, assertThrows(PgpAppException.class,
                    () -> KEYS.generate(KeyProfile.V4_CLASSIC, input[0], input[1], PASSWORD)).kind());
        }
        assertEquals(Kind.BAD_INPUT, assertThrows(PgpAppException.class,
                () -> KEYS.generate(KeyProfile.V4_CLASSIC, "A", "a@b.c", new char[0])).kind());
    }
}
