package org.pgpapp.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.util.Map;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.Packet;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Locked private keys must have the standard's layout, so that other OpenPGP software can use a backup. */
class KeyProtectionTest {
    /** Private key sizes in bytes from RFC 9580 section 5.5.5 and RFC 9980 (traditional part + seed). */
    private static final Map<Integer, Integer> SIZES = Map.of(
            27, 32, 25, 32, 30, 32 + 32, 31, 57 + 32, 34, 128, 35, 32 + 64, 36, 56 + 64);
    private static final int AEAD_TAG = 16;
    private final KeyService keys = new KeyService();

    @ParameterizedTest
    @EnumSource(KeyProfile.class)
    void lockedKeysContainNothingButTheKey(KeyProfile profile) throws Exception {
        char[] password = "one".toCharArray();
        char[] changed = "two".toCharArray();
        KeyEntry created = keys.generate(profile, "A", "a@example.com", password);
        assertStandardSizes(created);
        KeyEntry relocked = keys.changePassword(created, password, changed);
        assertStandardSizes(relocked);
        for (OpenPGPKey.OpenPGPSecretKey part : relocked.privateKey().getSecretKeys().values()) {
            assertTrue(part.isPassphraseCorrect(changed.clone()));
            assertFalse(part.isPassphraseCorrect(password.clone()));
        }
    }

    private static void assertStandardSizes(KeyEntry key) throws Exception {
        BCPGInputStream packets = new BCPGInputStream(new ByteArrayInputStream(key.privateKey().getEncoded()));
        int found = 0;
        for (Packet packet = packets.readPacket(); packet != null; packet = packets.readPacket()) {
            if (packet instanceof SecretKeyPacket) {
                SecretKeyPacket secret = (SecretKeyPacket) packet;
                int algorithm = secret.getPublicKeyPacket().getAlgorithm();
                assertEquals(SIZES.get(algorithm) + AEAD_TAG, secret.getSecretKeyData().length, "algorithm " + algorithm);
                found++;
            }
        }
        assertEquals(key.certificate().getKeys().size(), found);
    }

    /** RFC 9580, appendix A.5: a key locked by other software. */
    @Test
    void lockedKeyFromTheStandardOpens() throws Exception {
        KeyEntry key = keys.read(MessageService.textInput(Rfc9980VectorsTest.resource("rfc9580-A.5-locked-key.asc"))).get(0);
        for (OpenPGPKey.OpenPGPSecretKey part : key.privateKey().getSecretKeys().values()) {
            assertTrue(part.isPassphraseCorrect("correct horse battery staple".toCharArray()));
            assertFalse(part.isPassphraseCorrect("wrong".toCharArray()));
        }
    }
}
