package org.pgpapp.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pgpapp.core.SignatureReport.Status;

/** Reads the official examples printed in RFC 9980, appendix A, which other software produced. */
class Rfc9980VectorsTest {
    private static final byte[] DATA = "Testing\n".getBytes(StandardCharsets.UTF_8);
    private final KeyService keys = new KeyService();
    private final MessageService messages = new MessageService();

    static String resource(String name) throws IOException {
        try (InputStream in = Rfc9980VectorsTest.class.getResourceAsStream("/rfc9980/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private KeyEntry key(String name) throws Exception {
        return keys.read(MessageService.textInput(resource(name))).get(0);
    }

    @ParameterizedTest
    @CsvSource({"A.3, ML-DSA-65+Ed25519, ML-KEM-768+X25519", "A.4, ML-DSA-87+Ed448, ML-KEM-1024+X448"})
    void encryptedAndSignedMessage(String section, String signature, String encryption) throws Exception {
        KeyEntry key = key(section + ".1-private-key-block.asc");
        assertTrue(key.algorithms().contains(encryption));
        MessageService.DecryptedText opened =
                messages.decryptText(resource(section + ".3-message.asc"), List.of(key), null);
        assertEquals("Testing\n", opened.text());
        assertEquals(Status.VALID, opened.result().signatures().get(0).status());
        assertEquals(signature, opened.result().signatures().get(0).algorithm());
    }

    @ParameterizedTest
    @CsvSource({"A.3.2, A.3.4, ML-DSA-65+Ed25519", "A.4.2, A.4.4, ML-DSA-87+Ed448", "A.7.2, A.7.3, SLH-DSA-SHAKE-256s"})
    void detachedSignature(String certificate, String signature, String algorithm) throws Exception {
        List<KeyEntry> keyring = List.of(key(certificate + "-public-key-block.asc"));
        String armored = resource(signature + "-signature.asc");
        SignatureReport report = messages.verifyDetached(new ByteArrayInputStream(DATA),
                MessageService.textInput(armored), keyring).get(0);
        assertEquals(Status.VALID, report.status());
        assertEquals(algorithm, report.algorithm());
        assertEquals(Status.INVALID, messages.verifyDetached(new ByteArrayInputStream(new byte[] {1}),
                MessageService.textInput(armored), keyring).get(0).status());
    }

    @Test
    void slhDsa256PrivateKeyIsReadable() throws Exception {
        assertEquals("v6: SLH-DSA-SHAKE-256s, ML-KEM-1024+X448", key("A.7.1-private-key-block.asc").algorithms());
    }
}
