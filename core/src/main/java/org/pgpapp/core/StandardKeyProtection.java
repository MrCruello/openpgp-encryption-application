package org.pgpapp.core;

import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptorFactory;

/**
 * Bouncy Castle's implementation with one correction to how private keys are locked.
 *
 * <p>Bouncy Castle 1.87 appends a SHA-1 checksum to the private key before encrypting it with AEAD.
 * RFC 9580, section 5.5.3, says that no checksum is used in that case, and other software (for example
 * ProtonMail's go-crypto) refuses such keys. The checksum is removed here before the encryption, which
 * is still done by Bouncy Castle.
 */
final class StandardKeyProtection extends BcOpenPGPImplementation {
    private static final int SHA1_LENGTH = 20;

    @Override
    public PBESecretKeyEncryptorFactory pbeSecretKeyEncryptorFactory(boolean aead) {
        PBESecretKeyEncryptorFactory original = super.pbeSecretKeyEncryptorFactory(aead);
        if (!aead) {
            return original;
        }
        return (passphrase, publicKey) -> {
            PBESecretKeyEncryptor encryptor = original.build(passphrase, publicKey);
            return encryptor == null ? null : new WithoutChecksum(encryptor);
        };
    }

    private static final class WithoutChecksum extends PBESecretKeyEncryptor {
        private final PBESecretKeyEncryptor original;

        WithoutChecksum(PBESecretKeyEncryptor original) {
            // Only the algorithm numbers are used from here; key, salt and IV come from the original
            super(original.getAlgorithm(), original.getAeadAlgorithm(),
                    S2K.Argon2Params.memoryConstrainedParameters(), new SecureRandom(), null);
            this.original = original;
        }

        @Override
        public byte[] getKey() throws PGPException {
            return original.getKey();
        }

        @Override
        public S2K getS2K() {
            return original.getS2K();
        }

        @Override
        public byte[] getCipherIV() {
            return original.getCipherIV();
        }

        @Override
        public byte[] encryptKeyData(byte[] data, int offset, int length) throws PGPException {
            return original.encryptKeyData(data, offset, lengthWithoutChecksum(data, offset, length));
        }

        @Override
        public byte[] encryptKeyData(byte[] key, byte[] data, int offset, int length) throws PGPException {
            return original.encryptKeyData(key, data, offset, lengthWithoutChecksum(data, offset, length));
        }
    }

    /** Checks that the data really ends in its own SHA-1, so this does nothing once the library is fixed. */
    static int lengthWithoutChecksum(byte[] data, int offset, int length) {
        int shorter = length - SHA1_LENGTH;
        if (shorter <= 0) {
            return length;
        }
        SHA1Digest sha1 = new SHA1Digest();
        sha1.update(data, offset, shorter);
        byte[] checksum = new byte[SHA1_LENGTH];
        sha1.doFinal(checksum, 0);
        byte[] end = Arrays.copyOfRange(data, offset + shorter, offset + length);
        return Arrays.equals(checksum, end) ? shorter : length;
    }
}
