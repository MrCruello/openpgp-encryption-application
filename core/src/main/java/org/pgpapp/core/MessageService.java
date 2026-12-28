package org.pgpapp.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.openpgp.PGPEncryptedData;
import org.bouncycastle.openpgp.PGPEncryptedDataList;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPMarker;
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureException;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.api.AbstractOpenPGPDocumentSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureProcessor;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator;
import org.bouncycastle.openpgp.api.OpenPGPMessageInputStream;
import org.bouncycastle.openpgp.api.OpenPGPMessageProcessor;
import org.bouncycastle.openpgp.api.OpenPGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPSignature.OpenPGPDocumentSignature;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.api.exception.InvalidEncryptionKeyException;
import org.bouncycastle.openpgp.api.exception.KeyPassphraseException;
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory;
import org.pgpapp.core.PgpAppException.Kind;

/** Encrypts, signs, decrypts and verifies text and files. */
public final class MessageService {
    private static final int BUFFER = 1 << 16;
    private static final String CLEARTEXT_HEADER = "-----BEGIN PGP SIGNED MESSAGE-----";

    private final OpenPGPApi api = new BcOpenPGPApi();

    // ---- Encrypting and signing ----

    /**
     * Encrypts for all recipients and/or signs. With no recipients the result is signed but readable by anyone.
     *
     * @param fileName name to store in the message, or null for text
     * @param signer   the user's key to sign with, or null for no signature
     * @param password password of the signer's key; not modified
     */
    public void encrypt(InputStream in, OutputStream out, String fileName, Collection<KeyEntry> recipients,
            KeyEntry signer, SignatureChoice choice, char[] password, boolean armor) throws PgpAppException {
        if (recipients.isEmpty() && signer == null) {
            throw new PgpAppException(Kind.BAD_INPUT, "Choose at least one recipient, or a key to sign with.");
        }
        try {
            OpenPGPMessageGenerator generator = api.signAndOrEncryptMessage().setArmored(armor);
            if (fileName != null) {
                // Only the name is stored: a file that does not exist has no modification time to reveal
                generator.setFileMetadata(new File(FileNames.safe(fileName, "file")) {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public long lastModified() {
                        return 0;
                    }
                });
            }
            for (KeyEntry recipient : recipients) {
                try {
                    generator.addEncryptionCertificate(recipient.certificate());
                } catch (InvalidEncryptionKeyException e) {
                    throw new PgpAppException(Kind.UNUSABLE_KEY,
                            "The key of " + recipient.userId() + " cannot be used for encryption.", e);
                }
            }
            if (signer != null) {
                addSigner(generator, signer, choice, password);
            }
            try (OutputStream message = generator.open(out)) {
                copy(in, message);
            }
        } catch (PGPException | IOException | RuntimeException e) {
            throw new PgpAppException(Kind.STORAGE, "The message could not be created.", e);
        }
    }

    public String encryptText(String text, Collection<KeyEntry> recipients, KeyEntry signer,
            SignatureChoice choice, char[] password) throws PgpAppException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        encrypt(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), out, null, recipients, signer,
                choice, password, true);
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    /** Encrypts a file to "name.pgp" in the target folder and returns the new file. Never overwrites. */
    public Path encryptFile(Path source, Path targetFolder, Collection<KeyEntry> recipients, KeyEntry signer,
            SignatureChoice choice, char[] password) throws PgpAppException {
        String name = source.getFileName().toString();
        return writeNewFile(targetFolder, out -> {
            try (InputStream in = Files.newInputStream(source)) {
                encrypt(in, out, name, recipients, signer, choice, password, false);
            }
            return name + ".pgp";
        });
    }

    /** Writes an armored signature for the data, to be sent next to the unchanged original. */
    public void signDetached(InputStream in, OutputStream signatureOut, KeyEntry signer, SignatureChoice choice,
            char[] password) throws PgpAppException {
        try {
            OpenPGPDetachedSignatureGenerator generator = api.createDetachedSignature();
            addSigner(generator, signer, choice, password);
            List<OpenPGPDocumentSignature> signatures = generator.sign(in);
            try (ArmoredOutputStream armor =
                    ArmoredOutputStream.builder().clearHeaders().enableCRC(false).build(signatureOut)) {
                for (OpenPGPDocumentSignature signature : signatures) {
                    signature.getSignature().encode(armor);
                }
            }
        } catch (PGPException | IOException | RuntimeException e) {
            throw new PgpAppException(Kind.STORAGE, "The signature could not be created.", e);
        }
    }

    /** Signs a file to "name.sig" in the target folder and returns the new file. Never overwrites. */
    public Path signFile(Path source, Path targetFolder, KeyEntry signer, SignatureChoice choice, char[] password)
            throws PgpAppException {
        return writeNewFile(targetFolder, out -> {
            try (InputStream in = Files.newInputStream(source)) {
                signDetached(in, out, signer, choice, password);
            }
            return source.getFileName() + ".sig";
        });
    }

    private static void addSigner(AbstractOpenPGPDocumentSignatureGenerator<?> generator, KeyEntry signer,
            SignatureChoice choice, char[] password) throws PgpAppException, PGPException {
        KeyService.requireCorrectPassword(signer, password);
        List<OpenPGPComponentKey> keys = signer.signingKeys(choice);
        if (keys.isEmpty()) {
            throw new PgpAppException(Kind.UNUSABLE_KEY,
                    "The key of " + signer.userId() + " cannot make this kind of signature.");
        }
        for (OpenPGPComponentKey key : keys) {
            OpenPGPKey.OpenPGPSecretKey secret = signer.privateKey().getSecretKey(key.getKeyIdentifier());
            generator.addSigningKey(secret, locked -> locked.isLocked() ? password.clone() : null, null);
        }
    }

    // ---- Decrypting and verifying ----

    /**
     * Finds which of the user's keys can open a message, so that the app can ask for the right password.
     * Empty if the message is not encrypted or is for somebody else.
     */
    public List<KeyEntry> keysFor(InputStream in, Collection<KeyEntry> keyring) throws PgpAppException {
        List<KeyEntry> matches = new ArrayList<>();
        for (KeyIdentifier id : recipients(in)) {
            for (KeyEntry entry : keyring) {
                boolean match = id.isWildcard() ? entry.hasPrivateKey() : entry.ownsPrivateKey(id);
                if (match && !matches.contains(entry)) {
                    matches.add(entry);
                }
            }
        }
        return matches;
    }

    private static List<KeyIdentifier> recipients(InputStream in) throws PgpAppException {
        List<KeyIdentifier> ids = new ArrayList<>();
        try {
            BcPGPObjectFactory objects = new BcPGPObjectFactory(decoder(in));
            Object first = objects.nextObject();
            while (first instanceof PGPMarker) {
                first = objects.nextObject();
            }
            if (first == null) {
                throw notOpenPgp(null);
            }
            if (first instanceof PGPEncryptedDataList) {
                for (PGPEncryptedData data : (PGPEncryptedDataList) first) {
                    if (data instanceof PGPPublicKeyEncryptedData) {
                        ids.add(((PGPPublicKeyEncryptedData) data).getKeyIdentifier());
                    }
                }
            }
            return ids;
        } catch (IOException | RuntimeException e) {
            throw notOpenPgp(e);
        }
    }

    /**
     * Decrypts and checks a message. Everything written to {@code out} must be thrown away if this method
     * throws: only a normal return means that the content is complete and was not altered.
     *
     * @param password password of the user's key, or null if the message is only signed; not modified
     */
    public DecryptResult decrypt(InputStream in, OutputStream out, Collection<KeyEntry> keyring, char[] password)
            throws PgpAppException {
        Set<KeyIdentifier> unknownSigners = new LinkedHashSet<>();
        List<PGPException> problems = new ArrayList<>();
        OpenPGPMessageProcessor processor = api.decryptAndOrVerifyMessage();
        for (KeyEntry entry : keyring) {
            processor.addVerificationCertificate(entry.certificate());
            if (entry.hasPrivateKey()) {
                processor.addDecryptionKey(entry.privateKey());
            }
        }
        if (password != null) {
            processor.addDecryptionKeyPassphrase(password.clone());
        }
        processor.setExceptionCallback(problems::add);
        processor.setMissingOpenPGPCertificateProvider(id -> {
            unknownSigners.add(id);
            return null;
        });

        CheckedOutput checkedOut = new CheckedOutput(out);
        try {
            OpenPGPMessageInputStream message = processor.process(decoder(in));
            copy(message, checkedOut);
            message.close();
            OpenPGPMessageInputStream.Result result = message.getResult();
            List<SignatureReport> reports = new ArrayList<>();
            for (OpenPGPDocumentSignature signature : result.getSignatures()) {
                reports.add(report(signature));
            }
            for (PGPException problem : problems) {
                if (problem instanceof PGPSignatureException) {
                    reports.add(new SignatureReport(SignatureReport.Status.INVALID, null, null, null, null));
                }
            }
            for (KeyIdentifier id : unknownSigners) {
                reports.add(unknown(id));
            }
            return new DecryptResult(result.getEncryptionMethod().isEncrypted(), result.getFilename(), reports);
        } catch (PGPException | IOException | RuntimeException | OutOfMemoryError e) {
            throw explain(e, checkedOut, problems);
        }
    }

    public static final class DecryptedText {
        private final String text;
        private final DecryptResult result;

        DecryptedText(String text, DecryptResult result) {
            this.text = text;
            this.result = result;
        }

        public String text() {
            return text;
        }

        public DecryptResult result() {
            return result;
        }
    }

    public DecryptedText decryptText(String message, Collection<KeyEntry> keyring, char[] password)
            throws PgpAppException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DecryptResult result = decrypt(textInput(message), out, keyring, password);
        return new DecryptedText(new String(out.toByteArray(), StandardCharsets.UTF_8), result);
    }

    /** Prepares pasted text, dropping blanks around it that would hide the armor header. */
    public static InputStream textInput(String message) {
        return new ByteArrayInputStream(message.trim().getBytes(StandardCharsets.UTF_8));
    }

    public static final class DecryptedFile {
        private final Path path;
        private final DecryptResult result;

        DecryptedFile(Path path, DecryptResult result) {
            this.path = path;
            this.result = result;
        }

        public Path path() {
            return path;
        }

        public DecryptResult result() {
            return result;
        }
    }

    /** Decrypts into the target folder. The file appears there only after the integrity check has passed. */
    public DecryptedFile decryptFile(Path source, Path targetFolder, Collection<KeyEntry> keyring, char[] password)
            throws PgpAppException {
        DecryptResult[] result = new DecryptResult[1];
        Path path = writeNewFile(targetFolder, out -> {
            try (InputStream in = Files.newInputStream(source)) {
                result[0] = decrypt(in, out, keyring, password);
            }
            return FileNames.forDecrypted(result[0].fileName(), source.getFileName().toString());
        });
        return new DecryptedFile(path, result[0]);
    }

    /** Checks a separate signature file against the original data. */
    public List<SignatureReport> verifyDetached(InputStream data, InputStream signatureIn,
            Collection<KeyEntry> keyring) throws PgpAppException {
        List<SignatureReport> reports = new ArrayList<>();
        try {
            List<PGPSignature> checkable = new ArrayList<>();
            OpenPGPDetachedSignatureProcessor processor = api.verifyDetachedSignature();
            for (KeyEntry entry : keyring) {
                processor.addVerificationCertificate(entry.certificate());
            }
            for (PGPSignature signature : signatures(signatureIn)) {
                KeyIdentifier id = OpenPGPSignature.getMostExpressiveIdentifier(signature.getKeyIdentifiers());
                if (id != null && isKnown(id, keyring)) {
                    checkable.add(signature);
                    processor.addSignature(signature);
                } else {
                    reports.add(unknown(id));
                }
            }
            List<OpenPGPDocumentSignature> checked = processor.process(new BufferedInputStream(data, BUFFER));
            for (OpenPGPDocumentSignature signature : checked) {
                reports.add(report(signature));
            }
            // The processor drops signatures it refuses to check, for example ones with a weak hash
            for (int i = checked.size(); i < checkable.size(); i++) {
                reports.add(new SignatureReport(SignatureReport.Status.INVALID, null, null, null, null));
            }
            return reports;
        } catch (IOException | RuntimeException e) {
            throw notOpenPgp(e);
        }
    }

    private static List<PGPSignature> signatures(InputStream in) throws IOException, PgpAppException {
        List<PGPSignature> signatures = new ArrayList<>();
        BcPGPObjectFactory objects = new BcPGPObjectFactory(decoder(in));
        for (Object next = objects.nextObject(); next != null; next = objects.nextObject()) {
            if (next instanceof PGPSignatureList) {
                for (PGPSignature signature : (PGPSignatureList) next) {
                    signatures.add(signature);
                }
            }
        }
        if (signatures.isEmpty()) {
            throw new PgpAppException(Kind.NOT_OPENPGP, "This file does not contain an OpenPGP signature.");
        }
        return signatures;
    }

    private static boolean isKnown(KeyIdentifier id, Collection<KeyEntry> keyring) {
        for (KeyEntry entry : keyring) {
            if (entry.certificate().getKey(id) != null) {
                return true;
            }
        }
        return false;
    }

    private static SignatureReport report(OpenPGPDocumentSignature signature) {
        boolean valid;
        try {
            valid = signature.isTestedCorrect() && signature.isValid();
        } catch (PGPSignatureException | RuntimeException e) {
            valid = false;
        }
        KeyEntry signer = KeyEntry.of(signature.getIssuerCertificate());
        return new SignatureReport(valid ? SignatureReport.Status.VALID : SignatureReport.Status.INVALID,
                signer.userId(), signer.fingerprint(),
                KeyEntry.algorithmName(signature.getSignature().getKeyAlgorithm()), signature.getCreationTime());
    }

    private static SignatureReport unknown(KeyIdentifier id) {
        return new SignatureReport(SignatureReport.Status.UNKNOWN_SIGNER, null,
                id == null ? "no key ID" : id.toString(), null, null);
    }

    private static PgpAppException explain(Throwable e, CheckedOutput out, List<PGPException> problems) {
        if (out.failure != null) {
            return new PgpAppException(Kind.STORAGE, "The decrypted content could not be saved.", out.failure);
        }
        if (e instanceof OutOfMemoryError) {
            return KeyService.notEnoughMemory((OutOfMemoryError) e);
        }
        if (String.valueOf(e.getMessage()).contains("No working decryption method")) {
            for (PGPException problem : problems) {
                if (problem instanceof KeyPassphraseException) {
                    return new PgpAppException(Kind.WRONG_PASSWORD, "Wrong password.", problem);
                }
            }
            if (problems.isEmpty()) {
                return new PgpAppException(Kind.NO_MATCHING_KEY, "This message is not encrypted for any of your keys.", e);
            }
        }
        return new PgpAppException(Kind.DAMAGED,
                "This message is damaged, was altered, or is not a readable OpenPGP message.", e);
    }

    private static PgpAppException notOpenPgp(Throwable cause) {
        return new PgpAppException(Kind.NOT_OPENPGP, "This is not a readable OpenPGP message.", cause);
    }

    /** Removes ASCII armor if present, and refuses cleartext-signed text, which this app cannot check. */
    private static InputStream decoder(InputStream in) throws IOException, PgpAppException {
        BufferedInputStream buffered = new BufferedInputStream(in, BUFFER);
        buffered.mark(CLEARTEXT_HEADER.length() + 1);
        byte[] start = new byte[CLEARTEXT_HEADER.length()];
        int length = 0;
        for (int n; length < start.length && (n = buffered.read(start, length, start.length - length)) > 0;) {
            length += n;
        }
        buffered.reset();
        if (new String(start, 0, length, StandardCharsets.US_ASCII).equals(CLEARTEXT_HEADER)) {
            throw new PgpAppException(Kind.NOT_OPENPGP, "Cleartext-signed messages are not supported.");
        }
        return PGPUtil.getDecoderStream(buffered);
    }

    // ---- Files ----

    private interface FileWriter {
        /** Writes the content and returns the name the file should get. */
        String write(OutputStream out) throws IOException, PgpAppException;
    }

    private static Path writeNewFile(Path folder, FileWriter writer) throws PgpAppException {
        Path temp = null;
        try {
            temp = Files.createTempFile(folder, ".pgp-app-", ".tmp");
            String name;
            try (OutputStream out = Files.newOutputStream(temp)) {
                name = writer.write(out);
            }
            Path target = FileNames.unused(folder, name);
            Files.move(temp, target);
            return target;
        } catch (IOException e) {
            deleteQuietly(temp);
            throw new PgpAppException(Kind.STORAGE, "The file could not be read or written.", e);
        } catch (PgpAppException | RuntimeException e) {
            deleteQuietly(temp);
            throw e;
        }
    }

    static void deleteQuietly(Path file) {
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException e) {
                file.toFile().deleteOnExit();
            }
        }
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[BUFFER];
        for (int n; (n = in.read(buffer, 0, buffer.length)) >= 0;) {
            out.write(buffer, 0, n);
        }
    }

    /** Remembers write errors, so that a full disk is not reported as a damaged message. */
    private static final class CheckedOutput extends OutputStream {
        private final OutputStream out;
        private IOException failure;

        CheckedOutput(OutputStream out) {
            this.out = out;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int offset, int length) throws IOException {
            try {
                out.write(b, offset, length);
            } catch (IOException e) {
                failure = e;
                throw e;
            }
        }
    }

    /** True if every recipient's key protects against a future quantum computer. */
    public static boolean isQuantumSafe(Collection<KeyEntry> recipients) {
        for (KeyEntry recipient : recipients) {
            if (!recipient.isQuantumSafe()) {
                return false;
            }
        }
        return !recipients.isEmpty();
    }
}
