package org.pgpapp.core;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyEditor;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.pgpapp.core.PgpAppException.Kind;

/** Creates, reads and re-protects keys. */
public final class KeyService {
    private static final OpenPGPImplementation LIBRARY = new StandardKeyProtection();

    private final OpenPGPApi api = new BcOpenPGPApi(LIBRARY);

    /**
     * Creates a key pair whose private part is encrypted with the password (Argon2 and AES-256-OCB).
     * The password array is left untouched; the caller should clear it.
     */
    public KeyEntry generate(KeyProfile profile, String name, String email, char[] password)
            throws PgpAppException {
        String userId = userId(name, email);
        requirePassword(password);
        try {
            OpenPGPKeyGenerator generator = new OpenPGPKeyGenerator(LIBRARY, profile.version(), true, new Date());
            OpenPGPKeyGenerator.WithPrimaryKey builder;
            switch (profile) {
                case V6_HIGH:
                    builder = generator.mlDsa87Ed448MlKem1024X448Key(userId)
                            .addSigningSubkey(keys -> keys.generateSLHDSAShake256sKeyPair());
                    break;
                case V6_STANDARD:
                    builder = generator.mlDsa65Ed25519MlKem768X25519Key(userId);
                    break;
                default:
                    builder = generator.ed25519x25519Key(userId);
            }
            // build() erases the array it is given
            return KeyEntry.of(builder.build(password.clone()));
        } catch (PGPException e) {
            throw new PgpAppException(Kind.UNUSABLE_KEY, "The key could not be created.", e);
        }
    }

    /** Returns the same key protected by a new password. Other copies of the key keep the old password. */
    public KeyEntry changePassword(KeyEntry entry, char[] oldPassword, char[] newPassword) throws PgpAppException {
        requirePassword(newPassword);
        requireCorrectPassword(entry, oldPassword);
        try {
            // Work on a copy, so that a failure half-way cannot leave a key with two passwords
            OpenPGPKey copy = api.readKeyOrCertificate().parseKey(entry.privateKey().getEncoded());
            OpenPGPKeyEditor editor = api.editKey(copy, oldPassword.clone());
            for (KeyIdentifier id : new ArrayList<>(copy.getSecretKeys().keySet())) {
                editor.changePassphrase(id, oldPassword.clone(), newPassword.clone(), true);
            }
            OpenPGPKey changed = editor.done();
            for (OpenPGPKey.OpenPGPSecretKey part : changed.getSecretKeys().values()) {
                if (!part.isLocked() || !part.isPassphraseCorrect(newPassword.clone())) {
                    throw new PgpAppException(Kind.UNUSABLE_KEY, "The password could not be changed.");
                }
            }
            return KeyEntry.of(changed);
        } catch (PGPException | IOException e) {
            throw new PgpAppException(Kind.UNUSABLE_KEY, "The password could not be changed.", e);
        }
    }

    /** Reads every public or private key in the input, armored or binary. */
    public List<KeyEntry> read(InputStream in) throws PgpAppException {
        List<KeyEntry> entries = new ArrayList<>();
        try {
            for (OpenPGPCertificate item : api.readKeyOrCertificate().parseKeysOrCertificates(in)) {
                entries.add(KeyEntry.of(item));
            }
        } catch (IOException | RuntimeException e) {
            throw new PgpAppException(Kind.NOT_OPENPGP, "This is not a readable OpenPGP key.", e);
        }
        if (entries.isEmpty()) {
            throw new PgpAppException(Kind.NOT_OPENPGP, "No OpenPGP key was found.");
        }
        return entries;
    }

    /** The public key as text, to give to other people. */
    public String exportPublic(KeyEntry entry) throws PgpAppException {
        return armor(entry.certificate());
    }

    /** The private key as text, still encrypted with its password. */
    public String exportPrivate(KeyEntry entry) throws PgpAppException {
        if (!entry.hasPrivateKey()) {
            throw new PgpAppException(Kind.UNUSABLE_KEY, "There is no private key for " + entry.userId() + ".");
        }
        requireProtected(entry);
        return armor(entry.privateKey());
    }

    static void requireProtected(KeyEntry entry) throws PgpAppException {
        for (OpenPGPKey.OpenPGPSecretKey part : entry.privateKey().getSecretKeys().values()) {
            if (!part.isLocked()) {
                throw new PgpAppException(Kind.UNUSABLE_KEY, "The private key of " + entry.userId()
                        + " is not protected by a password, so it is not accepted.");
            }
        }
    }

    static void requireCorrectPassword(KeyEntry entry, char[] password) throws PgpAppException {
        if (!entry.hasPrivateKey()) {
            throw new PgpAppException(Kind.UNUSABLE_KEY, "There is no private key for " + entry.userId() + ".");
        }
        OpenPGPKey.OpenPGPSecretKey primary = entry.privateKey().getPrimarySecretKey();
        try {
            if (primary.isLocked() && (password == null || !primary.isPassphraseCorrect(password.clone()))) {
                throw new PgpAppException(Kind.WRONG_PASSWORD, "Wrong password for " + entry.userId() + ".");
            }
        } catch (OutOfMemoryError e) {
            throw notEnoughMemory(e);
        }
    }

    /** Keys made by other software may need up to 2 GiB of memory to unlock. The app's own keys need 64 MiB. */
    static PgpAppException notEnoughMemory(OutOfMemoryError e) {
        return new PgpAppException(Kind.UNUSABLE_KEY,
                "This key needs more memory to unlock than this device allows.", e);
    }

    static String userId(String name, String email) throws PgpAppException {
        String cleanName = name == null ? "" : name.trim();
        String cleanEmail = email == null ? "" : email.trim();
        if (cleanName.isEmpty()) {
            throw new PgpAppException(Kind.BAD_INPUT, "Enter a name.");
        }
        if (!cleanName.equals(FileNames.cleanText(cleanName)) || cleanName.matches(".*[<>].*")) {
            throw new PgpAppException(Kind.BAD_INPUT, "The name contains characters that are not allowed.");
        }
        if (!cleanEmail.equals(FileNames.cleanText(cleanEmail)) || !cleanEmail.matches("[^\\s@<>]+@[^\\s@<>]+")) {
            throw new PgpAppException(Kind.BAD_INPUT, "Enter a valid email address.");
        }
        return cleanName + " <" + cleanEmail + ">";
    }

    private static void requirePassword(char[] password) throws PgpAppException {
        if (password == null || password.length == 0) {
            throw new PgpAppException(Kind.BAD_INPUT, "Enter a password.");
        }
    }

    private static String armor(OpenPGPCertificate item) throws PgpAppException {
        try {
            return item.toAsciiArmoredString();
        } catch (IOException e) {
            throw new PgpAppException(Kind.UNUSABLE_KEY, "The key could not be exported.", e);
        }
    }

    /** Overwrites a password. Java may still hold copies elsewhere, so this only shortens the exposure. */
    public static void clear(char[] password) {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
    }
}
