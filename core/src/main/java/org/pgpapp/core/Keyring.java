package org.pgpapp.core;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.pgpapp.core.PgpAppException.Kind;

/**
 * The user's keys and contacts, one armored file each in a folder: {@code <fingerprint>.sec} for the
 * user's own keys and {@code <fingerprint>.pub} for other people's. Private keys are stored only in
 * password-protected form.
 */
public final class Keyring {
    private static final String PRIVATE = ".sec";
    private static final String PUBLIC = ".pub";

    private final Path folder;
    private final KeyService keys = new KeyService();
    private final Map<String, KeyEntry> entries = new TreeMap<>();
    private final List<String> unreadable = new ArrayList<>();

    public Keyring(Path folder) throws PgpAppException {
        this.folder = folder;
        try {
            Files.createDirectories(folder);
            try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, "*.{sec,pub}")) {
                for (Path file : files) {
                    load(file);
                }
            }
        } catch (IOException e) {
            throw new PgpAppException(Kind.STORAGE, "The key folder cannot be read: " + folder, e);
        }
    }

    private void load(Path file) {
        try (InputStream in = Files.newInputStream(file)) {
            for (KeyEntry entry : keys.read(in)) {
                KeyEntry known = entries.get(entry.fingerprint());
                if (known == null || entry.hasPrivateKey()) {
                    entries.put(entry.fingerprint(), entry);
                }
            }
        } catch (IOException | PgpAppException e) {
            // Keep the file and the other keys usable; the app reports the name
            unreadable.add(file.getFileName().toString());
        }
    }

    /** Names of key files that could not be read. They are left in place. */
    public synchronized List<String> unreadableFiles() {
        return new ArrayList<>(unreadable);
    }

    /** All keys: the user's own first, then by name. */
    public synchronized List<KeyEntry> list() {
        List<KeyEntry> list = new ArrayList<>(entries.values());
        list.sort((a, b) -> a.hasPrivateKey() != b.hasPrivateKey()
                ? (a.hasPrivateKey() ? -1 : 1)
                : a.userId().compareToIgnoreCase(b.userId()));
        return list;
    }

    /** Stores a key. A public key never replaces a stored private one; new signatures on it are merged. */
    public synchronized KeyEntry add(KeyEntry entry) throws PgpAppException {
        if (entry.hasPrivateKey()) {
            KeyService.requireProtected(entry);
            write(entry, PRIVATE, keys.exportPrivate(entry));
            entries.put(entry.fingerprint(), entry);
            delete(entry.fingerprint() + PUBLIC);
            return entry;
        }
        KeyEntry known = entries.get(entry.fingerprint());
        if (known != null && known.hasPrivateKey()) {
            return known;
        }
        KeyEntry merged = known == null ? entry : merge(known, entry);
        write(merged, PUBLIC, keys.exportPublic(merged));
        entries.put(merged.fingerprint(), merged);
        return merged;
    }

    private static KeyEntry merge(KeyEntry known, KeyEntry update) throws PgpAppException {
        try {
            return KeyEntry.of(OpenPGPCertificate.join(known.certificate(), update.certificate()));
        } catch (PGPException e) {
            throw new PgpAppException(Kind.UNUSABLE_KEY, "The key could not be updated.", e);
        }
    }

    /** Adds every key found in the input. Either all are accepted or none. */
    public synchronized List<KeyEntry> importKeys(InputStream in) throws PgpAppException {
        List<KeyEntry> found = keys.read(in);
        for (KeyEntry entry : found) {
            if (entry.hasPrivateKey()) {
                KeyService.requireProtected(entry);
            }
        }
        List<KeyEntry> added = new ArrayList<>();
        for (KeyEntry entry : found) {
            added.add(add(entry));
        }
        return added;
    }

    public List<KeyEntry> importKeys(String text) throws PgpAppException {
        return importKeys(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
    }

    /** Deletes a key for good, including the private key if there is one. */
    public synchronized void remove(KeyEntry entry) throws PgpAppException {
        delete(entry.fingerprint() + PRIVATE);
        delete(entry.fingerprint() + PUBLIC);
        entries.remove(entry.fingerprint());
    }

    private void delete(String name) throws PgpAppException {
        try {
            Files.deleteIfExists(folder.resolve(name));
        } catch (IOException e) {
            throw new PgpAppException(Kind.STORAGE, "The key file could not be deleted.", e);
        }
    }

    private void write(KeyEntry entry, String suffix, String armored) throws PgpAppException {
        Path target = folder.resolve(entry.fingerprint() + suffix);
        Path temp = null;
        try {
            // createTempFile makes the file readable by its owner only where the system supports it
            temp = Files.createTempFile(folder, "new", ".tmp");
            try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.WRITE);
                    OutputStream out = Channels.newOutputStream(channel)) {
                out.write(armored.getBytes(StandardCharsets.UTF_8));
                channel.force(true);
            }
            Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            MessageService.deleteQuietly(temp);
            throw new PgpAppException(Kind.STORAGE, "The key could not be saved.", e);
        }
    }
}
