package org.pgpapp.core;

import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** The Java side of web/test/exchange.mjs: writes keys and messages for the web version, or reads those it wrote. */
final class WebExchange {
    private static final char[] PASSWORD = "Pässword from Java".toCharArray();
    private static final char[] WEB_PASSWORD = "Pässword from the web".toCharArray();
    private static final String TEXT = "Grüße 🔐\nsecond line";

    private final KeyService keys = new KeyService();
    private final MessageService messages = new MessageService();
    private final Path folder;

    private WebExchange(Path folder) {
        this.folder = folder;
    }

    public static void main(String[] args) throws Exception {
        WebExchange exchange = new WebExchange(Path.of(args[1]));
        if (args[0].equals("write")) {
            exchange.write();
        } else {
            exchange.read();
        }
    }

    private void write() throws Exception {
        List<KeyEntry> all = new ArrayList<>();
        for (KeyProfile profile : KeyProfile.values()) {
            KeyEntry key = keys.generate(profile, "Jäva " + profile.name(), "java@example.com", PASSWORD);
            all.add(key);
            Files.writeString(folder.resolve("java-" + profile.name() + ".key"), keys.exportPrivate(key));
        }
        Path document = Files.writeString(folder.resolve("java.txt"), TEXT);
        for (KeyEntry signer : all) {
            boolean high = signer.equals(all.get(0));
            for (SignatureChoice choice : high ? SignatureChoice.values() : new SignatureChoice[] {SignatureChoice.DEFAULT}) {
                String name = "java-" + all.indexOf(signer) + "-" + choice.name();
                Files.writeString(folder.resolve(name + ".message"),
                        messages.encryptText(TEXT, all, signer, choice, PASSWORD));
                Files.move(messages.signFile(document, folder, signer, choice, PASSWORD), folder.resolve(name + ".signature"));
            }
        }
        Files.move(messages.encryptFile(document, folder, all, null, SignatureChoice.DEFAULT, null),
                folder.resolve("java-file.binary"));
    }

    private void read() throws Exception {
        List<KeyEntry> own = readKeys("java-*.key");
        List<KeyEntry> web = readKeys("web-*.key");
        require(own.size() == 3 && web.size() == 3, "Keys are missing");
        int count = 0;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, "web-*.message")) {
            for (Path file : files) {
                String message = Files.readString(file);
                List<KeyEntry> publicWeb = new ArrayList<>();
                for (KeyEntry key : web) {
                    publicWeb.addAll(keys.read(MessageService.textInput(keys.exportPublic(key))));
                }
                // Every recipient on both sides must be able to read it
                for (KeyEntry reader : own) {
                    List<KeyEntry> keyring = new ArrayList<>(publicWeb);
                    keyring.add(reader);
                    check(file, messages.decryptText(message, keyring, PASSWORD));
                }
                for (KeyEntry reader : web) {
                    List<KeyEntry> keyring = new ArrayList<>(publicWeb);
                    keyring.removeIf(key -> key.fingerprint().equals(reader.fingerprint()));
                    keyring.add(reader);
                    check(file, messages.decryptText(message, keyring, WEB_PASSWORD));
                }
                count++;
            }
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, "web-*.signature")) {
            for (Path file : files) {
                try (InputStream data = Files.newInputStream(folder.resolve("java.txt"));
                        InputStream signature = Files.newInputStream(file)) {
                    checkSignatures(file, messages.verifyDetached(data, signature, web));
                }
                count++;
            }
        }
        require(count == 10, "Read " + count + " files instead of 10");
        Path output = Files.createTempDirectory(folder, "output");
        MessageService.DecryptedFile file = messages.decryptFile(folder.resolve("web-file.binary"), output, own, PASSWORD);
        require(file.path().getFileName().toString().equals("Tëst.txt"), "Wrong name: " + file.path());
        require(Files.readString(file.path()).equals(TEXT), "Wrong file content");
        System.out.println("Java read everything from the web version");
    }

    private List<KeyEntry> readKeys(String pattern) throws Exception {
        List<KeyEntry> found = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, pattern)) {
            for (Path file : files) {
                try (InputStream in = Files.newInputStream(file)) {
                    found.addAll(keys.read(in));
                }
            }
        }
        for (KeyEntry key : found) {
            KeyService.requireProtected(key);
        }
        return found;
    }

    private static void check(Path file, MessageService.DecryptedText message) {
        require(message.text().equals(TEXT), "Wrong text in " + file);
        checkSignatures(file, message.result().signatures());
    }

    private static void checkSignatures(Path file, List<SignatureReport> signatures) {
        require(signatures.size() == (file.toString().contains("both") ? 2 : 1), "Wrong number of signatures: " + file);
        for (SignatureReport signature : signatures) {
            require(signature.status() == SignatureReport.Status.VALID, file + ": " + signature.describe());
        }
        if (file.toString().contains("slhdsa")) {
            require(signatures.get(0).algorithm().equals("SLH-DSA-SHAKE-256s"), "Wrong algorithm: " + file);
        }
    }

    private static void require(boolean condition, String problem) {
        if (!condition) {
            throw new IllegalStateException(problem);
        }
    }
}
