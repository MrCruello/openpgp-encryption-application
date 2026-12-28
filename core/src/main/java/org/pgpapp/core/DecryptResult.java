package org.pgpapp.core;

import java.util.Collections;
import java.util.List;

/** The outcome of reading a message whose integrity check passed. */
public final class DecryptResult {
    private final boolean encrypted;
    private final String fileName;
    private final List<SignatureReport> signatures;

    DecryptResult(boolean encrypted, String fileName, List<SignatureReport> signatures) {
        this.encrypted = encrypted;
        this.fileName = fileName;
        this.signatures = Collections.unmodifiableList(signatures);
    }

    /** False if the message was only signed: anyone could read it. */
    public boolean wasEncrypted() {
        return encrypted;
    }

    /** File name stored in the message. Untrusted: pass it through {@link FileNames#safe}. */
    public String fileName() {
        return fileName;
    }

    public List<SignatureReport> signatures() {
        return signatures;
    }

    /** Status lines for the user. */
    public String describe() {
        StringBuilder text = new StringBuilder(encrypted ? "Decrypted." : "This message was NOT encrypted.");
        if (signatures.isEmpty()) {
            text.append("\nNot signed: the sender is not proven.");
        }
        for (SignatureReport signature : signatures) {
            text.append('\n').append(signature.describe());
        }
        return text.toString();
    }
}
