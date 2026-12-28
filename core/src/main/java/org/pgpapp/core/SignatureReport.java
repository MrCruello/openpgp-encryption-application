package org.pgpapp.core;

import java.util.Date;

/** What is known about one signature on a message or file. */
public final class SignatureReport {
    public enum Status {
        /** Correct, and made by a key in the keyring. */
        VALID,
        /** Wrong, or made with an expired, revoked or unacceptable key. */
        INVALID,
        /** Made by a key that is not in the keyring, so nothing can be said about it. */
        UNKNOWN_SIGNER
    }

    private final Status status;
    private final String signer;
    private final String keyId;
    private final String algorithm;
    private final Date created;

    SignatureReport(Status status, String signer, String keyId, String algorithm, Date created) {
        this.status = status;
        this.signer = signer;
        this.keyId = keyId;
        this.algorithm = algorithm;
        this.created = created;
    }

    public Status status() {
        return status;
    }

    /** Name and email of the signer, or null if unknown. */
    public String signer() {
        return signer;
    }

    public String keyId() {
        return keyId;
    }

    public String algorithm() {
        return algorithm;
    }

    public Date created() {
        return created == null ? null : new Date(created.getTime());
    }

    /** One sentence for the user. */
    public String describe() {
        switch (status) {
            case VALID:
                return "Valid signature by " + signer + " (" + algorithm + ")";
            case UNKNOWN_SIGNER:
                return "Signed by a key you do not have (" + keyId + "). The signature could not be checked.";
            default:
                return "INVALID signature" + (signer == null ? "" : " claiming to be from " + signer)
                        + ". Do not trust this content.";
        }
    }
}
