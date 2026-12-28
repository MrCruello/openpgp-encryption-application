package org.pgpapp.core;

/** Which signing subkey to use. Only matters for keys that hold an SLH-DSA subkey next to another one. */
public enum SignatureChoice {
    /** The key's regular signing subkey (ML-DSA or Ed25519). Fast and small. */
    DEFAULT("Standard (ML-DSA or Ed25519)"),
    /** SLH-DSA-SHAKE-256s: slow, and adds about 30 KB per signature. */
    SLH_DSA("SLH-DSA-SHAKE-256s (slow, large)"),
    /** Two independent signatures, one of each. */
    BOTH("Both signatures");

    private final String label;

    SignatureChoice(String label) {
        this.label = label;
    }

    @Override
    public String toString() {
        return label;
    }
}
