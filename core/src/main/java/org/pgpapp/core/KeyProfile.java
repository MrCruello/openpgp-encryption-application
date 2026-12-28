package org.pgpapp.core;

/** The kinds of key the app can create. */
public enum KeyProfile {
    /**
     * Version 6. Primary and signing subkey ML-DSA-87+Ed448, a second signing subkey
     * SLH-DSA-SHAKE-256s, and an ML-KEM-1024+X448 encryption subkey.
     */
    V6_HIGH(6, "OpenPGP v6, high security",
            "ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s, ML-KEM-1024+X448"),

    /** Version 6. ML-DSA-65+Ed25519 primary and signing subkey, ML-KEM-768+X25519 encryption subkey. */
    V6_STANDARD(6, "OpenPGP v6, standard",
            "ML-DSA-65+Ed25519, ML-KEM-768+X25519"),

    /** Version 4 with the RFC 9580 algorithm IDs (27 and 25), which GnuPG 2.4 does not support. */
    V4_CLASSIC(4, "OpenPGP v4, classic",
            "Ed25519, X25519");

    private final int version;
    private final String title;
    private final String algorithms;

    KeyProfile(int version, String title, String algorithms) {
        this.version = version;
        this.title = title;
        this.algorithms = algorithms;
    }

    public int version() {
        return version;
    }

    public String title() {
        return title;
    }

    public String algorithms() {
        return algorithms;
    }

    /** Something the user should know before choosing this kind, or an empty string. */
    public String note() {
        switch (this) {
            case V6_HIGH:
                return "Strongest choice. Creating the key takes longer.";
            case V4_CLASSIC:
                return "Not safe against quantum computers. GnuPG 2.4 cannot use this kind of v4 key.";
            default:
                return "Good for everyday use.";
        }
    }

    @Override
    public String toString() {
        return title + " (" + algorithms + ")";
    }
}
