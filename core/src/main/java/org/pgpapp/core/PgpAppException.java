package org.pgpapp.core;

/** A failure with a message that can be shown to the user as it is. */
public class PgpAppException extends Exception {
    private static final long serialVersionUID = 1L;

    public enum Kind {
        WRONG_PASSWORD, NO_MATCHING_KEY, NOT_OPENPGP, DAMAGED, BAD_INPUT, UNUSABLE_KEY, STORAGE
    }

    private final Kind kind;

    public PgpAppException(Kind kind, String message) {
        this(kind, message, null);
    }

    public PgpAppException(Kind kind, String message, Throwable cause) {
        super(message, cause);
        this.kind = kind;
    }

    public Kind kind() {
        return kind;
    }
}
