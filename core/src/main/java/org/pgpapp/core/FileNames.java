package org.pgpapp.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.regex.Pattern;

/** File name rules. Names found inside messages come from strangers and must not be used directly. */
public final class FileNames {
    private static final Pattern RESERVED_ON_WINDOWS =
            Pattern.compile("(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\..*)?");
    private static final int MAX_LENGTH = 150;

    private FileNames() {
    }

    /** Returns a plain file name that is safe on Windows and Android, or the fallback if nothing is left. */
    public static String safe(String untrusted, String fallback) {
        if (untrusted == null) {
            return fallback;
        }
        String name = untrusted.substring(Math.max(untrusted.lastIndexOf('/'), untrusted.lastIndexOf('\\')) + 1);
        name = cleanText(name).replaceAll("[<>:\"|?*]", "_").trim().replaceAll("[. ]+$", "");
        if (name.length() > MAX_LENGTH) {
            int dot = name.lastIndexOf('.');
            String extension = dot > 0 && name.length() - dot <= 12 ? name.substring(dot) : "";
            name = name.substring(0, MAX_LENGTH - extension.length()) + extension;
        }
        if (name.isEmpty() || name.replace(".", "").isEmpty()) {
            return fallback;
        }
        return RESERVED_ON_WINDOWS.matcher(name).matches() ? "_" + name : name;
    }

    /** Removes control and text-direction characters, which can disguise a name on screen. */
    public static String cleanText(String text) {
        return text.replaceAll("[\\p{Cc}\\p{Cf}]", "");
    }

    /** The name for a decrypted file: the original one if the message has it, else the input name without its suffix. */
    public static String forDecrypted(String nameInMessage, String inputName) {
        String lower = inputName.toLowerCase(Locale.ROOT);
        String fallback = inputName + ".decrypted";
        for (String suffix : new String[] {".pgp", ".gpg", ".asc"}) {
            if (lower.endsWith(suffix) && lower.length() > suffix.length()) {
                fallback = inputName.substring(0, inputName.length() - suffix.length());
            }
        }
        return safe(nameInMessage, safe(fallback, "decrypted"));
    }

    /** Returns a path in the folder that does not exist yet, adding " (1)", " (2)"... if needed. */
    static Path unused(Path folder, String name) {
        Path path = folder.resolve(name);
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String extension = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; Files.exists(path); i++) {
            path = folder.resolve(stem + " (" + i + ")" + extension);
        }
        return path;
    }
}
