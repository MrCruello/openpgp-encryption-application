package org.pgpapp.desktop;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.stage.FileChooser;

import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.MessageService;
import org.pgpapp.core.SignatureReport;

/** Opens encrypted text and files, and checks signatures. */
final class DecryptView extends StackPane {
    private final Ui ui;
    private final TextArea input = Ui.textArea("cipherInput", "-----BEGIN PGP MESSAGE-----", true);
    private final TextArea output = Ui.textArea("decryptedText", "The readable text appears here", false);
    private final Label status = new Label();

    DecryptView(Ui ui) {
        this.ui = ui;
        input.getStyleClass().add("mono");
        status.setId("decryptStatus");
        status.setWrapText(true);
        status.setMinHeight(USE_PREF_SIZE);
        Button decrypt = Ui.button("Decrypt / verify text", "decryptText", this::decryptText);
        decrypt.getStyleClass().add("primary");
        decrypt.disableProperty().bind(input.textProperty().isEmpty());
        Button paste = Ui.button("Paste", "pasteCipher", () -> {
            String text = Clipboard.getSystemClipboard().getString();
            if (text != null) {
                input.setText(text);
            }
        });
        Button copy = Ui.button("Copy text", "copyPlain", () -> Ui.copy(output.getText()));
        copy.disableProperty().bind(output.textProperty().isEmpty());
        Button file = Ui.button("Decrypt / verify file…", "decryptFile", this::chooseFile);
        Button clear = Ui.button("Clear", "clearDecrypted", () -> {
            input.clear();
            reset();
        });
        getChildren().add(Ui.column(10, input, new HBox(8, decrypt, paste, file, clear), status, output, copy));
    }

    private void reset() {
        output.clear();
        status.setText("");
        status.getStyleClass().removeAll("good", "caution", "bad");
    }

    private interface Opener {
        void open(List<KeyEntry> keyring, char[] password);
    }

    /** Finds out whose password is needed, asks for it if necessary, and continues. */
    private void withPassword(java.util.concurrent.Callable<InputStream> source, Opener opener) {
        reset();
        List<KeyEntry> keyring = new ArrayList<>(ui.keys);
        ui.run("Reading…", () -> {
            try (InputStream in = source.call()) {
                return ui.messages.keysFor(in, keyring);
            }
        }, matching -> {
            char[] password = null;
            if (!matching.isEmpty()) {
                password = ui.askPassword(matching);
                if (password == null) {
                    return;
                }
            }
            opener.open(keyring, password);
        });
    }

    private void decryptText() {
        String message = input.getText();
        withPassword(() -> MessageService.textInput(message), (keyring, password) ->
                ui.run("Decrypting…", KeysView.withPassword(password,
                        () -> ui.messages.decryptText(message, keyring, password)), opened -> {
                            output.setText(opened.text());
                            Ui.showStatus(status, opened.result().describe(), Ui.style(opened.result()));
                        }));
    }

    private void chooseFile() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Open an encrypted file or a signature");
        chooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("OpenPGP files", "*.pgp", "*.gpg", "*.asc", "*.sig"),
                new FileChooser.ExtensionFilter("All files", "*.*"));
        File file = chooser.showOpenDialog(ui.stage);
        if (file != null) {
            open(file.toPath());
        }
    }

    void open(Path file) {
        if (file.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".sig")) {
            verify(file);
            return;
        }
        withPassword(() -> Files.newInputStream(file), (keyring, password) ->
                ui.run("Decrypting…", KeysView.withPassword(password, () -> ui.messages.decryptFile(file,
                        file.toAbsolutePath().getParent(), keyring, password)), opened ->
                        Ui.showStatus(status, opened.result().describe() + "\nSaved as " + opened.path(),
                                Ui.style(opened.result()))));
    }

    private void verify(Path signature) {
        reset();
        String name = signature.getFileName().toString();
        Path original = signature.resolveSibling(name.substring(0, name.length() - 4));
        if (!Files.isRegularFile(original)) {
            FileChooser chooser = new FileChooser();
            chooser.setTitle("Which file does this signature belong to?");
            File chosen = chooser.showOpenDialog(ui.stage);
            if (chosen == null) {
                return;
            }
            original = chosen.toPath();
        }
        Path data = original;
        List<KeyEntry> keyring = new ArrayList<>(ui.keys);
        ui.run("Verifying…", () -> {
            try (InputStream in = Files.newInputStream(data); InputStream sig = Files.newInputStream(signature)) {
                return ui.messages.verifyDetached(in, sig, keyring);
            }
        }, reports -> {
            StringBuilder text = new StringBuilder("Signature check of " + data.getFileName());
            for (SignatureReport report : reports) {
                text.append('\n').append(report.describe());
            }
            Ui.showStatus(status, text.toString(), Ui.style(reports, true));
        });
    }
}
