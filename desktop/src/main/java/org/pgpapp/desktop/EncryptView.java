package org.pgpapp.desktop;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.collections.ListChangeListener;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextArea;
import javafx.scene.control.cell.CheckBoxListCell;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.util.StringConverter;

import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.MessageService;
import org.pgpapp.core.SignatureChoice;

/** Encrypts and signs text or files for any number of recipients. */
final class EncryptView extends StackPane {
    private final Ui ui;
    private final Map<String, BooleanProperty> ticked = new HashMap<>();
    private final ListView<KeyEntry> recipients = new ListView<>();
    private final ComboBox<KeyEntry> myKey = new ComboBox<>();
    private final CheckBox sign = new CheckBox("Sign, to prove it comes from me");
    private final CheckBox includeMe = new CheckBox("Let me read it too");
    private final ComboBox<SignatureChoice> signatureType = new ComboBox<>();
    private final Label quantum = new Label();
    private final TextArea input = Ui.textArea("plainText", "Type or paste your text here", true);
    private final TextArea output = Ui.textArea("cipherText", "The protected text appears here", false);
    private final ListView<File> files = new ListView<>();
    private final TabPane content;

    EncryptView(Ui ui) {
        this.ui = ui;
        content = new TabPane(tab("Text", textPane()), tab("Files", filesPane()));
        content.setId("encryptContent");
        SplitPane split = new SplitPane(recipientPane(), content);
        split.setDividerPositions(0.38);
        getChildren().add(split);
        ui.keys.addListener((ListChangeListener<KeyEntry>) change -> keysChanged());
        keysChanged();
    }

    private static Tab tab(String title, javafx.scene.Node node) {
        Tab tab = new Tab(title, node);
        tab.setClosable(false);
        return tab;
    }

    private VBox recipientPane() {
        recipients.setId("recipients");
        recipients.setPlaceholder(new Label("Import the public keys of the people you write to."));
        recipients.setCellFactory(CheckBoxListCell.forListView(this::ticked, new StringConverter<>() {
            @Override
            public String toString(KeyEntry key) {
                return key.userId() + (key.isQuantumSafe() ? "" : "\n(not quantum-safe)");
            }

            @Override
            public KeyEntry fromString(String text) {
                throw new UnsupportedOperationException();
            }
        }));
        VBox.setVgrow(recipients, Priority.ALWAYS);

        myKey.setId("myKey");
        myKey.setMaxWidth(Double.MAX_VALUE);
        myKey.setPromptText("You have no key of your own yet");
        myKey.valueProperty().addListener((o, old, key) -> updateOptions());
        sign.setId("sign");
        sign.setSelected(true);
        sign.selectedProperty().addListener((o, old, on) -> updateOptions());
        includeMe.setId("includeMe");
        includeMe.setSelected(true);
        includeMe.selectedProperty().addListener((o, old, on) -> updateOptions());
        signatureType.setId("signatureType");
        signatureType.getItems().addAll(SignatureChoice.values());
        signatureType.setValue(SignatureChoice.DEFAULT);
        signatureType.setMaxWidth(Double.MAX_VALUE);
        signatureType.managedProperty().bind(signatureType.visibleProperty());
        quantum.setId("quantumWarning");
        quantum.setWrapText(true);
        quantum.setMinHeight(USE_PREF_SIZE);
        quantum.managedProperty().bind(quantum.visibleProperty());

        Label to = new Label("Recipients");
        to.getStyleClass().add("heading");
        Label from = new Label("My key");
        from.getStyleClass().add("heading");
        return Ui.column(8, to, recipients, quantum, from, myKey, includeMe, sign, signatureType);
    }

    private VBox textPane() {
        Button encrypt = Ui.button("Encrypt", "encryptText", () -> processText(true));
        encrypt.getStyleClass().add("primary");
        Button signOnly = Ui.button("Sign only (readable by anyone)", "signText", () -> processText(false));
        Button copy = Ui.button("Copy result", "copyCipher", () -> Ui.copy(output.getText()));
        copy.disableProperty().bind(output.textProperty().isEmpty());
        output.getStyleClass().add("mono");
        return Ui.column(10, input, new HBox(8, encrypt, signOnly), output, copy);
    }

    private VBox filesPane() {
        files.setId("files");
        files.setPlaceholder(new Label("Add files, or drop them here."));
        VBox.setVgrow(files, Priority.ALWAYS);
        files.setOnDragOver(e -> {
            if (e.getDragboard().hasFiles()) {
                e.acceptTransferModes(TransferMode.COPY);
            }
            e.consume();
        });
        files.setOnDragDropped(e -> {
            addFiles(e.getDragboard().getFiles());
            e.setDropCompleted(true);
            e.consume();
        });
        Button add = Ui.button("Add files…", "addFiles", () -> {
            List<File> chosen = new FileChooser().showOpenMultipleDialog(ui.stage);
            if (chosen != null) {
                addFiles(chosen);
            }
        });
        Button clear = Ui.button("Clear list", "clearFiles", () -> files.getItems().clear());
        Button encrypt = Ui.button("Encrypt files", "encryptFiles", () -> processFiles(true));
        encrypt.getStyleClass().add("primary");
        Button signOnly = Ui.button("Sign only (.sig files)", "signFiles", () -> processFiles(false));
        for (Button button : List.of(encrypt, signOnly)) {
            button.disableProperty().bind(javafx.beans.binding.Bindings.isEmpty(files.getItems()));
        }
        Label hint = new Label("Results are saved next to the originals, which stay unchanged.");
        hint.getStyleClass().add("muted");
        return Ui.column(10, new HBox(8, add, clear), files, hint, new HBox(8, encrypt, signOnly));
    }

    private void addFiles(List<File> added) {
        for (File file : added) {
            if (file.isFile() && !files.getItems().contains(file)) {
                files.getItems().add(file);
            }
        }
    }

    // ---- State ----

    private BooleanProperty ticked(KeyEntry key) {
        return ticked.computeIfAbsent(key.fingerprint(), id -> {
            BooleanProperty property = new SimpleBooleanProperty();
            property.addListener((o, old, on) -> updateOptions());
            return property;
        });
    }

    private void keysChanged() {
        List<KeyEntry> own = new ArrayList<>();
        List<KeyEntry> usable = new ArrayList<>();
        for (KeyEntry key : ui.keys) {
            if (key.hasPrivateKey()) {
                own.add(key);
            }
            if (key.canEncrypt()) {
                usable.add(key);
            }
        }
        String before = myKey.getValue() == null ? "" : myKey.getValue().fingerprint();
        myKey.getItems().setAll(own);
        myKey.setValue(own.stream().filter(k -> k.fingerprint().equals(before)).findFirst()
                .orElse(own.isEmpty() ? null : own.get(0)));
        recipients.getItems().setAll(usable);
        updateOptions();
    }

    private void updateOptions() {
        KeyEntry own = myKey.getValue();
        sign.setDisable(own == null);
        includeMe.setDisable(own == null);
        boolean choice = own != null && own.hasSlhDsa();
        signatureType.setVisible(choice);
        if (!choice) {
            signatureType.setValue(SignatureChoice.DEFAULT);
        }
        List<KeyEntry> chosen = chosenRecipients();
        quantum.setVisible(!chosen.isEmpty());
        if (MessageService.isQuantumSafe(chosen)) {
            Ui.showStatus(quantum, "Quantum-safe encryption for everyone chosen.", "good");
        } else {
            Ui.showStatus(quantum, "Not quantum-safe: at least one chosen key is a classic one. "
                    + "Whoever breaks that key can read the whole message.", "caution");
        }
    }

    private List<KeyEntry> chosenRecipients() {
        List<KeyEntry> chosen = new ArrayList<>();
        KeyEntry own = myKey.getValue();
        for (KeyEntry key : recipients.getItems()) {
            boolean me = own != null && includeMe.isSelected() && key.fingerprint().equals(own.fingerprint());
            if (me || ticked(key).get()) {
                chosen.add(key);
            }
        }
        return chosen;
    }

    // ---- Work ----

    /** Settings for one run, with the password already asked for. */
    private final class Job {
        final List<KeyEntry> to;
        final KeyEntry signer;
        final SignatureChoice choice = signatureType.getValue();
        final char[] password;

        Job(List<KeyEntry> to, KeyEntry signer, char[] password) {
            this.to = to;
            this.signer = signer;
            this.password = password;
        }
    }

    private Job prepare(boolean encrypt) {
        KeyEntry own = myKey.getValue();
        List<KeyEntry> to = encrypt ? chosenRecipients() : List.of();
        if (encrypt && to.isEmpty()) {
            ui.error("Tick at least one recipient.");
            return null;
        }
        if (!encrypt && own == null) {
            ui.error("To sign, first create a key of your own on the Keys page.");
            return null;
        }
        KeyEntry signer = own != null && (!encrypt || sign.isSelected()) ? own : null;
        char[] password = signer == null ? null : ui.askPassword("To sign, enter the password for\n" + signer.userId());
        return signer != null && password == null ? null : new Job(to, signer, password);
    }

    private void processText(boolean encrypt) {
        Job job = prepare(encrypt);
        if (job != null) {
            String text = input.getText();
            output.clear();
            ui.run(encrypt ? "Encrypting…" : "Signing…", KeysView.withPassword(job.password,
                    () -> ui.messages.encryptText(text, job.to, job.signer, job.choice, job.password)),
                    output::setText);
        }
    }

    private void processFiles(boolean encrypt) {
        Job job = prepare(encrypt);
        if (job == null) {
            return;
        }
        List<File> todo = new ArrayList<>(files.getItems());
        ui.run(encrypt ? "Encrypting files…" : "Signing files…", KeysView.withPassword(job.password, () -> {
            StringBuilder report = new StringBuilder();
            List<File> finished = new ArrayList<>();
            for (File file : todo) {
                try {
                    Path folder = file.getAbsoluteFile().getParentFile().toPath();
                    Path result = encrypt
                            ? ui.messages.encryptFile(file.toPath(), folder, job.to, job.signer, job.choice, job.password)
                            : ui.messages.signFile(file.toPath(), folder, job.signer, job.choice, job.password);
                    report.append("Created ").append(result).append('\n');
                    finished.add(file);
                } catch (org.pgpapp.core.PgpAppException e) {
                    report.append("FAILED ").append(file).append(": ").append(e.getMessage()).append('\n');
                }
            }
            return Map.entry(report.toString(), finished);
        }), result -> {
            files.getItems().removeAll(result.getValue());
            if (files.getItems().isEmpty()) {
                ui.info("Done", result.getKey());
            } else {
                ui.error(result.getKey());
            }
        });
    }
}
