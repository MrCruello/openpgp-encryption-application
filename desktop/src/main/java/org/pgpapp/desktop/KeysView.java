package org.pgpapp.desktop;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;

import javafx.beans.binding.Bindings;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import org.pgpapp.core.FileNames;
import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.KeyProfile;
import org.pgpapp.core.KeyService;

/** Creates, imports, exports and deletes keys. */
final class KeysView extends BorderPane {
    private final Ui ui;
    private final ListView<KeyEntry> list = new ListView<>();
    private final TextArea details = Ui.textArea("keyDetails", "Select a key to see its details.", false);

    KeysView(Ui ui) {
        this.ui = ui;
        list.setId("keyList");
        list.setItems(ui.keys);
        list.setPlaceholder(new Label("No keys yet. Create your own key, or import a public key someone gave you."));
        list.setCellFactory(view -> new KeyCell());
        list.getSelectionModel().selectedItemProperty().addListener((o, old, key) -> showDetails(key));
        details.setPrefRowCount(6);
        details.setMaxHeight(150);

        HBox top = new HBox(8,
                Ui.button("Create key…", "createKey", this::create),
                Ui.button("Import file…", "importFile", this::importFile),
                Ui.button("Paste key…", "pasteKey", this::pasteKey));
        top.getChildren().get(0).getStyleClass().add("primary");

        Button copy = Ui.button("Copy public key", "copyPublic", () -> withKey(key ->
                ui.run("Exporting…", () -> ui.keyService.exportPublic(key), text -> {
                    Ui.copy(text);
                    ui.info("Copied", "The public key is on the clipboard. You can send it to anyone.");
                })));
        Button savePublic = Ui.button("Save public key…", "savePublic", () -> withKey(key -> save(key, false)));
        Button savePrivate = Ui.button("Back up private key…", "savePrivate", () -> withKey(key -> save(key, true)));
        Button password = Ui.button("Change password…", "changePassword", () -> withKey(this::changePassword));
        Button delete = Ui.button("Delete…", "deleteKey", () -> withKey(this::delete));
        for (Button button : List.of(copy, savePublic, delete)) {
            button.disableProperty().bind(list.getSelectionModel().selectedItemProperty().isNull());
        }
        for (Button button : List.of(savePrivate, password)) {
            button.disableProperty().bind(Bindings.createBooleanBinding(() -> {
                KeyEntry key = list.getSelectionModel().getSelectedItem();
                return key == null || !key.hasPrivateKey();
            }, list.getSelectionModel().selectedItemProperty()));
        }

        setTop(Ui.column(0, top));
        setCenter(Ui.column(10, list, details, new HBox(8, copy, savePublic, savePrivate, password, delete)));
        VBox.setVgrow(list, javafx.scene.layout.Priority.ALWAYS);
    }

    private interface KeyAction {
        void on(KeyEntry key);
    }

    private void withKey(KeyAction action) {
        KeyEntry key = list.getSelectionModel().getSelectedItem();
        if (key != null) {
            action.on(key);
        }
    }

    private void showDetails(KeyEntry key) {
        details.setText(key == null ? "" : key.userId()
                + "\n" + (key.hasPrivateKey() ? "Your key (private and public)" : "Public key of someone else")
                + "\n" + key.algorithms()
                + "\nCreated " + DateFormat.getDateInstance().format(key.created())
                + "\nFingerprint " + key.prettyFingerprint()
                + (key.hasPrivateKey() ? "" : "\nCompare the fingerprint with the owner, for example by phone, "
                        + "before you trust this key."));
    }

    // ---- Create ----

    private void create() {
        ComboBox<KeyProfile> profile = new ComboBox<>();
        profile.setId("newProfile");
        profile.getItems().addAll(KeyProfile.values());
        profile.setValue(KeyProfile.V6_STANDARD);
        profile.setMaxWidth(Double.MAX_VALUE);
        Label note = new Label();
        note.textProperty().bind(Bindings.createStringBinding(() -> profile.getValue().note(), profile.valueProperty()));
        TextField name = new TextField();
        name.setId("newName");
        TextField email = new TextField();
        email.setId("newEmail");
        PasswordField first = new PasswordField();
        first.setId("newPassword");
        PasswordField second = new PasswordField();
        second.setId("newPassword2");
        Label warning = passwordHint();

        GridPane form = new GridPane();
        form.setHgap(10);
        form.setVgap(10);
        addRow(form, 0, "Key type", profile);
        form.add(note, 1, 1);
        addRow(form, 2, "Name", name);
        addRow(form, 3, "Email", email);
        addRow(form, 4, "Password", first);
        addRow(form, 5, "Repeat password", second);
        form.add(warning, 1, 6);

        Dialog<ButtonType> dialog = ui.dialog("Create key", form, "Create");
        dialog.getDialogPane().lookupButton(dialog.getDialogPane().getButtonTypes().get(0)).disableProperty()
                .bind(name.textProperty().isEmpty().or(email.textProperty().isEmpty())
                        .or(first.textProperty().isEmpty())
                        .or(first.textProperty().isNotEqualTo(second.textProperty())));
        dialog.setOnShown(e -> name.requestFocus());
        ButtonType answer = dialog.showAndWait().orElse(ButtonType.CANCEL);
        if (answer == ButtonType.CANCEL) {
            return;
        }
        char[] password = first.getText().toCharArray();
        KeyProfile chosen = profile.getValue();
        String newName = name.getText();
        String newEmail = email.getText();
        ui.run("Creating key…", withPassword(password,
                () -> ui.keyring.add(ui.keyService.generate(chosen, newName, newEmail, password))), this::select);
    }

    private static Label passwordHint() {
        Label hint = new Label("Use several random words. There is no way to recover a lost password.");
        hint.setWrapText(true);
        hint.setMaxWidth(420);
        return hint;
    }

    private static void addRow(GridPane form, int row, String text, javafx.scene.Node field) {
        Label label = new Label(text);
        label.setLabelFor(field);
        label.setMinWidth(USE_PREF_SIZE);
        form.add(label, 0, row);
        form.add(field, 1, row);
        GridPane.setHgrow(field, javafx.scene.layout.Priority.ALWAYS);
    }

    static <T> Callable<T> withPassword(char[] password, Callable<T> work) {
        return () -> {
            try {
                return work.call();
            } finally {
                KeyService.clear(password);
            }
        };
    }

    private void select(KeyEntry key) {
        ui.refreshKeys();
        for (KeyEntry entry : ui.keys) {
            if (entry.fingerprint().equals(key.fingerprint())) {
                list.getSelectionModel().select(entry);
                list.scrollTo(entry);
                showDetails(entry);
            }
        }
    }

    // ---- Import and export ----

    private void importFile() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Import keys");
        List<File> files = chooser.showOpenMultipleDialog(ui.stage);
        if (files == null) {
            return;
        }
        ui.run("Importing…", () -> {
            List<KeyEntry> added = new ArrayList<>();
            for (File file : files) {
                try (InputStream in = Files.newInputStream(file.toPath())) {
                    added.addAll(ui.keyring.importKeys(in));
                }
            }
            return added;
        }, this::imported);
    }

    private void pasteKey() {
        TextArea text = Ui.textArea("keyText", "-----BEGIN PGP PUBLIC KEY BLOCK-----", true);
        text.setPrefSize(620, 320);
        Dialog<ButtonType> dialog = ui.dialog("Paste key", text, "Import");
        dialog.setResizable(true);
        if (dialog.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.CANCEL) {
            String armored = text.getText();
            ui.run("Importing…", () -> ui.keyring.importKeys(armored), this::imported);
        }
    }

    private void imported(List<KeyEntry> added) {
        select(added.get(added.size() - 1));
        StringBuilder names = new StringBuilder();
        for (KeyEntry key : added) {
            names.append(key.userId()).append('\n').append(key.prettyFingerprint()).append("\n\n");
        }
        ui.info("Imported", names + "Compare the fingerprint with the owner before you trust a key.");
    }

    private void save(KeyEntry key, boolean privateKey) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(privateKey ? "Back up private key" : "Save public key");
        chooser.setInitialFileName(FileNames.safe(key.userId().replaceAll("[<>]", ""), "key")
                + (privateKey ? "-PRIVATE.asc" : "-public.asc"));
        File file = chooser.showSaveDialog(ui.stage);
        if (file == null) {
            return;
        }
        ui.run("Saving…", () -> {
            String text = privateKey ? ui.keyService.exportPrivate(key) : ui.keyService.exportPublic(key);
            try {
                Files.write(file.toPath(), text.getBytes(StandardCharsets.UTF_8));
            } catch (IOException e) {
                throw new org.pgpapp.core.PgpAppException(org.pgpapp.core.PgpAppException.Kind.STORAGE,
                        "The file could not be saved.", e);
            }
            return file;
        }, saved -> ui.info("Saved", privateKey
                ? "The private key was saved, still protected by its password. Keep this file to yourself."
                : "The public key was saved. You can give this file to anyone."));
    }

    // ---- Change and delete ----

    private void changePassword(KeyEntry key) {
        PasswordField old = new PasswordField();
        old.setId("oldPassword");
        PasswordField first = new PasswordField();
        first.setId("newPassword");
        PasswordField second = new PasswordField();
        second.setId("newPassword2");
        GridPane form = new GridPane();
        form.setHgap(10);
        form.setVgap(10);
        addRow(form, 0, "Current password", old);
        addRow(form, 1, "New password", first);
        addRow(form, 2, "Repeat new password", second);
        form.add(passwordHint(), 1, 3);
        Dialog<ButtonType> dialog = ui.dialog("Change password", form, "Change");
        dialog.getDialogPane().lookupButton(dialog.getDialogPane().getButtonTypes().get(0)).disableProperty()
                .bind(old.textProperty().isEmpty().or(first.textProperty().isEmpty())
                        .or(first.textProperty().isNotEqualTo(second.textProperty())));
        if (dialog.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.CANCEL) {
            return;
        }
        char[] before = old.getText().toCharArray();
        char[] after = first.getText().toCharArray();
        ui.run("Changing password…", withPassword(before, withPassword(after,
                () -> ui.keyring.add(ui.keyService.changePassword(key, before, after)))), changed -> {
                    select(changed);
                    ui.info("Password changed", "Backups you made earlier still use the old password.");
                });
    }

    private void delete(KeyEntry key) {
        String message = key.hasPrivateKey()
                ? "This deletes your PRIVATE key. Without a backup you can never again read anything encrypted for it."
                : "This removes the public key from your list.";
        if (ui.confirm("Delete the key of " + key.userId() + "?", message, "Delete")) {
            ui.run("Deleting…", () -> {
                ui.keyring.remove(key);
                return key;
            }, removed -> ui.refreshKeys());
        }
    }

    private static final class KeyCell extends ListCell<KeyEntry> {
        @Override
        protected void updateItem(KeyEntry key, boolean empty) {
            super.updateItem(key, empty);
            if (empty || key == null) {
                setGraphic(null);
                return;
            }
            Label name = new Label(key.userId());
            name.getStyleClass().add("key-name");
            Label owner = new Label(key.hasPrivateKey() ? "Your key" : "Contact");
            owner.getStyleClass().addAll("badge", key.hasPrivateKey() ? "mine" : "contact");
            Label algorithms = new Label(key.algorithms());
            algorithms.getStyleClass().add("muted");
            setGraphic(new VBox(3, new HBox(8, name, owner), algorithms));
        }
    }
}
