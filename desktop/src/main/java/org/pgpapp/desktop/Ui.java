package org.pgpapp.desktop;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import org.pgpapp.core.DecryptResult;
import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.KeyService;
import org.pgpapp.core.Keyring;
import org.pgpapp.core.MessageService;
import org.pgpapp.core.PgpAppException;
import org.pgpapp.core.SignatureReport;

/** What the three views share: services, the key list, background work and dialogs. */
final class Ui {
    final Stage stage;
    final Keyring keyring;
    final KeyService keyService = new KeyService();
    final MessageService messages = new MessageService();
    final ObservableList<KeyEntry> keys = FXCollections.observableArrayList();

    private final ExecutorService worker = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "pgp-worker");
        thread.setDaemon(true);
        return thread;
    });
    private final Label busyLabel = new Label();
    private final VBox busy = new VBox(12, new ProgressIndicator(), busyLabel);

    Ui(Stage stage, Keyring keyring) {
        this.stage = stage;
        this.keyring = keyring;
        busy.setId("busy");
        busy.setAlignment(Pos.CENTER);
        busy.getStyleClass().add("busy");
        busy.setVisible(false);
        refreshKeys();
    }

    Node busyOverlay() {
        return busy;
    }

    void refreshKeys() {
        keys.setAll(keyring.list());
    }

    /** Runs slow work outside the window thread while the window shows a progress message. */
    <T> void run(String what, Callable<T> work, Consumer<T> done) {
        busyLabel.setText(what);
        busy.setVisible(true);
        busy.requestFocus();
        worker.submit(() -> {
            try {
                T result = work.call();
                Platform.runLater(() -> {
                    busy.setVisible(false);
                    done.accept(result);
                });
            } catch (Throwable e) {
                Platform.runLater(() -> {
                    busy.setVisible(false);
                    error(explain(e));
                });
            }
        });
    }

    static String explain(Throwable e) {
        if (e instanceof PgpAppException) {
            return e.getMessage();
        }
        if (e instanceof OutOfMemoryError) {
            return "There is not enough memory for this. Large content should be processed as a file, not as text.";
        }
        return "Unexpected problem: " + e;
    }

    void error(String message) {
        show(Alert.AlertType.ERROR, "Something went wrong", message);
    }

    void info(String title, String message) {
        show(Alert.AlertType.INFORMATION, title, message);
    }

    private void show(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type, message);
        alert.initOwner(stage);
        alert.setHeaderText(title);
        alert.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
        alert.show();
    }

    boolean confirm(String title, String message, String action) {
        ButtonType yes = new ButtonType(action, javafx.scene.control.ButtonBar.ButtonData.OK_DONE);
        Alert alert = new Alert(Alert.AlertType.WARNING, message, yes, ButtonType.CANCEL);
        alert.initOwner(stage);
        alert.setHeaderText(title);
        alert.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
        // Pressing Enter by accident must not confirm
        ((Button) alert.getDialogPane().lookupButton(yes)).setDefaultButton(false);
        return alert.showAndWait().orElse(ButtonType.CANCEL) == yes;
    }

    /** Asks for a password; null if cancelled. The caller must clear the array after use. */
    char[] askPassword(String prompt) {
        PasswordField field = new PasswordField();
        field.setId("password");
        Label label = new Label(prompt);
        label.setWrapText(true);
        label.setMaxWidth(420);
        Dialog<char[]> dialog = dialog("Password", new VBox(10, label, field), "OK");
        dialog.getDialogPane().lookupButton(dialog.getDialogPane().getButtonTypes().get(0))
                .disableProperty().bind(field.textProperty().isEmpty());
        dialog.setOnShown(e -> field.requestFocus());
        dialog.setResultConverter(b -> b.getButtonData().isCancelButton() ? null : field.getText().toCharArray());
        Optional<char[]> result = dialog.showAndWait();
        field.clear();
        return result.orElse(null);
    }

    char[] askPassword(List<KeyEntry> possible) {
        StringBuilder names = new StringBuilder("Password for ");
        for (int i = 0; i < possible.size(); i++) {
            names.append(i == 0 ? "" : "\nor for ").append(possible.get(i).userId());
        }
        return askPassword(names.toString());
    }

    <T> Dialog<T> dialog(String title, Node content, String action) {
        Dialog<T> dialog = new Dialog<>();
        dialog.initOwner(stage);
        dialog.setTitle(title);
        dialog.getDialogPane().getButtonTypes().addAll(
                new ButtonType(action, javafx.scene.control.ButtonBar.ButtonData.OK_DONE), ButtonType.CANCEL);
        dialog.getDialogPane().setContent(content);
        dialog.getDialogPane().getStylesheets().addAll(stage.getScene().getStylesheets());
        return dialog;
    }

    static void copy(String text) {
        ClipboardContent content = new ClipboardContent();
        content.putString(text);
        Clipboard.getSystemClipboard().setContent(content);
    }

    static Button button(String text, String id, Runnable action) {
        Button button = new Button(text);
        button.setId(id);
        button.setOnAction(e -> action.run());
        return button;
    }

    static TextArea textArea(String id, String prompt, boolean editable) {
        TextArea area = new TextArea();
        area.setId(id);
        area.setPromptText(prompt);
        area.setEditable(editable);
        area.setWrapText(true);
        VBox.setVgrow(area, Priority.ALWAYS);
        return area;
    }

    static VBox column(double spacing, Node... children) {
        VBox box = new VBox(spacing, children);
        box.setPadding(new Insets(14));
        return box;
    }

    /** Colors a status text. The words alone also say what happened, for people who cannot see the color. */
    static void showStatus(Label label, String text, String style) {
        label.setText(text);
        label.getStyleClass().removeAll("good", "caution", "bad");
        label.getStyleClass().add(style);
    }

    static String style(List<SignatureReport> signatures, boolean encrypted) {
        boolean allValid = !signatures.isEmpty();
        for (SignatureReport signature : signatures) {
            if (signature.status() == SignatureReport.Status.INVALID) {
                return "bad";
            }
            allValid &= signature.status() == SignatureReport.Status.VALID;
        }
        return allValid && encrypted ? "good" : "caution";
    }

    static String style(DecryptResult result) {
        return style(result.signatures(), result.wasEncrypted());
    }
}
