package org.pgpapp.desktop;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextInputControl;
import javafx.scene.image.WritableImage;
import javafx.stage.Stage;
import javafx.stage.Window;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.KeyProfile;

/** Uses the real window like a person would: create keys, encrypt, decrypt, sign, verify. */
class DesktopAppTest {
    private static final String PASSWORD = "four random words here";
    private static final String TEXT = "Grüße! Meeting at 10.";
    private Stage stage;

    @Test
    void completeWalkThrough(@TempDir Path dir) throws Exception {
        System.setProperty("pgpapp.home", dir.resolve("home").toString());
        Platform.startup(() -> { });
        Platform.setImplicitExit(false);
        fx(() -> {
            stage = new Stage();
            new DesktopApp().start(stage);
            return null;
        });

        createKey(KeyProfile.V6_HIGH, "Alice Martin", "alice@example.com", true);
        createKey(KeyProfile.V6_STANDARD, "Bob Dupont", "bob@example.com", false);
        createKey(KeyProfile.V4_CLASSIC, "Carol Smith", "carol@example.com", false);
        screenshot("1-keys");

        // Encrypt for Bob and Carol, signed by Alice, who is preselected as "my key"
        openTab(1);
        fx(() -> {
            assertEquals("Alice Martin <alice@example.com>",
                    ((ComboBox<?>) find("#myKey")).getValue().toString());
            assertTrue(find("#signatureType").isVisible());
            type("#plainText", TEXT);
            return null;
        });
        assertTrue(label("#quantumWarning").startsWith("Quantum-safe"));
        tick("Bob");
        tick("Carol");
        assertTrue(label("#quantumWarning").startsWith("Not quantum-safe"));
        clickAndEnterPassword("#encryptText", PASSWORD);
        await(() -> !text("#cipherText").isEmpty());
        screenshot("2-encrypt");
        String cipher = text("#cipherText");
        assertTrue(cipher.startsWith("-----BEGIN PGP MESSAGE-----"));

        openTab(2);
        fx(() -> {
            type("#cipherInput", cipher);
            return null;
        });
        clickAndEnterPassword("#decryptText", "wrong");
        assertTrue(closeAlert().contains("Wrong password"));
        assertEquals("", text("#decryptedText"));
        clickAndEnterPassword("#decryptText", PASSWORD);
        await(() -> !text("#decryptedText").isEmpty());
        assertEquals(TEXT, text("#decryptedText"));
        assertTrue(label("#decryptStatus").contains("Valid signature by Alice Martin"));
        screenshot("3-decrypt");

        filesRoundTrip(dir);
        deleteKey();
        fx(() -> {
            stage.close();
            return null;
        });
    }

    private void filesRoundTrip(Path dir) throws Exception {
        byte[] content = "file content".getBytes();
        Path file = Files.write(dir.resolve("report.pdf"), content);
        for (String button : new String[] {"#encryptFiles", "#signFiles"}) {
            openTab(1);
            fx(() -> {
                ((TabPane) find("#encryptContent")).getSelectionModel().select(1);
                stage.getScene().getRoot().applyCss();
                stage.getScene().getRoot().layout();
                @SuppressWarnings("unchecked")
                ListView<File> files = (ListView<File>) find("#files");
                files.getItems().add(file.toFile());
                return null;
            });
            clickAndEnterPassword(button, PASSWORD);
            assertTrue(closeAlert().contains("Created"));
        }
        openTab(2);
        DecryptView view = fx(() -> (DecryptView) ((TabPane) find("#tabs")).getTabs().get(2).getContent());
        fx(() -> {
            view.open(dir.resolve("report.pdf.sig"));
            return null;
        });
        await(() -> label("#decryptStatus").contains("Valid signature by Alice Martin"));
        Platform.runLater(() -> view.open(dir.resolve("report.pdf.pgp")));
        enterPassword(PASSWORD);
        await(() -> label("#decryptStatus").contains("Saved as"));
        assertArrayEquals(content, Files.readAllBytes(dir.resolve("report (1).pdf")));
    }

    private void deleteKey() throws Exception {
        openTab(0);
        fx(() -> {
            ListView<?> list = (ListView<?>) find("#keyList");
            list.getSelectionModel().select(2);
            return null;
        });
        click("#deleteKey");
        Window dialog = dialog(pane -> true);
        press(dialog, ButtonBar.ButtonData.OK_DONE);
        await(() -> ((ListView<?>) find("#keyList")).getItems().size() == 2);
    }

    // ---- Helpers ----

    private void createKey(KeyProfile profile, String name, String email, boolean picture) throws Exception {
        int before = fx(() -> ((ListView<?>) find("#keyList")).getItems().size());
        click("#createKey");
        Window dialog = dialog(pane -> pane.lookup("#newName") != null);
        fx(() -> {
            DialogPane pane = pane(dialog);
            Button create = (Button) pane.lookupButton(button(pane, ButtonBar.ButtonData.OK_DONE));
            assertTrue(create.isDisabled());
            @SuppressWarnings("unchecked")
            ComboBox<KeyProfile> type = (ComboBox<KeyProfile>) pane.lookup("#newProfile");
            type.setValue(profile);
            ((TextInputControl) pane.lookup("#newName")).setText(name);
            ((TextInputControl) pane.lookup("#newEmail")).setText(email);
            ((TextInputControl) pane.lookup("#newPassword")).setText(PASSWORD);
            ((TextInputControl) pane.lookup("#newPassword2")).setText("typo");
            assertTrue(create.isDisabled());
            ((TextInputControl) pane.lookup("#newPassword2")).setText(PASSWORD);
            assertFalse(create.isDisabled());
            return null;
        });
        if (picture) {
            Thread.sleep(300);
            save("0-create-key", fx(() -> pane(dialog).getScene().snapshot(null)));
        }
        press(dialog, ButtonBar.ButtonData.OK_DONE);
        await(() -> ((ListView<?>) find("#keyList")).getItems().size() == before + 1);
    }

    private void tick(String name) throws Exception {
        fx(() -> {
            for (Node node : stage.getScene().getRoot().lookupAll(".check-box")) {
                CheckBox box = (CheckBox) node;
                Node cell = box.getParent();
                if (cell instanceof javafx.scene.control.ListCell
                        && ((javafx.scene.control.ListCell<?>) cell).getItem() instanceof KeyEntry
                        && ((javafx.scene.control.ListCell<?>) cell).getItem().toString().startsWith(name)) {
                    box.fire();
                    return null;
                }
            }
            throw new AssertionError("No recipient " + name);
        });
    }

    private void clickAndEnterPassword(String button, String password) throws Exception {
        click(button);
        enterPassword(password);
    }

    private void enterPassword(String password) throws Exception {
        Window dialog = dialog(pane -> pane.lookup("#password") != null);
        fx(() -> {
            ((TextInputControl) pane(dialog).lookup("#password")).setText(password);
            return null;
        });
        press(dialog, ButtonBar.ButtonData.OK_DONE);
    }

    private String closeAlert() throws Exception {
        Window dialog = dialog(pane -> pane.getContentText() != null && !pane.getContentText().isEmpty());
        String text = fx(() -> pane(dialog).getContentText());
        press(dialog, ButtonBar.ButtonData.OK_DONE);
        return text;
    }

    private void click(String id) {
        // Not waiting: the click may open a dialog that stays open until the test answers it
        Platform.runLater(() -> ((Button) find(id)).fire());
    }

    private void press(Window dialog, ButtonBar.ButtonData data) {
        Platform.runLater(() -> {
            DialogPane pane = pane(dialog);
            ((Button) pane.lookupButton(button(pane, data))).fire();
        });
    }

    private static ButtonType button(DialogPane pane, ButtonBar.ButtonData data) {
        return pane.getButtonTypes().stream().filter(b -> b.getButtonData() == data).findFirst().orElseThrow();
    }

    private Window dialog(Predicate<DialogPane> wanted) throws Exception {
        Window[] found = new Window[1];
        await(() -> {
            for (Window window : Window.getWindows()) {
                if (window != stage && window.isShowing() && pane(window) != null && wanted.test(pane(window))) {
                    found[0] = window;
                }
            }
            return found[0] != null;
        });
        return found[0];
    }

    private static DialogPane pane(Window window) {
        Node root = window.getScene() == null ? null : window.getScene().getRoot();
        return root instanceof DialogPane ? (DialogPane) root : null;
    }

    private void openTab(int index) throws Exception {
        fx(() -> {
            ((TabPane) find("#tabs")).getSelectionModel().select(index);
            stage.getScene().getRoot().applyCss();
            stage.getScene().getRoot().layout();
            return null;
        });
        Thread.sleep(300);
    }

    private Node find(String id) {
        Node node = stage.getScene().lookup(id);
        assertNotNull(node, id);
        return node;
    }

    private void type(String id, String text) {
        ((TextInputControl) find(id)).setText(text);
    }

    private String text(String id) throws Exception {
        return fx(() -> ((TextInputControl) find(id)).getText());
    }

    private String label(String id) throws Exception {
        return fx(() -> ((Label) find(id)).getText());
    }

    private void screenshot(String name) throws Exception {
        Thread.sleep(400);
        save(name, fx(() -> stage.getScene().snapshot(null)));
    }

    private static void save(String name, WritableImage image) throws Exception {
        int width = (int) image.getWidth();
        int height = (int) image.getHeight();
        BufferedImage copy = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                copy.setRGB(x, y, image.getPixelReader().getArgb(x, y));
            }
        }
        File folder = new File(System.getProperty("pgpapp.screenshots", "build/screenshots"));
        folder.mkdirs();
        javax.imageio.ImageIO.write(copy, "png", new File(folder, name + ".png"));
    }

    private static void await(Callable<Boolean> condition) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (!fx(condition)) {
            assertTrue(System.nanoTime() < end, "Timed out");
            Thread.sleep(50);
        }
    }

    private static <T> T fx(Callable<T> work) throws Exception {
        if (Platform.isFxApplicationThread()) {
            return work.call();
        }
        CompletableFuture<T> result = new CompletableFuture<>();
        Platform.runLater(() -> {
            try {
                result.complete(work.call());
            } catch (Throwable e) {
                result.completeExceptionally(e);
            }
        });
        return result.get(30, TimeUnit.SECONDS);
    }
}
