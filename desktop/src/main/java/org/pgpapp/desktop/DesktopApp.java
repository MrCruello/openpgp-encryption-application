package org.pgpapp.desktop;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;

import org.pgpapp.core.Keyring;
import org.pgpapp.core.PgpAppException;

public class DesktopApp extends Application {
    @Override
    public void start(Stage stage) {
        Keyring keyring;
        try {
            keyring = new Keyring(dataFolder().resolve("keys"));
        } catch (PgpAppException e) {
            new Alert(Alert.AlertType.ERROR, e.getMessage()).showAndWait();
            stage.close();
            return;
        }
        Ui ui = new Ui(stage, keyring);
        TabPane tabs = new TabPane(
                tab("Keys", "keysTab", new KeysView(ui)),
                tab("Encrypt / Sign", "encryptTab", new EncryptView(ui)),
                tab("Decrypt / Verify", "decryptTab", new DecryptView(ui)));
        tabs.setId("tabs");

        Scene scene = new Scene(new StackPane(tabs, ui.busyOverlay()), 980, 700);
        scene.getStylesheets().add(DesktopApp.class.getResource("app.css").toExternalForm());
        stage.setTitle("PGP App");
        stage.setMinWidth(760);
        stage.setMinHeight(560);
        stage.setScene(scene);
        stage.show();

        List<String> unreadable = keyring.unreadableFiles();
        if (!unreadable.isEmpty()) {
            ui.error("These key files could not be read and were left untouched:\n" + String.join("\n", unreadable));
        }
    }

    private static Tab tab(String title, String id, javafx.scene.Node content) {
        Tab tab = new Tab(title, content);
        tab.setId(id);
        tab.setClosable(false);
        return tab;
    }

    /** %APPDATA%\PgpApp on Windows, ~/.pgp-app elsewhere. The portable version sets a folder of its own. */
    static Path dataFolder() {
        String override = System.getProperty("pgpapp.home");
        if (override != null) {
            return Paths.get(override).toAbsolutePath().normalize();
        }
        String appData = System.getenv("APPDATA");
        if (appData != null && System.getProperty("os.name").startsWith("Windows")) {
            return Paths.get(appData, "PgpApp");
        }
        return Paths.get(System.getProperty("user.home"), ".pgp-app");
    }
}
