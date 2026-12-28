package org.pgpapp.desktop;

import javafx.application.Application;

/** Start class. It must not extend Application, or Java refuses to start JavaFX from the class path. */
public final class Launcher {
    private Launcher() {
    }

    public static void main(String[] args) {
        Application.launch(DesktopApp.class, args);
    }
}
