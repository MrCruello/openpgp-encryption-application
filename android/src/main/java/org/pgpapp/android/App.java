package org.pgpapp.android;

import android.app.Application;
import android.os.Handler;
import android.os.Looper;

import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.KeyService;
import org.pgpapp.core.Keyring;
import org.pgpapp.core.MessageService;
import org.pgpapp.core.PgpAppException;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/** Holds the keys and does all slow work on one background thread. */
public class App extends Application {
    final KeyService keyService = new KeyService();
    final MessageService messages = new MessageService();

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final List<Runnable> keyListeners = new ArrayList<>();
    private Keyring keyring;
    private List<KeyEntry> keys = Collections.emptyList();

    /** Loads the keys if necessary, then calls back on the main thread. */
    void load(Consumer<Keyring> ready, Consumer<Throwable> failed) {
        run(() -> {
            if (keyring == null) {
                deleteRecursively(workFolder());
                keyring = new Keyring(new File(getFilesDir(), "keys").toPath());
            }
            return keyring;
        }, loaded -> refreshKeys(() -> ready.accept(loaded)), failed);
    }

    Keyring keyring() {
        return keyring;
    }

    /** The current keys, own ones first. Main thread only. */
    List<KeyEntry> keys() {
        return keys;
    }

    void onKeysChanged(Runnable listener) {
        keyListeners.add(listener);
    }

    void removeKeysListener(Runnable listener) {
        keyListeners.remove(listener);
    }

    /** Reads the key list in the background, because checking keys for the first time takes a moment. */
    void refreshKeys(Runnable done) {
        run(() -> {
            List<KeyEntry> list = keyring.list();
            for (KeyEntry key : list) {
                key.canEncrypt();
                key.hasSlhDsa();
            }
            return list;
        }, list -> {
            keys = list;
            for (Runnable listener : new ArrayList<>(keyListeners)) {
                listener.run();
            }
            done.run();
        }, error -> done.run());
    }

    <T> void run(Callable<T> work, Consumer<T> done, Consumer<Throwable> failed) {
        worker.execute(() -> {
            try {
                T result = work.call();
                main.post(() -> done.accept(result));
            } catch (Throwable e) {
                main.post(() -> failed.accept(e));
            }
        });
    }

    String explain(Throwable e) {
        if (e instanceof PgpAppException) {
            return e.getMessage();
        }
        if (e instanceof OutOfMemoryError) {
            return getString(R.string.out_of_memory);
        }
        return getString(R.string.unexpected, String.valueOf(e));
    }

    /** Private folder for results that are waiting to be saved. Emptied at every start. */
    File workFolder() {
        File folder = new File(getCacheDir(), "work");
        folder.mkdirs();
        return folder;
    }

    static void deleteRecursively(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteRecursively(child);
            }
        }
        file.delete();
    }
}
