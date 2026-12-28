package org.pgpapp.android;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.PersistableBundle;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.StringRes;
import androidx.appcompat.app.AlertDialog;
import androidx.documentfile.provider.DocumentFile;
import androidx.fragment.app.Fragment;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import org.pgpapp.core.FileNames;
import org.pgpapp.core.KeyService;
import org.pgpapp.core.SignatureReport;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

/** What the three screens share: background work, dialogs, the clipboard and saving files. */
public abstract class Screen extends Fragment {
    private static final String ANY_FILE = "application/octet-stream";

    private List<File> unsaved = Collections.emptyList();

    private final ActivityResultLauncher<String> saveOne = registerForActivityResult(
            new ActivityResultContracts.CreateDocument(ANY_FILE), this::saveTo);
    private final ActivityResultLauncher<Uri> saveMany = registerForActivityResult(
            new ActivityResultContracts.OpenDocumentTree(), this::saveInFolder);

    App app() {
        return (App) requireActivity().getApplication();
    }

    /** Runs slow work in the background while a dialog blocks the screen. */
    <T> void run(@StringRes int message, Callable<T> work, Consumer<T> done) {
        App app = app();
        AlertDialog busy = new MaterialAlertDialogBuilder(requireContext()).setMessage(message)
                .setView(R.layout.dialog_busy).setCancelable(false).show();
        app.run(work, result -> {
            if (isAdded()) {
                busy.dismiss();
                done.accept(result);
            }
        }, error -> {
            if (isAdded()) {
                busy.dismiss();
                inform(R.string.problem, app.explain(error));
            }
        });
    }

    void inform(@StringRes int title, String message) {
        new MaterialAlertDialogBuilder(requireContext()).setTitle(title).setMessage(message)
                .setPositiveButton(android.R.string.ok, null).show();
    }

    /** Asks for a password. The receiver must clear the array after use. */
    void askPassword(String prompt, Consumer<char[]> then) {
        View content = getLayoutInflater().inflate(R.layout.dialog_password, null);
        EditText field = content.findViewById(R.id.password);
        AlertDialog dialog = new MaterialAlertDialogBuilder(requireContext()).setTitle(R.string.password)
                .setMessage(prompt).setView(content)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok, (d, which) -> then.accept(take(field)))
                .show();
        enableWhen(dialog, () -> field.length() > 0, field);
    }

    /** Keeps the dialog's main button off until the input is complete. */
    static void enableWhen(AlertDialog dialog, Callable<Boolean> complete, EditText... fields) {
        Runnable update = () -> {
            try {
                dialog.getButton(DialogInterface.BUTTON_POSITIVE).setEnabled(complete.call());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        for (EditText field : fields) {
            field.addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s, int start, int count, int after) {
                }

                @Override
                public void onTextChanged(CharSequence s, int start, int before, int count) {
                }

                @Override
                public void afterTextChanged(Editable s) {
                    update.run();
                }
            });
        }
        update.run();
    }

    /** Takes a password out of a field without creating a String, which could not be erased. */
    static char[] take(EditText field) {
        Editable text = field.getText();
        char[] password = new char[text.length()];
        text.getChars(0, text.length(), password, 0);
        text.clear();
        return password;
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

    // ---- Text ----

    void copy(String text, boolean secret) {
        ClipData clip = ClipData.newPlainText(getString(R.string.app_name), text);
        if (secret && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
        }
        try {
            clipboard().setPrimaryClip(clip);
        } catch (RuntimeException e) {
            inform(R.string.problem, getString(R.string.too_long));
        }
    }

    String paste() {
        ClipData clip = clipboard().getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) {
            return "";
        }
        return String.valueOf(clip.getItemAt(0).coerceToText(requireContext()));
    }

    private ClipboardManager clipboard() {
        return (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
    }

    void share(String text) {
        Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text);
        try {
            startActivity(Intent.createChooser(send, null));
        } catch (RuntimeException e) {
            inform(R.string.problem, getString(R.string.too_long));
        }
    }

    static int color(List<SignatureReport> signatures, boolean encrypted) {
        boolean allValid = !signatures.isEmpty() && encrypted;
        for (SignatureReport signature : signatures) {
            if (signature.status() == SignatureReport.Status.INVALID) {
                return R.color.bad;
            }
            allValid &= signature.status() == SignatureReport.Status.VALID;
        }
        return allValid ? R.color.good : R.color.caution;
    }

    void showStatus(TextView view, String text, int color) {
        view.setText(text);
        view.setBackgroundColor(requireContext().getColor(color));
        view.setVisibility(View.VISIBLE);
    }

    // ---- Files ----

    InputStream open(Uri uri) throws IOException {
        InputStream in = app().getContentResolver().openInputStream(uri);
        if (in == null) {
            throw new IOException("Cannot open the file");
        }
        return in;
    }

    static String name(Context context, Uri uri) {
        try (Cursor cursor = context.getContentResolver().query(uri,
                new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                return FileNames.safe(cursor.getString(0), "file");
            }
        } catch (RuntimeException e) {
            // Some file providers do not know names; fall through to the default
        }
        return FileNames.safe(uri.getLastPathSegment(), "file");
    }

    /** Lets the user choose where to save files from the work folder, and removes them from there afterwards. */
    void save(List<File> files) {
        unsaved = files;
        if (files.size() == 1) {
            saveOne.launch(files.get(0).getName());
        } else {
            saveMany.launch(null);
        }
    }

    private void saveTo(Uri target) {
        saveWith(target, file -> target);
    }

    private void saveInFolder(Uri folder) {
        Context context = app();
        saveWith(folder, file -> {
            DocumentFile parent = DocumentFile.fromTreeUri(context, folder);
            DocumentFile created = parent == null ? null : parent.createFile(ANY_FILE, file.getName());
            if (created == null) {
                throw new IOException("Cannot create " + file.getName());
            }
            return created.getUri();
        });
    }

    private interface Target {
        Uri of(File file) throws IOException;
    }

    private void saveWith(Uri chosen, Target target) {
        List<File> files = unsaved;
        unsaved = Collections.emptyList();
        Context context = app();
        run(R.string.saving, () -> {
            try {
                if (chosen != null) {
                    for (File file : files) {
                        write(context, file, target.of(file));
                    }
                }
                return chosen != null;
            } finally {
                for (File file : files) {
                    App.deleteRecursively(file.getParentFile());
                }
            }
        }, saved -> inform(saved ? R.string.saved : R.string.not_saved,
                getString(saved ? R.string.files_saved : R.string.files_discarded, files.size())));
    }

    private static void write(Context context, File file, Uri target) throws IOException {
        try (InputStream in = new FileInputStream(file);
                OutputStream out = context.getContentResolver().openOutputStream(target, "wt")) {
            if (out == null) {
                throw new IOException("Cannot write the file");
            }
            byte[] buffer = new byte[1 << 16];
            for (int n; (n = in.read(buffer)) >= 0;) {
                out.write(buffer, 0, n);
            }
        }
    }

    /** A new file in its own private folder, so that equal names do not collide. */
    static File workFile(App app, String name) throws IOException {
        File folder = File.createTempFile("out", "", app.workFolder());
        if (!folder.delete() || !folder.mkdir()) {
            throw new IOException("Cannot create a temporary folder");
        }
        return new File(folder, name);
    }
}
