package org.pgpapp.android;

import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;

import org.pgpapp.core.DecryptResult;
import org.pgpapp.core.FileNames;
import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.MessageService;
import org.pgpapp.core.SignatureReport;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

/** Opens encrypted text and files, and checks signatures. */
public class DecryptScreen extends Screen {
    private static final String[] ANY = {"*/*"};

    private Uri signature;
    private final ActivityResultLauncher<String[]> pickEncrypted = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::decryptFile);
    private final ActivityResultLauncher<String[]> pickOriginal = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::verify);
    private final ActivityResultLauncher<String[]> pickSignature = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::signatureChosen);

    private EditText input;
    private TextView status;
    private TextView output;
    private View copy;

    public DecryptScreen() {
        super();
    }

    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, ViewGroup parent, Bundle state) {
        View view = inflater.inflate(R.layout.screen_decrypt, parent, false);
        input = view.findViewById(R.id.cipher_input);
        status = view.findViewById(R.id.decrypt_status);
        output = view.findViewById(R.id.decrypted_text);
        copy = view.findViewById(R.id.copy_plain);
        view.findViewById(R.id.paste_cipher).setOnClickListener(v -> input.setText(paste()));
        view.findViewById(R.id.clear).setOnClickListener(v -> {
            input.getText().clear();
            reset();
        });
        view.findViewById(R.id.decrypt_text).setOnClickListener(v -> decryptText());
        view.findViewById(R.id.decrypt_file).setOnClickListener(v -> pickEncrypted.launch(ANY));
        view.findViewById(R.id.verify_file).setOnClickListener(v -> pickSignature.launch(ANY));
        copy.setOnClickListener(v -> copy(output.getText().toString(), true));
        return view;
    }

    private void reset() {
        output.setText("");
        for (View view : new View[] {status, output, copy}) {
            view.setVisibility(View.GONE);
        }
    }

    /** Finds out whose password is needed, asks for it if necessary, and continues. */
    private void withKeyPassword(Callable<InputStream> source, Consumer<char[]> then) {
        reset();
        App app = app();
        List<KeyEntry> keys = app.keys();
        run(R.string.reading, () -> {
            try (InputStream in = source.call()) {
                return app.messages.keysFor(in, keys);
            }
        }, matching -> {
            if (matching.isEmpty()) {
                then.accept(null);
                return;
            }
            StringBuilder names = new StringBuilder();
            for (KeyEntry key : matching) {
                names.append(names.length() == 0 ? "" : "\n").append(key.userId());
            }
            askPassword(getString(R.string.password_for, names), then);
        });
    }

    private void showResult(DecryptResult result) {
        showStatus(status, result.describe(), color(result.signatures(), result.wasEncrypted()));
    }

    private void decryptText() {
        String message = input.getText().toString();
        App app = app();
        withKeyPassword(() -> MessageService.textInput(message), password -> {
            List<KeyEntry> keys = app.keys();
            run(R.string.decrypting, withPassword(password, () ->
                    app.messages.decryptText(message, keys, password)), opened -> {
                        showResult(opened.result());
                        output.setText(opened.text());
                        output.setVisibility(View.VISIBLE);
                        copy.setVisibility(View.VISIBLE);
                    });
        });
    }

    private static final class Opened {
        final File file;
        final DecryptResult result;

        Opened(File file, DecryptResult result) {
            this.file = file;
            this.result = result;
        }
    }

    private void decryptFile(Uri source) {
        if (source == null) {
            return;
        }
        App app = app();
        withKeyPassword(() -> open(source), password -> {
            List<KeyEntry> keys = app.keys();
            run(R.string.decrypting, withPassword(password, () -> {
                File temp = workFile(app, "decrypting");
                try {
                    DecryptResult result;
                    try (InputStream in = open(source); OutputStream out = new FileOutputStream(temp)) {
                        result = app.messages.decrypt(in, out, keys, password);
                    }
                    // Only now is the content known to be complete and unaltered
                    File named = new File(temp.getParentFile(),
                            FileNames.forDecrypted(result.fileName(), name(app, source)));
                    if (!temp.renameTo(named)) {
                        throw new java.io.IOException("Cannot rename the temporary file");
                    }
                    return new Opened(named, result);
                } catch (Exception | OutOfMemoryError e) {
                    App.deleteRecursively(temp.getParentFile());
                    throw e;
                }
            }), opened -> {
                showResult(opened.result);
                save(Collections.singletonList(opened.file));
            });
        });
    }

    private void signatureChosen(Uri file) {
        if (file != null) {
            signature = file;
            Toast.makeText(getContext(), R.string.choose_original, Toast.LENGTH_LONG).show();
            pickOriginal.launch(ANY);
        }
    }

    private void verify(Uri original) {
        if (original == null || signature == null) {
            return;
        }
        reset();
        App app = app();
        List<KeyEntry> keys = app.keys();
        Uri signatureFile = signature;
        run(R.string.verifying, () -> {
            try (InputStream data = open(original); InputStream sig = open(signatureFile)) {
                return app.messages.verifyDetached(data, sig, keys);
            }
        }, reports -> {
            StringBuilder text = new StringBuilder(getString(R.string.signature_of, name(app, original)));
            for (SignatureReport report : reports) {
                text.append('\n').append(report.describe());
            }
            showStatus(status, text.toString(), color(reports, true));
        });
    }
}
