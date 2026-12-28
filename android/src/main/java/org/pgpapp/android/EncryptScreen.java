package org.pgpapp.android;

import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.Spinner;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.MessageService;
import org.pgpapp.core.SignatureChoice;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Encrypts and signs text or files for any number of recipients. */
public class EncryptScreen extends Screen {
    private final Set<String> ticked = new HashSet<>();
    private final Runnable refresh = this::keysChanged;
    private boolean encryptFiles;
    private final ActivityResultLauncher<String[]> pickFiles = registerForActivityResult(
            new ActivityResultContracts.OpenMultipleDocuments(), this::processFiles);

    private Spinner myKey;
    private Spinner signatureType;
    private CheckBox sign;
    private CheckBox includeMe;
    private TextView recipients;
    private TextView quantum;
    private EditText text;
    private TextView result;
    private View resultActions;

    public EncryptScreen() {
        super();
    }

    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, ViewGroup parent, Bundle state) {
        View view = inflater.inflate(R.layout.screen_encrypt, parent, false);
        myKey = view.findViewById(R.id.my_key);
        signatureType = view.findViewById(R.id.signature_type);
        sign = view.findViewById(R.id.sign);
        includeMe = view.findViewById(R.id.include_me);
        recipients = view.findViewById(R.id.recipients);
        quantum = view.findViewById(R.id.quantum);
        text = view.findViewById(R.id.plain_text);
        result = view.findViewById(R.id.cipher_text);
        resultActions = view.findViewById(R.id.result_actions);

        signatureType.setAdapter(new ArrayAdapter<>(requireContext(),
                android.R.layout.simple_spinner_dropdown_item, SignatureChoice.values()));
        myKey.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> spinner, View item, int position, long id) {
                updateOptions();
            }

            @Override
            public void onNothingSelected(AdapterView<?> spinner) {
                updateOptions();
            }
        });
        includeMe.setOnCheckedChangeListener((box, on) -> updateOptions());
        view.findViewById(R.id.choose_recipients).setOnClickListener(v -> chooseRecipients());
        view.findViewById(R.id.encrypt_text).setOnClickListener(v -> processText(true));
        view.findViewById(R.id.sign_text).setOnClickListener(v -> processText(false));
        view.findViewById(R.id.encrypt_files).setOnClickListener(v -> chooseFiles(true));
        view.findViewById(R.id.sign_files).setOnClickListener(v -> chooseFiles(false));
        view.findViewById(R.id.copy_cipher).setOnClickListener(v -> copy(result.getText().toString(), false));
        view.findViewById(R.id.share_cipher).setOnClickListener(v -> share(result.getText().toString()));
        return view;
    }

    @Override
    public void onViewCreated(@NonNull View view, Bundle state) {
        app().onKeysChanged(refresh);
        keysChanged();
    }

    @Override
    public void onDestroyView() {
        app().removeKeysListener(refresh);
        super.onDestroyView();
    }

    // ---- State ----

    private void keysChanged() {
        KeyEntry before = ownKey();
        List<KeyEntry> own = new ArrayList<>();
        int selected = 0;
        for (KeyEntry key : app().keys()) {
            if (key.hasPrivateKey()) {
                if (before != null && key.fingerprint().equals(before.fingerprint())) {
                    selected = own.size();
                }
                own.add(key);
            }
        }
        myKey.setAdapter(new ArrayAdapter<>(requireContext(), android.R.layout.simple_spinner_dropdown_item, own));
        if (!own.isEmpty()) {
            myKey.setSelection(selected);
        }
        updateOptions();
    }

    private KeyEntry ownKey() {
        return (KeyEntry) myKey.getSelectedItem();
    }

    private void updateOptions() {
        KeyEntry own = ownKey();
        int visible = own == null ? View.GONE : View.VISIBLE;
        for (View option : new View[] {myKey, sign, includeMe}) {
            option.setVisibility(visible);
        }
        boolean choice = own != null && own.hasSlhDsa();
        signatureType.setVisibility(choice ? View.VISIBLE : View.GONE);

        List<KeyEntry> chosen = chosenRecipients();
        StringBuilder names = new StringBuilder();
        for (KeyEntry key : chosen) {
            names.append(names.length() == 0 ? "" : "\n").append(key.userId());
        }
        recipients.setText(chosen.isEmpty() ? getString(R.string.no_recipients) : names);
        if (chosen.isEmpty()) {
            quantum.setVisibility(View.GONE);
        } else if (MessageService.isQuantumSafe(chosen)) {
            showStatus(quantum, getString(R.string.quantum_safe), R.color.good);
        } else {
            showStatus(quantum, getString(R.string.not_quantum_safe), R.color.caution);
        }
    }

    private List<KeyEntry> chosenRecipients() {
        KeyEntry own = ownKey();
        List<KeyEntry> chosen = new ArrayList<>();
        for (KeyEntry key : app().keys()) {
            boolean me = own != null && includeMe.isChecked() && key.fingerprint().equals(own.fingerprint());
            if (key.canEncrypt() && (me || ticked.contains(key.fingerprint()))) {
                chosen.add(key);
            }
        }
        return chosen;
    }

    private void chooseRecipients() {
        List<KeyEntry> usable = new ArrayList<>();
        for (KeyEntry key : app().keys()) {
            if (key.canEncrypt()) {
                usable.add(key);
            }
        }
        if (usable.isEmpty()) {
            inform(R.string.recipients, getString(R.string.import_first));
            return;
        }
        String[] names = new String[usable.size()];
        boolean[] on = new boolean[usable.size()];
        for (int i = 0; i < names.length; i++) {
            KeyEntry key = usable.get(i);
            names[i] = key.isQuantumSafe() ? key.userId() : getString(R.string.classic_recipient, key.userId());
            on[i] = ticked.contains(key.fingerprint());
        }
        new MaterialAlertDialogBuilder(requireContext()).setTitle(R.string.recipients)
                .setMultiChoiceItems(names, on, (dialog, i, checked) -> {
                    if (checked) {
                        ticked.add(usable.get(i).fingerprint());
                    } else {
                        ticked.remove(usable.get(i).fingerprint());
                    }
                    updateOptions();
                })
                .setPositiveButton(android.R.string.ok, null).show();
    }

    // ---- Work ----

    private interface Job {
        void start(List<KeyEntry> to, KeyEntry signer, SignatureChoice choice, char[] password);
    }

    /** Checks the choices, asks for the password if the result is to be signed, and starts the job. */
    private void prepare(boolean encrypt, Job job) {
        KeyEntry own = ownKey();
        List<KeyEntry> to = encrypt ? chosenRecipients() : Collections.emptyList();
        if (encrypt && to.isEmpty()) {
            inform(R.string.recipients, getString(R.string.no_recipients));
            return;
        }
        if (!encrypt && own == null) {
            inform(R.string.sign_only, getString(R.string.need_own_key));
            return;
        }
        SignatureChoice choice = own != null && own.hasSlhDsa()
                ? (SignatureChoice) signatureType.getSelectedItem() : SignatureChoice.DEFAULT;
        if (own == null || (encrypt && !sign.isChecked())) {
            job.start(to, null, choice, null);
        } else {
            askPassword(getString(R.string.password_to_sign, own.userId()),
                    password -> job.start(to, own, choice, password));
        }
    }

    private void processText(boolean encrypt) {
        String plain = text.getText().toString();
        prepare(encrypt, (to, signer, choice, password) -> {
            App app = app();
            run(encrypt ? R.string.encrypting : R.string.signing, withPassword(password, () ->
                    app.messages.encryptText(plain, to, signer, choice, password)), message -> {
                        result.setText(message);
                        result.setVisibility(View.VISIBLE);
                        resultActions.setVisibility(View.VISIBLE);
                    });
        });
    }

    private void chooseFiles(boolean encrypt) {
        encryptFiles = encrypt;
        pickFiles.launch(new String[] {"*/*"});
    }

    private void processFiles(List<Uri> files) {
        if (files.isEmpty()) {
            return;
        }
        boolean encrypt = encryptFiles;
        prepare(encrypt, (to, signer, choice, password) -> {
            App app = app();
            run(encrypt ? R.string.encrypting : R.string.signing, withPassword(password, () -> {
                List<File> results = new ArrayList<>();
                try {
                    for (Uri file : files) {
                        String name = name(app, file);
                        File output = workFile(app, name + (encrypt ? ".pgp" : ".sig"));
                        results.add(output);
                        try (InputStream in = open(file); OutputStream out = new FileOutputStream(output)) {
                            if (encrypt) {
                                app.messages.encrypt(in, out, name, to, signer, choice, password, false);
                            } else {
                                app.messages.signDetached(in, out, signer, choice, password);
                            }
                        }
                    }
                    return results;
                } catch (Exception | OutOfMemoryError e) {
                    for (File output : results) {
                        App.deleteRecursively(output.getParentFile());
                    }
                    throw e;
                }
            }), this::save);
        });
    }
}
