package org.pgpapp.android;

import android.content.DialogInterface;
import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import org.pgpapp.core.FileNames;
import org.pgpapp.core.KeyEntry;
import org.pgpapp.core.KeyProfile;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Creates, imports, exports and deletes keys. */
public class KeysScreen extends Screen {
    private final Adapter adapter = new Adapter();
    private final Runnable refresh = this::showKeys;
    private final ActivityResultLauncher<String[]> pickKeyFile = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::importFile);

    public KeysScreen() {
        super();
    }

    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, ViewGroup parent, Bundle state) {
        View view = inflater.inflate(R.layout.screen_keys, parent, false);
        RecyclerView list = view.findViewById(R.id.key_list);
        list.setLayoutManager(new LinearLayoutManager(getContext()));
        list.setAdapter(adapter);
        view.findViewById(R.id.create_key).setOnClickListener(v -> create());
        view.findViewById(R.id.import_file).setOnClickListener(v -> pickKeyFile.launch(new String[] {"*/*"}));
        view.findViewById(R.id.paste_key).setOnClickListener(v -> {
            String text = paste();
            run(R.string.importing, () -> app().keyring().importKeys(text), this::imported);
        });
        return view;
    }

    @Override
    public void onViewCreated(@NonNull View view, Bundle state) {
        app().onKeysChanged(refresh);
        showKeys();
    }

    @Override
    public void onDestroyView() {
        app().removeKeysListener(refresh);
        super.onDestroyView();
    }

    private void showKeys() {
        adapter.show(app().keys());
        requireView().findViewById(R.id.no_keys).setVisibility(app().keys().isEmpty() ? View.VISIBLE : View.GONE);
    }

    // ---- Create ----

    private void create() {
        View form = getLayoutInflater().inflate(R.layout.dialog_create_key, null);
        RadioGroup types = form.findViewById(R.id.key_types);
        for (KeyProfile profile : KeyProfile.values()) {
            RadioButton button = new RadioButton(getContext());
            button.setId(View.generateViewId());
            button.setTag(profile);
            button.setText(getString(R.string.key_type, profile.title(), profile.algorithms(), profile.note()));
            button.setPadding(8, 12, 0, 12);
            types.addView(button);
            if (profile == KeyProfile.V6_STANDARD) {
                types.check(button.getId());
            }
        }
        EditText name = form.findViewById(R.id.name);
        EditText email = form.findViewById(R.id.email);
        EditText first = form.findViewById(R.id.password);
        EditText second = form.findViewById(R.id.password_again);
        AlertDialog dialog = new MaterialAlertDialogBuilder(requireContext()).setTitle(R.string.create_key)
                .setView(form)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.create, (d, which) -> {
                    KeyProfile profile = (KeyProfile) types.findViewById(types.getCheckedRadioButtonId()).getTag();
                    String newName = name.getText().toString();
                    String newEmail = email.getText().toString();
                    char[] password = take(first);
                    second.getText().clear();
                    App app = app();
                    run(R.string.creating, withPassword(password, () ->
                            app.keyring().add(app.keyService.generate(profile, newName, newEmail, password))),
                            key -> app.refreshKeys(() -> { }));
                }).show();
        enableWhen(dialog, () -> name.length() > 0 && email.length() > 0 && samePasswords(first, second),
                name, email, first, second);
    }

    private static boolean samePasswords(EditText first, EditText second) {
        return first.length() > 0 && android.text.TextUtils.equals(first.getText(), second.getText());
    }

    // ---- Import ----

    private void importFile(Uri file) {
        if (file != null) {
            run(R.string.importing, () -> {
                try (InputStream in = open(file)) {
                    return app().keyring().importKeys(in);
                }
            }, this::imported);
        }
    }

    private void imported(List<KeyEntry> added) {
        StringBuilder text = new StringBuilder();
        for (KeyEntry key : added) {
            text.append(key.userId()).append('\n').append(key.prettyFingerprint()).append("\n\n");
        }
        inform(R.string.imported, text + getString(R.string.compare_fingerprint));
        app().refreshKeys(() -> { });
    }

    // ---- One key ----

    private void showActions(KeyEntry key) {
        List<String> names = new ArrayList<>(Arrays.asList(
                getString(R.string.share_public), getString(R.string.copy_public), getString(R.string.save_public)));
        List<Runnable> actions = new ArrayList<>(Arrays.asList(
                () -> exportText(key, this::share),
                () -> exportText(key, text -> copy(text, false)),
                () -> saveKey(key, false)));
        if (key.hasPrivateKey()) {
            names.add(getString(R.string.save_private));
            actions.add(() -> saveKey(key, true));
            names.add(getString(R.string.change_password));
            actions.add(() -> changePassword(key));
        }
        names.add(getString(R.string.delete));
        actions.add(() -> confirmDelete(key));

        View details = getLayoutInflater().inflate(R.layout.dialog_key_details, null);
        ((TextView) details.findViewById(R.id.details)).setText(getString(R.string.key_details, key.algorithms(),
                android.text.format.DateFormat.getDateFormat(getContext()).format(key.created()),
                key.prettyFingerprint()));
        ViewGroup buttons = details.findViewById(R.id.actions);
        AlertDialog dialog = new MaterialAlertDialogBuilder(requireContext()).setTitle(key.userId())
                .setView(details).setNegativeButton(R.string.close, null).show();
        for (int i = 0; i < names.size(); i++) {
            Runnable action = actions.get(i);
            TextView button = (TextView) getLayoutInflater().inflate(R.layout.item_action, buttons, false);
            button.setText(names.get(i));
            button.setOnClickListener(v -> {
                dialog.dismiss();
                action.run();
            });
            buttons.addView(button);
        }
    }

    private void exportText(KeyEntry key, java.util.function.Consumer<String> then) {
        run(R.string.exporting, () -> app().keyService.exportPublic(key), then);
    }

    private void saveKey(KeyEntry key, boolean privateKey) {
        App app = app();
        run(R.string.exporting, () -> {
            String text = privateKey ? app.keyService.exportPrivate(key) : app.keyService.exportPublic(key);
            String name = FileNames.safe(key.userId().replaceAll("[<>]", ""), "key");
            File file = workFile(app, name + (privateKey ? "-PRIVATE.asc" : "-public.asc"));
            Files.write(file.toPath(), text.getBytes(StandardCharsets.UTF_8));
            return file;
        }, file -> save(Collections.singletonList(file)));
    }

    private void changePassword(KeyEntry key) {
        View form = getLayoutInflater().inflate(R.layout.dialog_change_password, null);
        EditText old = form.findViewById(R.id.old_password);
        EditText first = form.findViewById(R.id.password);
        EditText second = form.findViewById(R.id.password_again);
        AlertDialog dialog = new MaterialAlertDialogBuilder(requireContext()).setTitle(R.string.change_password)
                .setView(form)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.change, (d, which) -> {
                    char[] before = take(old);
                    char[] after = take(first);
                    second.getText().clear();
                    App app = app();
                    run(R.string.changing, withPassword(before, withPassword(after, () ->
                            app.keyring().add(app.keyService.changePassword(key, before, after)))), changed -> {
                                app.refreshKeys(() -> { });
                                inform(R.string.password_changed, getString(R.string.old_backups));
                            });
                }).show();
        enableWhen(dialog, () -> old.length() > 0 && samePasswords(first, second), old, first, second);
    }

    private void confirmDelete(KeyEntry key) {
        AlertDialog dialog = new MaterialAlertDialogBuilder(requireContext())
                .setTitle(getString(R.string.delete_title, key.userId()))
                .setMessage(key.hasPrivateKey() ? R.string.delete_private : R.string.delete_public)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.delete, (d, which) -> run(R.string.deleting, () -> {
                    app().keyring().remove(key);
                    return key;
                }, removed -> app().refreshKeys(() -> { })))
                .show();
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).setTextColor(requireContext().getColor(R.color.danger));
    }

    private final class Adapter extends RecyclerView.Adapter<Row> {
        private List<KeyEntry> keys = Collections.emptyList();

        void show(List<KeyEntry> list) {
            int before = keys.size();
            keys = list;
            notifyItemRangeRemoved(0, before);
            notifyItemRangeInserted(0, list.size());
        }

        @NonNull
        @Override
        public Row onCreateViewHolder(@NonNull ViewGroup parent, int type) {
            return new Row(getLayoutInflater().inflate(R.layout.item_key, parent, false));
        }

        @Override
        public void onBindViewHolder(@NonNull Row row, int position) {
            KeyEntry key = keys.get(position);
            row.name.setText(key.userId());
            row.kind.setText(key.hasPrivateKey() ? R.string.your_key : R.string.contact);
            row.algorithms.setText(key.algorithms());
            row.itemView.setOnClickListener(v -> showActions(key));
        }

        @Override
        public int getItemCount() {
            return keys.size();
        }
    }

    private static final class Row extends RecyclerView.ViewHolder {
        final TextView name;
        final TextView kind;
        final TextView algorithms;

        Row(View view) {
            super(view);
            name = view.findViewById(R.id.key_name);
            kind = view.findViewById(R.id.key_kind);
            algorithms = view.findViewById(R.id.key_algorithms);
        }
    }
}
