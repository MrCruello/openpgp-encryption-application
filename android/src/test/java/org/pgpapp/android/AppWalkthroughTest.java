package org.pgpapp.android;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.Activity;
import android.app.Dialog;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.net.Uri;
import android.os.Looper;
import android.view.View;
import android.view.WindowManager;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.RadioGroup;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;

import com.google.android.material.bottomnavigation.BottomNavigationView;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.pgpapp.core.KeyEntry;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.GraphicsMode;
import org.robolectric.shadows.ShadowActivity;
import org.robolectric.shadows.ShadowDialog;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.util.concurrent.Callable;

/** Uses the real screens the way a person does, on the oldest and the newest supported Android. */
@RunWith(RobolectricTestRunner.class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = {26, 36}, qualifiers = "w400dp-h860dp-xhdpi")
public class AppWalkthroughTest {
    private static final String PASSWORD = "correct horse battery";

    private ActivityController<MainActivity> controller;
    private MainActivity activity;
    private App app;

    @Before
    public void start() throws Exception {
        controller = Robolectric.buildActivity(MainActivity.class).setup();
        activity = controller.get();
        app = (App) activity.getApplication();
        waitFor("start", () -> activity.findViewById(R.id.create_key) != null);
    }

    @After
    public void stop() {
        controller.pause().stop().destroy();
    }

    @Test
    public void createsKeyThenEncryptsAndDecryptsText() throws Exception {
        shot("1-empty");
        createKey(0, "Alice Example", "alice@example.org");
        KeyEntry alice = app.keys().get(0);
        assertEquals("Alice Example <alice@example.org>", alice.userId());
        assertTrue(alice.hasPrivateKey() && alice.hasSlhDsa() && alice.isQuantumSafe());
        createKey(2, "Bob Example", "bob@example.org");
        shot("3-keys");

        tab(R.id.nav_encrypt);
        text(R.id.plain_text, "Grüße 🔐");
        shot("4-encrypt");
        click(R.id.encrypt_text);
        enterPassword(PASSWORD);
        waitFor("encryption", () -> visible(R.id.cipher_text));
        String message = ((TextView) activity.findViewById(R.id.cipher_text)).getText().toString();
        assertTrue(message.startsWith("-----BEGIN PGP MESSAGE-----"));

        tab(R.id.nav_decrypt);
        text(R.id.cipher_input, message);
        click(R.id.decrypt_text);
        enterPassword("wrong");
        waitFor("error", () -> dialogText().toLowerCase().contains("password"));
        dismiss();
        assertFalse(visible(R.id.decrypted_text));

        click(R.id.decrypt_text);
        enterPassword(PASSWORD);
        waitFor("decryption", () -> visible(R.id.decrypted_text));
        assertEquals("Grüße 🔐", ((TextView) activity.findViewById(R.id.decrypted_text)).getText().toString());
        assertTrue(visible(R.id.decrypt_status));
        shot("5-decrypt");
    }

    @Test
    public void encryptsAndDecryptsFile() throws Exception {
        createKey(2, "Carol Example", "carol@example.org");
        byte[] content = new byte[300_000];
        new java.util.Random(1).nextBytes(content);
        Uri source = Uri.parse("content://test/report.bin");
        Uri encrypted = Uri.parse("content://test/report.bin.pgp");
        Uri decrypted = Uri.parse("content://test/again.bin");

        tab(R.id.nav_encrypt);
        ((CheckBox) activity.findViewById(R.id.sign)).setChecked(false);
        click(R.id.encrypt_files);
        provide(source, content);
        answer(source);
        byte[] message = saveTo(encrypted);
        assertTrue(message.length > content.length);

        tab(R.id.nav_decrypt);
        click(R.id.decrypt_file);
        provide(encrypted, message);
        answer(encrypted);
        enterPassword(PASSWORD);
        assertArrayEquals(content, saveTo(decrypted));

        // A changed file must be refused, and nothing may be left behind
        message[message.length / 2] ^= 1;
        click(R.id.decrypt_file);
        provide(encrypted, message);
        answer(encrypted);
        enterPassword(PASSWORD);
        waitFor("refusal", () -> ShadowDialog.getLatestDialog().isShowing()
                && activity.getString(R.string.problem).contentEquals(title()));
        assertEquals(0, app.workFolder().list().length);
    }

    @Test
    public void protectsSecrets() throws Exception {
        assertTrue((activity.getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0);
        PackageInfo info = app.getPackageManager().getPackageInfo(app.getPackageName(), PackageManager.GET_PERMISSIONS);
        if (info.requestedPermissions != null) {
            for (String permission : info.requestedPermissions) {
                // AndroidX declares one permission of its own that gives access to nothing
                assertTrue(permission, permission.startsWith(app.getPackageName()));
            }
        }
        assertEquals(0, app.getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP);
    }

    // ---- Helpers ----

    private void createKey(int type, String name, String email) throws Exception {
        int before = app.keys().size();
        tab(R.id.nav_keys);
        click(R.id.create_key);
        AlertDialog dialog = (AlertDialog) ShadowDialog.getLatestDialog();
        RadioGroup types = dialog.findViewById(R.id.key_types);
        types.check(types.getChildAt(type).getId());
        ((EditText) dialog.findViewById(R.id.name)).setText(name);
        ((EditText) dialog.findViewById(R.id.email)).setText(email);
        ((EditText) dialog.findViewById(R.id.password)).setText(PASSWORD);
        ((EditText) dialog.findViewById(R.id.password_again)).setText("different");
        idle();
        assertFalse(dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled());
        ((EditText) dialog.findViewById(R.id.password_again)).setText(PASSWORD);
        idle();
        assertTrue(dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled());
        if (type == 0) {
            shot("2-create", dialog.getWindow().getDecorView());
        }
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
        waitFor("key", () -> app.keys().size() > before);
    }

    private void enterPassword(String password) throws Exception {
        waitFor("password dialog", () -> {
            Dialog dialog = ShadowDialog.getLatestDialog();
            return dialog != null && dialog.isShowing() && dialog.findViewById(R.id.password) != null;
        });
        AlertDialog dialog = (AlertDialog) ShadowDialog.getLatestDialog();
        ((EditText) dialog.findViewById(R.id.password)).setText(password);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
        idle();
    }

    private String title() {
        TextView title = ShadowDialog.getLatestDialog().findViewById(androidx.appcompat.R.id.alertTitle);
        return title == null ? "" : title.getText().toString();
    }

    private String dialogText() {
        Dialog dialog = ShadowDialog.getLatestDialog();
        TextView text = dialog.findViewById(android.R.id.message);
        return dialog.isShowing() && text != null && !title().isEmpty() ? text.getText().toString() : "";
    }

    private void dismiss() {
        ShadowDialog.getLatestDialog().dismiss();
        idle();
    }

    private void provide(Uri uri, byte[] content) {
        Shadows.shadowOf(app.getContentResolver())
                .registerInputStreamSupplier(uri, () -> new ByteArrayInputStream(content));
    }

    /** Plays the part of Android's file chooser. */
    private void answer(Uri uri) {
        ShadowActivity shadow = Shadows.shadowOf(activity);
        ShadowActivity.IntentForResult request = shadow.getNextStartedActivityForResult();
        assertNotNull(request);
        shadow.receiveResult(request.intent, Activity.RESULT_OK, new Intent().setData(uri));
        idle();
    }

    private byte[] saveTo(Uri target) throws Exception {
        ShadowActivity shadow = Shadows.shadowOf(activity);
        waitFor("save dialog", () -> shadow.peekNextStartedActivityForResult() != null);
        ByteArrayOutputStream saved = new ByteArrayOutputStream();
        Shadows.shadowOf(app.getContentResolver()).registerOutputStream(target, saved);
        assertEquals(Intent.ACTION_CREATE_DOCUMENT, shadow.peekNextStartedActivityForResult().intent.getAction());
        answer(target);
        waitFor("saving", () -> activity.getString(R.string.saved).equals(title()));
        dismiss();
        assertEquals(0, app.workFolder().list().length);
        return saved.toByteArray();
    }

    private void tab(int id) {
        ((BottomNavigationView) activity.findViewById(R.id.navigation)).setSelectedItemId(id);
        idle();
    }

    private void click(int id) {
        assertTrue(activity.findViewById(id).performClick());
        idle();
    }

    private void text(int id, String text) {
        ((EditText) activity.findViewById(id)).setText(text);
    }

    private boolean visible(int id) {
        return activity.findViewById(id).getVisibility() == View.VISIBLE;
    }

    private static void idle() {
        Shadows.shadowOf(Looper.getMainLooper()).idle();
    }

    private static void waitFor(String what, Callable<Boolean> condition) throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        while (!condition.call()) {
            if (System.nanoTime() > end) {
                throw new AssertionError("Timed out waiting for " + what);
            }
            Thread.sleep(20);
            idle();
        }
    }

    private void shot(String name) throws Exception {
        shot(name, activity.getWindow().getDecorView());
    }

    private void shot(String name, View view) throws Exception {
        idle();
        Bitmap image = Bitmap.createBitmap(view.getWidth(), view.getHeight(), Bitmap.Config.ARGB_8888);
        view.draw(new Canvas(image));
        File folder = new File("build/screenshots");
        folder.mkdirs();
        try (FileOutputStream out = new FileOutputStream(
                new File(folder, name + "-android" + RuntimeEnvironment.getApiLevel() + ".png"))) {
            image.compress(Bitmap.CompressFormat.PNG, 100, out);
        }
    }
}
