package org.pgpapp.android;

import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentTransaction;

import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import org.pgpapp.core.Keyring;

/** The single window: three screens with a navigation bar. */
public class MainActivity extends AppCompatActivity {
    private static final int[] TABS = {R.id.nav_keys, R.id.nav_encrypt, R.id.nav_decrypt};

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // Do not restore: readable text must not be kept in the system's saved state
        super.onCreate(null);
        // No screenshots, and no preview of secrets in the list of recent apps
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setContentView(R.layout.activity_main);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.root), (view, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });
        App app = (App) getApplication();
        app.load(this::ready, error -> alert(app.explain(error)));
    }

    private void ready(Keyring keyring) {
        if (isFinishing() || isDestroyed() || getSupportFragmentManager().isStateSaved()) {
            return;
        }
        findViewById(R.id.loading).setVisibility(View.GONE);
        FragmentTransaction transaction = getSupportFragmentManager().beginTransaction();
        Fragment[] screens = {new KeysScreen(), new EncryptScreen(), new DecryptScreen()};
        for (int i = 0; i < TABS.length; i++) {
            transaction.add(R.id.content, screens[i], String.valueOf(TABS[i]));
            if (i > 0) {
                transaction.hide(screens[i]);
            }
        }
        transaction.commitNow();
        BottomNavigationView navigation = findViewById(R.id.navigation);
        navigation.setOnItemSelectedListener(item -> {
            show(item.getItemId());
            return true;
        });
        if (!keyring.unreadableFiles().isEmpty()) {
            alert(getString(R.string.unreadable_keys, String.join("\n", keyring.unreadableFiles())));
        }
    }

    private void show(int tab) {
        FragmentTransaction transaction = getSupportFragmentManager().beginTransaction();
        for (int id : TABS) {
            Fragment screen = getSupportFragmentManager().findFragmentByTag(String.valueOf(id));
            if (screen != null) {
                if (id == tab) {
                    transaction.show(screen);
                } else {
                    transaction.hide(screen);
                }
            }
        }
        transaction.commitAllowingStateLoss();
    }

    private void alert(String message) {
        new MaterialAlertDialogBuilder(this).setMessage(message)
                .setPositiveButton(android.R.string.ok, null).show();
    }
}
