package chat.uki.app;

import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;

import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;

import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(TorChatPlugin.class);
        super.onCreate(savedInstanceState);
        // Keine Bildschirmfotos, keine Bildschirmaufnahmen, kein Vorschaubild in der App-Übersicht.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        if (Build.VERSION.SDK_INT >= 35) keepClearOfKeyboard();
        // Abgelaufenen Kanalzustand sofort löschen (falls der Wecker verpasst wurde).
        StateStore.purgeExpired(this);
    }

    /** Ab Android 15 liegt die App unter Statusleiste und Tastatur. Hier Platz lassen, sonst verdeckt die Tastatur das Eingabefeld. */
    private void keepClearOfKeyboard() {
        View root = findViewById(android.R.id.content);
        root.setBackgroundColor(Color.parseColor("#0b1220"));
        WindowCompat.getInsetsController(getWindow(), root).setAppearanceLightStatusBars(false);
        ViewCompat.setOnApplyWindowInsetsListener(root, (v, insets) -> {
            Insets i = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            v.setPadding(i.left, i.top, i.right, i.bottom);
            return WindowInsetsCompat.CONSUMED;
        });
    }
}
