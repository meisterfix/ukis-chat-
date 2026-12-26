package chat.uki.app;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Bewahrt den Zustand offener Chats auf (je Chat eine Datei), damit er 12 Stunden hält, auch wenn Android die App beendet.
 * Der Inhalt ist bereits im JavaScript-Teil verschlüsselt (Schlüssel aus dem Login-Passwort, nie gespeichert).
 * Hier steht nur: [8 Byte Ablaufzeit][verschlüsselte Daten]. Nachrichten werden nie gespeichert.
 * Zur Ablaufzeit löscht ein Android-Wecker die jeweilige Datei, auch wenn die App nicht läuft.
 */
public final class StateStore {
    private static final String PREFIX = "uki.state.";
    private static final String OLD_NAME = "uki.state"; // Dateiname bis Version 0.6 (nur ein Kanal)

    private StateStore() { }

    public static boolean validId(String id) { return id != null && id.matches("^[A-Za-z0-9]{1,40}$"); }

    private static File file(Context ctx, String id) { return new File(ctx.getNoBackupFilesDir(), PREFIX + id); }

    private static File[] files(Context ctx) {
        File[] f = ctx.getNoBackupFilesDir().listFiles((dir, name) -> name.startsWith(PREFIX));
        return f == null ? new File[0] : f;
    }

    public static synchronized void save(Context ctx, String id, String data, long expires) throws Exception {
        File f = file(ctx, id);
        File tmp = new File(f.getParentFile(), "tmp." + PREFIX + id);
        try (DataOutputStream out = new DataOutputStream(new FileOutputStream(tmp))) {
            out.writeLong(expires);
            out.write(data.getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }
        if (!tmp.renameTo(f)) { overwriteAndDelete(tmp); throw new Exception("rename"); }
        schedule(ctx);
    }

    /** Alle noch gültigen Chats. Abgelaufene oder beschädigte Dateien werden dabei gelöscht. */
    public static synchronized Map<String, String> loadAll(Context ctx) {
        Map<String, String> out = new LinkedHashMap<>();
        overwriteAndDelete(new File(ctx.getNoBackupFilesDir(), OLD_NAME));
        for (File f : files(ctx)) {
            if (expiry(f) <= System.currentTimeMillis()) { overwriteAndDelete(f); continue; }
            try (DataInputStream in = new DataInputStream(new FileInputStream(f))) {
                in.readLong();
                byte[] rest = new byte[(int) Math.max(0, f.length() - 8)];
                in.readFully(rest);
                out.put(f.getName().substring(PREFIX.length()), new String(rest, StandardCharsets.US_ASCII));
            } catch (Exception e) {
                overwriteAndDelete(f);
            }
        }
        schedule(ctx);
        return out;
    }

    private static long expiry(File f) {
        try (DataInputStream in = new DataInputStream(new FileInputStream(f))) { return in.readLong(); } catch (Exception e) { return 0; }
    }

    public static synchronized void clear(Context ctx, String id) {
        overwriteAndDelete(file(ctx, id));
        schedule(ctx);
    }

    public static synchronized void clear(Context ctx) {
        File[] all = ctx.getNoBackupFilesDir().listFiles((dir, name) -> name.contains(OLD_NAME));
        if (all != null) for (File f : all) overwriteAndDelete(f);
        schedule(ctx);
    }

    /** Beim Start der App und durch den Wecker: Abgelaufenes sofort löschen. */
    public static void purgeExpired(Context ctx) { loadAll(ctx); }

    private static void overwriteAndDelete(File f) {
        if (f == null || !f.exists()) return;
        try (RandomAccessFile raf = new RandomAccessFile(f, "rw")) {
            byte[] zero = new byte[4096];
            long len = raf.length();
            for (long o = 0; o < len; o += zero.length) raf.write(zero, 0, (int) Math.min(zero.length, len - o));
        } catch (Exception ignored) { }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }

    private static PendingIntent pending(Context ctx) {
        Intent i = new Intent(ctx, WipeReceiver.class);
        return PendingIntent.getBroadcast(ctx, 0, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    /** Stellt den Wecker auf den Chat, der als nächster abläuft. */
    private static void schedule(Context ctx) {
        long next = Long.MAX_VALUE;
        for (File f : files(ctx)) next = Math.min(next, expiry(f));
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            // Ungenauer Wecker (keine Sondererlaubnis nötig). Android kann ihn etwas verzögern;
            // die App selbst prüft die Ablaufzeit zusätzlich bei jedem Start.
            if (next == Long.MAX_VALUE) am.cancel(pending(ctx));
            else am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, next + 1000, pending(ctx));
        } catch (Exception ignored) { }
    }

    /** Wird vom Wecker aufgerufen. */
    public static class WipeReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            purgeExpired(context);
        }
    }
}
