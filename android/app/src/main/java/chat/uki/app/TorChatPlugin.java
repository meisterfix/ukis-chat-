package chat.uki.app;

import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.ServiceConnection;
import android.os.PowerManager;
import android.provider.Settings;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.ImageDecoder;
import android.media.Ringtone;
import android.media.RingtoneManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Uri;
import android.os.Build;
import android.os.IBinder;
import android.util.Base64;
import android.webkit.WebStorage;

import androidx.core.content.FileProvider;
import androidx.localbroadcastmanager.content.LocalBroadcastManager;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import net.freehaven.tor.control.TorControlCommands;
import net.freehaven.tor.control.TorControlConnection;

import org.torproject.jni.TorService;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Anonymer Transport über Tor-Onion-Dienste.
 * Jeder Chat bekommt eine eigene, neue .onion-Adresse, damit niemand zwei Chats demselben Handy zuordnen kann.
 * Der Schlüssel dazu geht nur an den JavaScript-Teil, der ihn verschlüsselt (mit dem Login-Passwort) aufbewahrt,
 * damit ein offener Chat einen Neustart übersteht.
 * Die Geräte verbinden sich über das Tor-Netz; keiner erfährt die IP-Adresse des anderen.
 * Rahmenformat auf der Leitung: [4 Byte Länge][1 Byte Ton ja/nein][Daten]. Die Daten sind bereits
 * Ende-zu-Ende-verschlüsselt (das macht der JavaScript-Teil).
 */
@CapacitorPlugin(name = "TorChat")
public class TorChatPlugin extends Plugin {

    private static final int VIRTUAL_PORT = 4747;
    private static final int MAX_FRAME = 1024 * 1024;
    private static final Pattern ONION = Pattern.compile("^[a-z2-7]{56}\\.onion$");

    private final ExecutorService io = Executors.newCachedThreadPool();

    private TorService torService;
    private ServiceConnection serviceConnection;
    private BroadcastReceiver statusReceiver;
    private volatile boolean torOn = false;
    // Eigene Steuerverbindung zu Tor, falls die Bibliothek ihre aufgibt (sie wartet nur 10 Sekunden).
    private volatile TorControlConnection ownControl;
    private volatile LocalSocket ownControlSocket;
    private volatile int ownSocksPort = -1;
    /** Eine eigene Tor-Adresse (eine je Chat) mit ihrem lokalen Empfang. */
    private static final class Onion {
        final String host;
        final String key;
        final ServerSocket server;
        Onion(String host, String key, ServerSocket server) { this.host = host; this.key = key; this.server = server; }
    }
    private final Map<String, Onion> onions = new ConcurrentHashMap<>();
    private static final int MAX_CONNS = 160;
    private static final int MAX_UNVERIFIED_PER_ONION = 6;
    private final AtomicInteger nextConn = new AtomicInteger(1);
    private final Map<Integer, Conn> conns = new ConcurrentHashMap<>();

    private static final class Conn {
        final int id;
        final String local;
        final Socket socket;
        final DataOutputStream out;
        volatile boolean verified = false; // hat sich mit gültiger Verschlüsselung ausgewiesen
        Conn(int id, String local, Socket s) throws IOException {
            this.id = id;
            this.local = local;
            this.socket = s;
            this.out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream(), 64 * 1024));
        }
    }
    private volatile boolean inForeground = true;
    private final List<PluginCall> pendingStart = new ArrayList<>();
    private volatile boolean progressRunning = false;

    // ------------------------------------------------------------------ Tor starten
    @PluginMethod
    public void start(PluginCall call) {
        if (torOn && torService != null) { call.resolve(); return; }
        synchronized (pendingStart) {
            pendingStart.add(call);
            call.setKeepAlive(true);
        }
        Context ctx = getContext();
        clearSharedFiles();
        KeepAliveService.start(ctx);

        if (statusReceiver == null) {
            statusReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String status = intent.getStringExtra(TorService.EXTRA_STATUS);
                    if (TorService.STATUS_ON.equals(status) && !torOn) {
                        torOn = true;
                        torIsReady();
                    }
                }
            };
            LocalBroadcastManager.getInstance(ctx).registerReceiver(statusReceiver, new IntentFilter(TorService.ACTION_STATUS));
        }

        if (serviceConnection == null) {
            serviceConnection = new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name, IBinder service) {
                    torService = ((TorService.LocalBinder) service).getService();
                    startProgressPolling();
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {
                    torService = null;
                    torOn = false;
                }
            };
            // Rest eines früheren Laufs, sonst hält die Bibliothek ihn für das neue Tor
            controlSocketFile(ctx).delete();
            TorService.socksPort = -1;
            ctx.bindService(new Intent(ctx, TorService.class), serviceConnection, Context.BIND_AUTO_CREATE);
        } else if (torOn) {
            torIsReady();
        }
    }

    private static File controlSocketFile(Context ctx) {
        return new File(ctx.getDir(TorService.class.getSimpleName(), Context.MODE_PRIVATE), "data/ControlSocket");
    }

    private TorControlConnection control() {
        TorControlConnection own = ownControl;
        TorService t = torService;
        return own != null ? own : t != null ? t.getTorControlConnection() : null;
    }

    private int socksPort() {
        TorService t = torService;
        return ownControl != null ? ownSocksPort : t != null ? t.getSocksPort() : -1;
    }

    /** Auf langsamen Handys legt Tor seine Steuerung erst nach über 10 Sekunden an. Dann hier selbst verbinden. */
    private void openOwnControl() throws IOException {
        LocalSocket ls = new LocalSocket();
        try {
            ls.connect(new LocalSocketAddress(controlSocketFile(getContext()).getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            TorControlConnection c = new TorControlConnection(ls.getInputStream(), ls.getOutputStream());
            c.launchThread(true);
            c.authenticate(new byte[0]);
            Matcher m = Pattern.compile(":(\\d+)\"").matcher(String.valueOf(c.getInfo("net/listeners/socks")));
            if (!m.find()) throw new IOException("Kein SOCKS-Port");
            ownSocksPort = Integer.parseInt(m.group(1));
            ownControlSocket = ls;
            ownControl = c;
        } catch (IOException e) {
            try { ls.close(); } catch (IOException ignored) { }
            throw e;
        }
    }

    private void startProgressPolling() {
        if (progressRunning) return;
        progressRunning = true;
        io.execute(() -> {
            Pattern p = Pattern.compile("PROGRESS=(\\d+)");
            Pattern s = Pattern.compile("SUMMARY=\"([^\"]*)\"");
            int last = -1;
            long begin = System.currentTimeMillis();
            long moved = begin, patience = 75000;
            while (progressRunning && !torOn) {
                try {
                    Thread.sleep(700);
                    TorControlConnection c = control();
                    if (c == null) {
                        if (System.currentTimeMillis() - begin > 13000 && controlSocketFile(getContext()).exists()) openOwnControl();
                        continue;
                    }
                    // Erst fragen, wenn die Anmeldung an der Steuerung durch ist
                    if (socksPort() <= 0) continue;
                    String phase = c.getInfo("status/bootstrap-phase");
                    Matcher m = p.matcher(phase == null ? "" : phase);
                    if (!m.find()) continue;
                    int prog = Integer.parseInt(m.group(1));
                    long now = System.currentTimeMillis();
                    if (prog != last) moved = now;
                    else if (now - moved > patience) {
                        // Hängt an einer langsamen Gegenstelle: Verbindungen trennen, Tor sucht sich dann neue.
                        moved = now;
                        patience *= 2;
                        c.setConf("DisableNetwork", "1");
                        c.setConf("DisableNetwork", "0");
                    }
                    if (prog >= 100) {
                        // Nicht allein auf die Meldung der Bibliothek verlassen: Sie kann verpasst werden.
                        synchronized (pendingStart) { if (torOn) break; torOn = true; }
                        torIsReady();
                    } else if (prog != last) {
                        last = prog;
                        JSObject ev = new JSObject();
                        ev.put("progress", prog);
                        Matcher ms = s.matcher(phase);
                        ev.put("summary", ms.find() ? ms.group(1) : "");
                        notifyListeners("progress", ev);
                    }
                } catch (InterruptedException e) {
                    break;
                } catch (Exception ignored) {
                }
            }
            progressRunning = false;
        });
    }

    private void torIsReady() {
        JSObject ev = new JSObject();
        ev.put("progress", 100);
        ev.put("summary", "Bereit");
        notifyListeners("progress", ev);
        finishStart(null);
    }

    private void finishStart(String error) {
        List<PluginCall> calls;
        synchronized (pendingStart) {
            calls = new ArrayList<>(pendingStart);
            pendingStart.clear();
        }
        for (PluginCall c : calls) {
            c.setKeepAlive(false);
            if (error == null) c.resolve(); else c.reject(error);
        }
    }

    // ------------------------------------------------------------------ Eigene Adressen (eine je Chat)
    @PluginMethod
    public void addOnion(PluginCall call) {
        String want = call.getString("key", null);
        if (want != null && !want.matches("^ED25519-V3:[A-Za-z0-9+/=]{40,120}$")) { call.reject("Ungültiger Schlüssel"); return; }
        io.execute(() -> {
            ServerSocket ss = null;
            try {
                Onion o;
                synchronized (this) {
                    if (!torOn) throw new IOException("Tor ist nicht bereit");
                    TorControlConnection control = control();
                    if (control == null) throw new IOException("Tor-Steuerung nicht bereit");
                    ss = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
                    Map<Integer, String> ports = new HashMap<>();
                    ports.put(VIRTUAL_PORT, "127.0.0.1:" + ss.getLocalPort());
                    // Der Schlüssel wird von Tor nicht auf die Festplatte geschrieben (flüchtiger Dienst ohne "Detach").
                    Map<String, String> res = control.addOnion(want != null ? want : "NEW:ED25519-V3", ports, false, false);
                    String addr = res.get(TorControlCommands.HS_ADDRESS);
                    if (addr == null) throw new IOException("Keine Onion-Adresse erhalten");
                    o = new Onion(addr + ".onion", want != null ? want : res.get(TorControlCommands.HS_PRIVKEY), ss);
                    onions.put(o.host, o);
                }
                startAcceptLoop(o);
                JSObject r = new JSObject();
                r.put("address", o.host);
                r.put("key", o.key);
                call.resolve(r);
            } catch (Exception e) {
                if (ss != null) try { ss.close(); } catch (IOException ignored) { }
                call.reject("Tor-Fehler: " + e.getMessage());
            }
        });
    }

    @PluginMethod
    public void removeOnion(PluginCall call) {
        String address = call.getString("address", "");
        io.execute(() -> {
            dropOnion(address);
            call.resolve();
        });
    }

    private synchronized void dropOnion(String host) {
        Onion o = host == null ? null : onions.remove(host);
        if (o == null) return;
        try { o.server.close(); } catch (IOException ignored) { }
        for (Conn c : conns.values()) if (o.host.equals(c.local)) closeConn(c.id, false);
        try {
            TorControlConnection control = control();
            if (control != null) control.delOnion(o.host.replace(".onion", ""));
        } catch (Exception ignored) { }
    }

    private void startAcceptLoop(Onion o) {
        io.execute(() -> {
            while (!o.server.isClosed()) {
                try {
                    attach(o.server.accept(), o.host, null);
                } catch (IOException e) {
                    if (o.server.isClosed()) break;
                }
            }
        });
    }

    // ------------------------------------------------------------------ Verbinden
    @PluginMethod
    public void connect(PluginCall call) {
        String address = call.getString("address", "");
        String local = call.getString("local", "");
        if (local == null || !onions.containsKey(local)) { call.reject("Unbekannte eigene Adresse"); return; }
        if (address == null || !ONION.matcher(address).matches()) {
            call.reject("Ungültige Adresse");
            return;
        }
        io.execute(() -> {
            try {
                if (torService == null || !torOn) throw new IOException("Tor ist nicht bereit");
                int socksPort = socksPort();
                if (socksPort <= 0) throw new IOException("Kein SOCKS-Port");
                Socket s = new Socket(new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", socksPort)));
                try {
                    s.connect(InetSocketAddress.createUnresolved(address, VIRTUAL_PORT), 120000);
                } catch (IOException e) {
                    try { s.close(); } catch (IOException ignored) { }
                    throw e;
                }
                attach(s, local, address);
                call.resolve();
            } catch (Exception e) {
                call.reject("Verbindung fehlgeschlagen: " + e.getMessage());
            }
        });
    }

    /** peer ist nur bei selbst aufgebauten Verbindungen bekannt, bei eingehenden null. */
    private void attach(Socket s, String local, String peer) throws IOException {
        int unverified = 0;
        for (Conn c : conns.values()) if (!c.verified && c.local.equals(local)) unverified++;
        if (conns.size() >= MAX_CONNS || !onions.containsKey(local) || (peer == null && unverified >= MAX_UNVERIFIED_PER_ONION)) {
            try { s.close(); } catch (IOException ignored) { }
            throw new IOException("Zu viele Verbindungen");
        }
        s.setTcpNoDelay(true);
        s.setKeepAlive(true);
        Conn c = new Conn(nextConn.getAndIncrement(), local, s);
        conns.put(c.id, c);
        JSObject ev = new JSObject();
        ev.put("state", "connected");
        ev.put("conn", c.id);
        ev.put("local", local);
        ev.put("out", peer != null);
        if (peer != null) ev.put("peer", peer);
        notifyListeners("state", ev);
        io.execute(() -> readLoop(c));
        // Verbindungen, die sich nicht innerhalb von 60 Sekunden ausweisen, werden getrennt.
        io.execute(() -> {
            try { Thread.sleep(60000); } catch (InterruptedException ignored) { }
            if (!c.verified && conns.containsKey(c.id)) closeConn(c.id, true);
        });
    }

    private void readLoop(Conn c) {
        try {
            DataInputStream in = new DataInputStream(new BufferedInputStream(c.socket.getInputStream(), 64 * 1024));
            while (true) {
                int len = in.readInt();
                if (len < 0 || len > MAX_FRAME) throw new IOException("Ungültiger Rahmen");
                boolean notify = in.readByte() == 1;
                byte[] buf = new byte[len];
                in.readFully(buf);
                JSObject ev = new JSObject();
                ev.put("data", Base64.encodeToString(buf, Base64.NO_WRAP));
                ev.put("conn", c.id);
                notifyListeners("data", ev);
                if (notify && !inForeground && c.verified) playSound();
            }
        } catch (IOException e) {
            // Verbindung beendet
        }
        closeConn(c.id, true);
    }

    private void closeConn(int id, boolean announce) {
        Conn c = conns.remove(id);
        if (c == null) return;
        try { c.socket.close(); } catch (IOException ignored) { }
        if (announce) {
            JSObject ev = new JSObject();
            ev.put("state", "disconnected");
            ev.put("conn", id);
            notifyListeners("state", ev);
        }
    }

    private void closeAll() {
        for (Integer id : conns.keySet()) closeConn(id, false);
    }

    @PluginMethod
    public void promote(PluginCall call) {
        int id = call.getInt("conn", 0);
        Conn c = conns.get(id);
        if (c == null) { call.reject("Unbekannte Verbindung"); return; }
        c.verified = true;
        call.resolve();
    }

    @PluginMethod
    public void drop(PluginCall call) {
        closeConn(call.getInt("conn", 0), false);
        call.resolve();
    }

    // ------------------------------------------------------------------ Senden
    @PluginMethod
    public void send(PluginCall call) {
        String data = call.getString("data", "");
        boolean notify = Boolean.TRUE.equals(call.getBoolean("notify", false));
        int id = call.getInt("conn", 0);
        byte[] bytes;
        try {
            bytes = Base64.decode(data, Base64.DEFAULT);
        } catch (IllegalArgumentException e) {
            call.reject("Ungültige Daten");
            return;
        }
        if (bytes.length > MAX_FRAME) {
            call.reject("Rahmen zu groß");
            return;
        }
        io.execute(() -> {
            Conn c = conns.get(id);
            try {
                if (c == null) throw new IOException("Nicht verbunden");
                synchronized (c) {
                    c.out.writeInt(bytes.length);
                    c.out.writeByte(notify ? 1 : 0);
                    c.out.write(bytes);
                    c.out.flush();
                }
                call.resolve();
            } catch (IOException e) {
                if (c != null) closeConn(c.id, true);
                call.reject("Senden fehlgeschlagen");
            }
        });
    }

    @PluginMethod
    public void clearFiles(PluginCall call) {
        clearSharedFiles();
        call.resolve();
    }

    // ------------------------------------------------------------------ Beenden und Löschen
    @PluginMethod
    public void stop(PluginCall call) {
        shutdownTor();
        call.resolve();
    }

    private void shutdownTor() {
        progressRunning = false;
        for (String host : new ArrayList<>(onions.keySet())) dropOnion(host);
        closeAll();
        Context ctx = getContext();
        if (serviceConnection != null) {
            try { ctx.unbindService(serviceConnection); } catch (Exception ignored) { }
            serviceConnection = null;
        }
        TorControlConnection own = ownControl;
        if (own != null) {
            try { own.shutdownTor(TorControlCommands.SIGNAL_SHUTDOWN); } catch (Exception ignored) { }
            try { ownControlSocket.close(); } catch (Exception ignored) { }
            ownControl = null;
            ownSocksPort = -1;
        }
        try { ctx.stopService(new Intent(ctx, TorService.class)); } catch (Exception ignored) { }
        if (statusReceiver != null) {
            LocalBroadcastManager.getInstance(ctx).unregisterReceiver(statusReceiver);
            statusReceiver = null;
        }
        torService = null;
        torOn = false;
        finishStart("Abgebrochen");
        KeepAliveService.stop(ctx);
        clearSharedFiles();
    }

    @PluginMethod
    public void wipe(PluginCall call) {
        shutdownTor();
        StateStore.clear(getContext());
        getActivity().runOnUiThread(() -> {
            try {
                getBridge().getWebView().clearCache(true);
                getBridge().getWebView().clearHistory();
                WebStorage.getInstance().deleteAllData();
            } catch (Exception ignored) { }
            deleteRecursive(getContext().getCacheDir(), false);
            call.resolve();
        });
    }

    // ------------------------------------------------------------------ Dokument öffnen
    @PluginMethod
    public void openFile(PluginCall call) {
        String data = call.getString("data", "");
        String name = call.getString("name", "Dokument");
        String mime = call.getString("mime", "application/octet-stream");
        io.execute(() -> {
            try {
                byte[] bytes = Base64.decode(data, Base64.DEFAULT);
                byte[] rnd = new byte[8];
                new SecureRandom().nextBytes(rnd);
                File dir = new File(new File(getContext().getCacheDir(), "shared"), Base64.encodeToString(rnd, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING));
                if (!dir.mkdirs() && !dir.isDirectory()) throw new IOException("Ordner");
                String safe = name.replaceAll("[^A-Za-z0-9._ -]", "_");
                if (safe.isEmpty()) safe = "Dokument";
                File f = new File(dir, safe);
                try (FileOutputStream fo = new FileOutputStream(f)) { fo.write(bytes); }
                Uri uri = FileProvider.getUriForFile(getContext(), getContext().getPackageName() + ".fileprovider", f);
                Intent i = new Intent(Intent.ACTION_VIEW);
                i.setDataAndType(uri, mime);
                i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                getActivity().startActivity(Intent.createChooser(i, "Öffnen mit").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                call.resolve();
            } catch (Exception e) {
                call.reject("Keine App zum Öffnen gefunden");
            }
        });
    }

    // ------------------------------------------------------------------ Bild umwandeln
    // Wandelt Formate, die der Web-Teil nicht kennt (z. B. HEIC), in ein normales JPEG ohne Zusatzdaten um.
    @PluginMethod
    public void toJpeg(PluginCall call) {
        String data = call.getString("data", "");
        int max = Math.max(256, Math.min(4096, call.getInt("max", 2560)));
        io.execute(() -> {
            try {
                byte[] in = Base64.decode(data, Base64.DEFAULT);
                Bitmap bmp;
                if (Build.VERSION.SDK_INT >= 28) {
                    // Dreht das Bild anhand der Aufnahmedaten gleich richtig herum.
                    bmp = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(in)), (d, info, src) -> {
                        d.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE);
                        int w = info.getSize().getWidth(), h = info.getSize().getHeight();
                        float f = Math.min(1f, max / (float) Math.max(w, h));
                        d.setTargetSize(Math.max(1, Math.round(w * f)), Math.max(1, Math.round(h * f)));
                    });
                } else {
                    BitmapFactory.Options o = new BitmapFactory.Options();
                    o.inJustDecodeBounds = true;
                    BitmapFactory.decodeByteArray(in, 0, in.length, o);
                    o.inJustDecodeBounds = false;
                    o.inSampleSize = 1;
                    while (Math.max(o.outWidth, o.outHeight) / o.inSampleSize > max) o.inSampleSize *= 2;
                    bmp = BitmapFactory.decodeByteArray(in, 0, in.length, o);
                }
                if (bmp == null) throw new IOException("Format");
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                bmp.compress(Bitmap.CompressFormat.JPEG, 88, out);
                bmp.recycle();
                JSObject r = new JSObject();
                r.put("data", Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP));
                call.resolve(r);
            } catch (Exception | OutOfMemoryError e) {
                call.reject("Bild konnte nicht umgewandelt werden");
            }
        });
    }

    private void clearSharedFiles() {
        deleteRecursive(new File(getContext().getCacheDir(), "shared"), true);
    }

    private static void deleteRecursive(File f, boolean self) {
        if (f == null || !f.exists()) return;
        File[] kids = f.listFiles();
        if (kids != null) for (File k : kids) deleteRecursive(k, true);
        if (self) //noinspection ResultOfMethodCallIgnored
            f.delete();
    }

    // ------------------------------------------------------------------ Verschlüsselter Kanalzustand
    @PluginMethod
    public void saveState(PluginCall call) {
        String id = call.getString("id", "");
        String data = call.getString("data", "");
        // Nicht getDouble: Die Uhrzeit kommt als Long an, und dafür liefert Capacitor dort null.
        long expires = call.getData().optLong("expires", 0);
        if (!StateStore.validId(id) || data == null || data.length() > 2_000_000 || expires <= 0) { call.reject("Ungültig"); return; }
        io.execute(() -> {
            try {
                StateStore.save(getContext(), id, data, expires);
                call.resolve();
            } catch (Exception e) {
                call.reject("Speichern fehlgeschlagen");
            }
        });
    }

    @PluginMethod
    public void loadStates(PluginCall call) {
        io.execute(() -> {
            JSArray items = new JSArray();
            for (Map.Entry<String, String> e : StateStore.loadAll(getContext()).entrySet()) {
                JSObject o = new JSObject();
                o.put("id", e.getKey());
                o.put("data", e.getValue());
                items.put(o);
            }
            JSObject r = new JSObject();
            r.put("items", items);
            call.resolve(r);
        });
    }

    @PluginMethod
    public void clearState(PluginCall call) {
        String id = call.getString("id", null);
        io.execute(() -> {
            if (id == null) StateStore.clear(getContext());
            else if (StateStore.validId(id)) StateStore.clear(getContext(), id);
            call.resolve();
        });
    }

    // ------------------------------------------------------------------ Hintergrund
    // Bittet Android einmal, die App vom Akkusparen auszunehmen, damit der Kanal bei gesperrtem Handy hält.
    @PluginMethod
    public void keepAwake(PluginCall call) {
        try {
            Context ctx = getContext();
            PowerManager pm = (PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
            if (Build.VERSION.SDK_INT >= 23 && pm != null && !pm.isIgnoringBatteryOptimizations(ctx.getPackageName())) {
                Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                i.setData(Uri.parse("package:" + ctx.getPackageName()));
                getActivity().startActivity(i);
            }
        } catch (Exception ignored) { }
        call.resolve();
    }

    // ------------------------------------------------------------------ Ton
    private void playSound() {
        try {
            Uri u = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);
            Ringtone r = RingtoneManager.getRingtone(getContext(), u);
            if (r != null) r.play();
        } catch (Exception ignored) { }
    }

    @Override
    protected void handleOnResume() {
        super.handleOnResume();
        inForeground = true;
    }

    @Override
    protected void handleOnPause() {
        super.handleOnPause();
        inForeground = false;
    }

    @Override
    protected void handleOnDestroy() {
        shutdownTor();
        super.handleOnDestroy();
    }
}
