import UIKit
import WebKit
import ImageIO
import Capacitor

/// Startansicht der App. Meldet das eigene Tor-Plugin bei Capacitor an.
@objc(UkiBridgeViewController)
open class UkiBridgeViewController: CAPBridgeViewController {
    override open func capacitorDidLoad() {
        bridge?.registerPluginInstance(TorChatPlugin())
    }

    #if DEBUG
    // Selbsttest NUR in Entwickler-Bauten für den Simulator (nie in der Version zum Installieren):
    // Öffnet in EINER App beide Seiten eines Chats (zwei eigene Tor-Adressen), verbindet sie über das echte
    // Tor-Netz und schickt Text und ein HEIC-Foto hindurch. Ergebnis landet in Documents/selftest.txt, damit der Cloud-Bau es prüfen kann.
    override open func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        let args = ProcessInfo.processInfo.arguments
        guard !selfTestStarted else { return }
        if args.contains("-ukiSelfTest") {
            selfTestStarted = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.runSelfTest() }
        } else if args.contains("-ukiUiTest") {
            selfTestStarted = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.runUiTest() }
        }
    }

    /// Geht die Oberfläche wie ein Mensch durch: Passwort festlegen, Menü, "Mein Code", Kanal-Passwort,
    /// Code anzeigen (braucht Tor), dann "Code des Partners scannen" (im Simulator gibt es keine Kamera).
    private func runUiTest() {
        let js = """
        (function(){
          if (window.__ukiStarted || !window.Capacitor || document.readyState !== 'complete') return;
          window.__ukiStarted = true;
          const log = (t) => { window.__uki = (window.__uki ? window.__uki + ' > ' : '') + t; };
          window.addEventListener('error', (e) => log('JS-FEHLER ' + e.message));
          window.addEventListener('unhandledrejection', (e) => log('JS-FEHLER ' + (e.reason && e.reason.message || e.reason)));
          const $ = (id) => document.getElementById(id);
          const wait = (ms) => new Promise((r) => setTimeout(r, ms));
          const visible = (id) => { const el = $(id); return el && !el.closest('.screen').hidden; };
          (async () => {
            try {
              await wait(1500);
              if (visible('setup-btn')) {
                $('setup-pw1').value = 'Sonne#Tisch27!blau'; $('setup-pw2').value = 'Sonne#Tisch27!blau';
                $('setup-btn').click(); log('Passwort gesetzt');
              }
              for (let i = 0; i < 30 && !visible('btn-new'); i++) await wait(500);
              log(visible('btn-new') ? 'Menue sichtbar' : 'FEHLER kein Menue');
              // HEIC-Foto wie aus der iPhone-Kamera: muss als normales JPEG herauskommen
              if (window.__ukiHeic) {
                const j = await toJpeg(new File([unb64(window.__ukiHeic)], 'IMG_1.HEIC', { type: 'image/heic' }));
                const n = await native.toJpeg({ data: window.__ukiHeic, max: 2560 });
                const good = (b) => b && b[0] === 0xff && b[1] === 0xd8;
                log(good(j) && good(unb64(n.data)) ? 'HEIC zu JPEG ok' : 'FEHLER HEIC');
              } else log('HEIC nicht geprüft');
              await wait(3000);
              $('btn-new').click(); await wait(1500);
              log(visible('chpw-btn') ? 'Kanal-Passwort sichtbar' : 'FEHLER kein Kanal-Passwort');
              $('chpw').value = 'Garten42'; $('chpw-btn').click();
              for (let i = 0; i < 360 && $('show-next').hidden; i++) await wait(500);
              log($('show-next').hidden ? 'FEHLER kein Code: ' + $('show-status').textContent : 'Code angezeigt');
              await wait(4000);
              $('show-next').click(); await wait(6000);
              log('Scan: ' + $('scan-status').textContent);
              log('ENDE');
            } catch (e) { log('FEHLER ' + (e && e.message || e)); }
          })();
        })();
        """
        selfTestScript = "window.__ukiHeic = '\(testHeic())';" + js
        pollSelfTest(0)
    }

    /// Kleines Testfoto im Apple-Format HEIC (leer, falls der Simulator es nicht erzeugen kann).
    private func testHeic() -> String {
        let img = UIGraphicsImageRenderer(size: CGSize(width: 320, height: 240)).image { c in
            UIColor.orange.setFill(); c.fill(CGRect(x: 0, y: 0, width: 320, height: 240))
        }
        let data = NSMutableData()
        guard let cg = img.cgImage, let d = CGImageDestinationCreateWithData(data, "public.heic" as CFString, 1, nil) else { return "" }
        CGImageDestinationAddImage(d, cg, nil)
        return CGImageDestinationFinalize(d) ? (data as Data).base64EncodedString() : ""
    }

    private var selfTestStarted = false

    private func runSelfTest() {
        let js = """
        (function(){
          if (window.__ukiStarted || !window.Capacitor || document.readyState !== 'complete') return;
          window.__ukiStarted = true;
          window.__uki = 'läuft';
          const t0 = Date.now();
          const secs = () => Math.round((Date.now() - t0) / 1000) + ' s';
          const wait = (ms) => new Promise((r) => setTimeout(r, ms));
          const until = async (what, max, fn) => {
            for (let i = 0; i < max; i++) { if (fn()) return; window.__uki = 'warte: ' + what + ' (' + secs() + ')'; await wait(1000); }
            throw new Error('Zeit abgelaufen: ' + what);
          };
          (async () => {
            try {
              native.addListener('progress', (e) => { window.__ukiProgress = e.progress + ' ' + (e.summary || ''); });
              window.__uki = 'Tor startet';
              const side = async (role) => { const c = newChat('direct', 'Test ' + role); c.role = role; c.kp = await newKeyPair(); await ensureAddress(c); return c; };
              const a = await side('A'), b = await side('B');
              if (a.myAddr === b.myAddr) throw new Error('Adressen gleich');
              for (const [x, y] of [[a, b], [b, a]]) {
                x.keys = await deriveChannelKeys(x.kp.priv, x.kp.pub, y.kp.pub, 'Garten42', x.role === 'A');
              }
              for (const [x, y] of [[a, b], [b, a]]) {
                const l = newLink(x, { peerAddr: y.myAddr, dial: x.role === 'A', keys: x.keys });
                x.links.set(l.id, l);
              }
              openChat(a); openChat(b);
              dialLink([...a.links.values()][0]);
              await until('Verbindung über Tor', 600, () => onlineCount(a) === 1 && onlineCount(b) === 1);
              const tConn = secs();
              sendMessage(a, { type: 'text', id: randId(), text: 'Hallo über Tor' }, null);
              await until('Text', 90, () => b.messages.some((m) => !m.mine));
              let note = 'ohne Bild';
              if (window.__ukiHeic) {
                const body = await toJpeg(new File([unb64(window.__ukiHeic)], 'IMG_1.HEIC', { type: 'image/heic' }));
                if (!body || body[0] !== 0xff || body[1] !== 0xd8) throw new Error('HEIC nicht umgewandelt');
                sendMessage(b, { type: 'image', id: randId(), name: 'Bild.jpg', mime: 'image/jpeg' }, body);
                await until('Bild', 90, () => a.messages.some((m) => !m.mine && m.el.querySelector('img') && m.el.querySelector('img').naturalWidth > 0));
                note = 'HEIC-Foto als JPEG angekommen';
              }
              window.__uki = 'OK: zwei Adressen, Chat über Tor verbunden nach ' + tConn + ', Text und ' + note + ' nach ' + secs();
            } catch (e) { window.__uki = 'FEHLER ' + String(e && e.message || e); }
          })();
        })();
        """
        selfTestScript = "window.__ukiHeic = '\(testHeic())';" + js
        pollSelfTest(0)
    }

    private var selfTestScript = ""
    private var lastJsError = ""

    private func pollSelfTest(_ n: Int) {
        // Das Skript wird wiederholt eingespielt, bis die Seite fertig geladen ist (es startet nur einmal).
        webView?.evaluateJavaScript(selfTestScript) { _, err in
            if let e = err { self.lastJsError = String(describing: e) }
        }
        webView?.evaluateJavaScript("String(window.__uki) + ' | Fortschritt: ' + String(window.__ukiProgress)") { value, err in
            var text = (value as? String) ?? ("? " + String(describing: err))
            if text.hasPrefix("undefined") && !self.lastJsError.isEmpty { text += " | JS-Fehler: " + self.lastJsError }
            let done = text.hasPrefix("OK") || text.hasPrefix("FEHLER") || text.contains("ENDE") || n > 480
            let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("selftest.txt")
            try? ((done ? "ENDE " : "ZWISCHENSTAND ") + text).write(to: url, atomically: true, encoding: .utf8)
            if !done {
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self.pollSelfTest(n + 1) }
            }
        }
    }
    #endif
}
