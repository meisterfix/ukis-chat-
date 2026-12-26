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
    // Startet Tor, erzeugt eine Onion-Adresse, verbindet sich über Tor mit sich selbst und schickt
    // einen Rahmen hin und her. Ergebnis landet in Documents/selftest.txt, damit der Cloud-Bau es prüfen kann.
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
          const T = window.Capacitor.registerPlugin('TorChat');
          const t0 = Date.now();
          const conns = [];
          let addr = '';
          T.addListener('progress', (e) => { window.__ukiProgress = e.progress + ' ' + (e.summary || ''); });
          T.addListener('state', (e) => { if (e.state === 'connected') conns.push(e.conn); });
          T.addListener('data', (e) => {
            if (atob(e.data) === 'hallo-uki') window.__uki = 'OK: Rahmen über Tor empfangen nach ' + Math.round((Date.now() - t0) / 1000) + ' s, Adresse ' + addr.length + ' Zeichen';
          });
          (async () => {
            try {
              await T.start();
              // Zwei eigene Adressen wie bei zwei Chats: von der einen zur anderen verbinden.
              const r = await T.addOnion({});
              const r2 = await T.addOnion({});
              if (r.address === r2.address) throw new Error('Adressen gleich');
              addr = r.address;
              window.__uki = 'Onion bereit nach ' + Math.round((Date.now() - t0) / 1000) + ' s';
              let lastErr = '';
              for (let i = 0; i < 12; i++) {
                const ta = Date.now();
                window.__uki = 'Onion bereit, Verbindungsversuch ' + (i + 1) + (lastErr ? ' (vorher: ' + lastErr + ')' : '');
                try { await T.connect({ local: r2.address, address: r.address }); lastErr = ''; window.__uki = 'verbunden nach ' + Math.round((Date.now() - t0) / 1000) + ' s, Verbindungen: ' + conns.length; break; }
                catch (e) { lastErr = String(e && e.message || e) + ' nach ' + Math.round((Date.now() - ta) / 1000) + ' s'; await new Promise((s) => setTimeout(s, 10000)); }
              }
              if (lastErr) { window.__uki = 'FEHLER verbinden: ' + lastErr; return; }
              for (let i = 0; i < 20 && conns.length < 2; i++) await new Promise((s) => setTimeout(s, 500));
              for (const c of conns) { try { await T.send({ data: btoa('hallo-uki'), notify: false, conn: c }); } catch (e) { window.__uki = 'FEHLER senden: ' + String(e && e.message || e); } }
              window.__uki = 'gesendet, warte auf Empfang. Verbindungen: ' + conns.join(',');
            } catch (e) { window.__uki = 'FEHLER start: ' + String(e && e.message || e); }
          })();
        })();
        """
        selfTestScript = js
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
