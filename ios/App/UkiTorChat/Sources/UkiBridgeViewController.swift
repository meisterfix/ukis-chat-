import UIKit
import WebKit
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
        guard ProcessInfo.processInfo.arguments.contains("-ukiSelfTest"), !selfTestStarted else { return }
        selfTestStarted = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.runSelfTest() }
    }

    private var selfTestStarted = false

    private func runSelfTest() {
        let js = """
        (function(){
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
              const r = await T.start();
              addr = r.address;
              window.__uki = 'Onion bereit nach ' + Math.round((Date.now() - t0) / 1000) + ' s';
              let lastErr = '';
              for (let i = 0; i < 12; i++) {
                try { await T.connect({ address: r.address }); lastErr = ''; break; }
                catch (e) { lastErr = String(e && e.message || e); await new Promise((s) => setTimeout(s, 10000)); }
              }
              if (lastErr) { window.__uki = 'FEHLER verbinden: ' + lastErr; return; }
              for (let i = 0; i < 20 && conns.length < 2; i++) await new Promise((s) => setTimeout(s, 500));
              for (const c of conns) { try { await T.send({ data: btoa('hallo-uki'), notify: false, conn: c }); } catch (e) {} }
            } catch (e) { window.__uki = 'FEHLER start: ' + String(e && e.message || e); }
          })();
        })();
        """
        webView?.evaluateJavaScript(js, completionHandler: nil)
        pollSelfTest(0)
    }

    private func pollSelfTest(_ n: Int) {
        webView?.evaluateJavaScript("String(window.__uki) + ' | Fortschritt: ' + String(window.__ukiProgress)") { value, _ in
            let text = (value as? String) ?? "?"
            let done = text.hasPrefix("OK") || text.hasPrefix("FEHLER") || n > 200
            let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("selftest.txt")
            try? ((done ? "ENDE " : "ZWISCHENSTAND ") + text).write(to: url, atomically: true, encoding: .utf8)
            if !done {
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self.pollSelfTest(n + 1) }
            }
        }
    }
    #endif
}
