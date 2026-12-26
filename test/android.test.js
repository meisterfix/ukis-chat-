/* Spielt die fertige APK auf einem Android-Gerät (Emulator oder Handy am Kabel) durch.
 * Aufruf: node test/android.test.js <echte APK> <Test-APK> [HEIC-Datei] [alte APK]
 *  Teil 1: Die ECHTE APK, bedient wie von Hand: installieren, Passwort, "Mein Code", Code über Tor anzeigen.
 *  Teil 2: Die Test-APK (gleicher Code, aber von außen steuerbar): zwei Chats in einer App verbinden sich über
 *          das echte Tor-Netz, Text, Foto, Gruppe, Neustart mit Wiederherstellung. */
'use strict';
const { execFileSync } = require('child_process');
const fs = require('fs');
const [, , APK, TEST_APK, HEIC, OLD_APK] = process.argv;
const PKG = 'chat.uki.messenger', PW = 'sonnenblumenwiese';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const adb = (...a) => execFileSync('adb', a, { encoding: 'utf8', maxBuffer: 64e6, timeout: 180000 });
const tryAdb = (...a) => { try { return adb(...a); } catch (e) { return ''; } };
const t0 = Date.now();
const log = (t) => console.log(`[${Math.round((Date.now() - t0) / 1000)} s] ${t}`);
const alive = () => tryAdb('shell', 'pidof', PKG).trim();

// ---------------------------------------------------------------- Teil 1: Bedienung über die Bildschirm-Elemente
function screen() {
  tryAdb('shell', 'uiautomator', 'dump', '/sdcard/ui.xml');
  const xml = tryAdb('shell', 'cat', '/sdcard/ui.xml');
  return [...xml.matchAll(/<node [^>]*>/g)].map(([n]) => {
    const g = (k) => ((new RegExp(` ${k}="([^"]*)"`).exec(n) || [])[1] || '').replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&quot;/g, '"').replace(/&amp;/g, '&');
    const b = (/bounds="\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]"/.exec(n) || []).slice(1).map(Number);
    return { text: (g('text') + ' ' + g('content-desc')).trim(), cls: g('class'), x: (b[0] + b[2]) >> 1, y: (b[1] + b[3]) >> 1, h: b[3] - b[1] };
  });
}
async function waitText(re, secs) {
  let nodes = [];
  for (const end = Date.now() + secs * 1000; Date.now() < end; await sleep(1500)) {
    nodes = screen();
    const hit = nodes.filter((n) => re.test(n.text) && n.h > 0).pop();
    if (hit) return hit;
    // Meldungen des Emulators selbst ("System UI reagiert nicht") wegtippen
    const w = nodes.find((n) => /^(Wait|Warten)$/.test(n.text)); if (w) tap(w);
    if (!alive()) throw new Error('App ist abgestürzt oder startet nicht (gesucht: ' + re + ')');
  }
  throw new Error(`nicht erschienen: ${re}. Zu sehen: ${nodes.map((n) => n.text).filter(Boolean).join(' | ').slice(0, 900)}`);
}
const tap = (n) => adb('shell', 'input', 'tap', String(n.x), String(n.y));
const keyboard = () => /mInputShown=true|mImeWindowVis=[1-9]|isInputViewShown=true/.test(tryAdb('shell', 'dumpsys', 'input_method'));
const pageHeight = () => (screen().find((n) => /WebView/.test(n.cls)) || {}).h;
let fullHeight = 0;
async function fill(i, text) {
  const f = screen().filter((n) => /EditText/.test(n.cls))[i];
  if (!f) throw new Error('Eingabefeld fehlt');
  fullHeight = Math.max(fullHeight, pageHeight() || 0);
  tap(f); await sleep(2500);
  // Die Tastatur darf nichts verdecken: Die Seite muss über ihr enden.
  if (keyboard()) {
    const now = pageHeight(); log(`Tastatur offen, Seite ${fullHeight} -> ${now}`);
    if (!(now < fullHeight * 0.85)) throw new Error('Tastatur verdeckt die Seite');
  }
  adb('shell', 'input', 'text', text); await sleep(600);
  if (keyboard()) { adb('shell', 'input', 'keyevent', '4'); await sleep(1500); }
}
// Nur auf dem Emulator möglich (Root): Tor schreibt mit, was es tut. An der APK selbst ändert sich nichts.
const TOR_DIR = `/data/data/${PKG}/app_TorService`;
function torLog() {
  tryAdb('root'); tryAdb('wait-for-device');
  tryAdb('shell', `d=${TOR_DIR}; u=$(stat -c %u /data/data/${PKG}); mkdir -p $d && echo "Log [*]info file $d/diag.log" > $d/torrc && chown -R $u:$u $d && chmod 700 $d && restorecon -R $d`);
}
async function realApk() {
  tryAdb('shell', 'settings', 'put', 'secure', 'show_ime_with_hard_keyboard', '1');
  tryAdb('uninstall', PKG);
  // Die alte Testversion ist noch auf dem Handy: Die neue muss sich trotzdem installieren lassen.
  if (OLD_APK) log('alte Version zuerst: ' + adb('install', '-r', OLD_APK).trim().split('\n').pop());
  log('Installation: ' + adb('install', '-r', APK).trim().split('\n').pop());
  torLog();
  adb('shell', 'am', 'start', '-W', '-n', PKG + '/chat.uki.app.MainActivity');
  await waitText(/^Passwort festlegen$/, 60); log('App startet, Passwort-Seite sichtbar');
  await fill(0, PW); await fill(1, PW);
  tap(await waitText(/^Passwort festlegen$/, 20));
  const code = await waitText(/^Mein Code/, 60); log('Passwort gesetzt, Menü sichtbar');
  tap(code); await waitText(/Kanal-Passwort/, 20);
  const fields = screen().filter((n) => /EditText/.test(n.cls)).length;
  await fill(fields - 1, 'Garten42');
  tap(await waitText(/^Weiter$/, 20));
  // Fortschritt mitschreiben, damit man sieht, wo Tor Zeit braucht
  for (const end = Date.now() + 300000, seen = new Set(); ;) {
    const all = screen().map((n) => n.text).join(' ');
    if (/Code ist 10 Minuten/.test(all)) break;
    // Dieser Knopf erscheint erst zusammen mit dem Code. uiautomator zeigt die Statuszeile daneben manchmal veraltet an.
    if (/Code des Partners scannen/.test(all)) { log('Code und Knopf "Code des Partners scannen" sind da (Statuszeile laut uiautomator: ' + ((/Anonyme[^%]*%/.exec(all) || [])[0] || '-') + ')'); break; }
    const p = (/(\d+) %/.exec(all) || [])[1]; if (p && !seen.has(p)) { seen.add(p); log('Tor ' + p + ' %'); }
    if (!alive()) throw new Error('App beendet');
    if (Date.now() > end) throw new Error('Tor nicht fertig: ' + all.slice(0, 600));
    await sleep(2000);
  }
  log('Tor läuft in der echten APK, Code wird angezeigt');
  if (!alive()) throw new Error('App beendet');
}

// ---------------------------------------------------------------- Teil 2: Steuerung über die WebView-Schnittstelle
let ws = null, nr = 0; const waiting = new Map();
async function attach() {
  for (let i = 0; i < 60; i++) {
    try {
      const pid = alive().split(' ')[0]; if (!pid) throw new Error('App läuft nicht');
      adb('forward', 'tcp:9333', 'localabstract:webview_devtools_remote_' + pid);
      const pages = await (await fetch('http://127.0.0.1:9333/json')).json();
      const p = pages.find((x) => x.type === 'page' && /localhost/.test(x.url));
      ws = new WebSocket(p.webSocketDebuggerUrl);
      await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = () => no(new Error('ws')); });
      ws.onmessage = (e) => { const m = JSON.parse(e.data); if (waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); } };
      // Bricht die Steuerung ab (App abgestürzt), ist das ein Fehler und kein stilles Ende.
      ws.onclose = () => { for (const f of waiting.values()) f({ error: 'Verbindung zur App abgebrochen' }); waiting.clear(); };
      if (await js('document.readyState') === 'complete' && await js('typeof chats') === 'object') return;
    } catch (e) { if (i === 59) throw e; }
    await sleep(1000);
  }
  throw new Error('Seite nicht erreichbar');
}
function js(expr) {
  return new Promise((ok, no) => {
    if (ws.readyState !== 1) { no(new Error('App nicht erreichbar')); return; }
    const id = ++nr; waiting.set(id, (m) => {
      const r = m.result || {};
      if (m.error || r.exceptionDetails) no(new Error(JSON.stringify(m.error || (r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text)));
      else ok(r.result.value);
    });
    ws.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression: expr, awaitPromise: true, returnByValue: true } }));
  });
}
async function until(expr, secs, what) {
  for (const end = Date.now() + secs * 1000; Date.now() < end; await sleep(1000)) if (await js(expr)) return;
  throw new Error('Zeit abgelaufen: ' + what + ' ' + await js('JSON.stringify([...chats.values()].map((c) => [c.name, c.state, c.myAddr, okLinks(c).map((l) => [!!l.active, l.verified, l.outbox.size])]))'));
}
async function testApk() {
  tryAdb('uninstall', PKG); adb('install', '-r', TEST_APK);
  adb('shell', 'am', 'start', '-W', '-n', PKG + '/chat.uki.app.MainActivity');
  await attach();
  await js(`$('setup-pw1').value = $('setup-pw2').value = '${PW}'; setupPassword()`);
  await js(`window.__err = []; addEventListener('error', (e) => __err.push(e.message)); addEventListener('unhandledrejection', (e) => __err.push(String(e.reason && e.reason.message || e.reason)));
    (async () => {
      const side = async (role) => { const c = newChat('direct', 'Test ' + role); c.role = role; c.kp = await newKeyPair(); await ensureAddress(c); return c; };
      const a = await side('A'), b = await side('B');
      if (a.myAddr === b.myAddr) throw new Error('Adressen gleich');
      const ka = await deriveChannelKeys(a.kp.priv, a.kp.pub, b.kp.pub, 'Garten42', true), kb = await deriveChannelKeys(b.kp.priv, b.kp.pub, a.kp.pub, 'Garten42', false);
      const la = newLink(a, { peerAddr: b.myAddr, dial: true, keys: ka }), lb = newLink(b, { peerAddr: a.myAddr, keys: kb });
      a.links.set(la.id, la); b.links.set(lb.id, lb);
      openChat(a); openChat(b); dialLink(la);
      window.A = a; window.B = b;
    })()`);
  log('zwei eigene Tor-Adressen');
  // Die Akku-Abfrage von Android schiebt sich vor die App: zurück in die App
  await sleep(2000); adb('shell', 'input', 'keyevent', '4');
  await until('onlineCount(A) === 1 && onlineCount(B) === 1', 420, 'Verbindung über Tor'); log('Chat über Tor verbunden');
  await js(`sendMessage(A, { type: 'text', id: randId(), text: 'Hallo über Tor' }, null)`);
  await until('B.messages.some((m) => !m.mine)', 90, 'Text'); log('Text angekommen');
  await js(`(async () => { const c = document.createElement('canvas'); c.width = 4000; c.height = 3000; const x = c.getContext('2d'); x.fillStyle = '#c40'; x.fillRect(0, 0, 4000, 3000); for (let i = 0; i < 4000; i++) { x.fillStyle = 'hsl(' + i % 360 + ' 80% 50%)'; x.fillRect(Math.random() * 4000, Math.random() * 3000, 60, 60); }
    const b = await new Promise((r) => c.toBlob(r, 'image/jpeg', 0.95)); showChat(B); await sendFile(new File([b], 'IMG_1.jpg', { type: 'image/jpeg' })); })()`);
  await until(`A.messages.some((m) => !m.mine && m.el.querySelector('img'))`, 240, 'Foto');
  await js('showChat(A)');
  await until(`(() => { const i = A.el.querySelector('.theirs img'); return i && i.naturalWidth === 2560; })()`, 20, 'Foto sichtbar'); log('Foto angekommen und sichtbar');
  if (HEIC && fs.existsSync(HEIC)) {
    const ok = await js(`(async () => { const r = await toJpeg(new File([unb64('${fs.readFileSync(HEIC).toString('base64')}')], 'IMG_2.HEIC', { type: 'image/heic' })); return !!r && r[0] === 0xff && r[1] === 0xd8; })()`);
    if (!ok) throw new Error('HEIC-Foto konnte nicht umgewandelt werden');
    log('HEIC-Foto wird in JPEG umgewandelt');
  }
  // Gruppe: Gründer und Mitglied in derselben App
  await js(`(async () => { goMenu(); startGroupCreate(); $('gn-name').value = 'Freunde'; $('gn-pw').value = 'Gruppe#1'; await createGroup(); })()`);
  await until(`!!document.querySelector('#invite-qr svg')`, 60, 'Gruppen-Code');
  await js(`(async () => { window.G = shown; const code = encodeInvite(G.myAddr, [...G.invites.values()].pop()); goMenu(); startGroupJoin(); $('gj-pw').value = 'Gruppe#1'; await joinGroup(code, joinFields()); })()`);
  await until(`!!G.el.querySelector('.request')`, 420, 'Beitrittsanfrage'); log('Beitrittsanfrage über Tor angekommen');
  await js(`G.el.querySelector('.request .primary').click()`);
  await until(`[...chats.values()].filter((c) => c.name === 'Freunde' && c.state === 'open').length === 2`, 90, 'Aufnahme'); log('in die Gruppe aufgenommen');
  await js('sleep(3000)');
  const errs = await js('JSON.stringify(__err)'); if (errs !== '[]') throw new Error('Programmfehler: ' + errs);
  // App beenden wie durch Android und neu starten
  ws.close(); adb('shell', 'am', 'force-stop', PKG); await sleep(1500);
  adb('shell', 'am', 'start', '-W', '-n', PKG + '/chat.uki.app.MainActivity'); await attach();
  await js(`$('lock-pw').value = '${PW}'; tryUnlock()`);
  await until('chats.size === 4', 60, 'Chats wiederhergestellt'); log('nach Neustart sind alle 4 Chats wieder da');
  await until(`[...chats.values()].filter((c) => c.kind === 'direct').every((c) => onlineCount(c) === 1)`, 420, 'nach Neustart verbunden'); log('nach Neustart wieder verbunden');
}

// Zur Fehlersuche: nur Zeilen der App selbst, dazu laufende Dienste
function report() {
  const pid = alive().split(' ')[0];
  console.log('App läuft: ' + !!pid);
  const diag = tryAdb('shell', 'cat', TOR_DIR + '/diag.log').split('\n');
  console.log('Tor-Protokoll (' + diag.length + ' Zeilen):\n' + diag.filter((l) => /\[(notice|warn|err)\]|consensus|networkstatus|decompress|signature/i.test(l)).slice(-150).join('\n'));
  console.log(fs.readFileSync('/proc/cpuinfo', 'utf8').split('\n').find((l) => /model name/.test(l)));
  console.log(tryAdb('shell', 'dumpsys', 'webviewupdate').split('\n').slice(0, 4).join('\n'));
  console.log(tryAdb('shell', 'dumpsys', 'activity', 'services', PKG).split('\n').filter((l) => /ServiceRecord|startRequested|isForeground/.test(l)).join('\n'));
  console.log(tryAdb('logcat', '-d').split('\n').filter((l) => (pid && l.includes(' ' + pid + ' ')) || /FATAL|tombstone|DEBUG +:|TorService|SIG[A-Z]{3}|chat\.uki/.test(l))
    .filter((l) => !/getInfo|startProgressPolling|TorChatPlugin\$\$External|r8\$lambda/.test(l)).slice(-60).join('\n'));
}

(async () => {
  let bad = 0;
  process.exitCode = 1; // nur ein vollständiger Durchlauf zählt als bestanden
  tryAdb('logcat', '-c');
  for (const [name, fn] of [['echte APK', realApk], ['Test-APK', testApk]]) {
    try { log('--- ' + name); await fn(); log('OK: ' + name); } catch (e) { bad = 1; log(`FEHLER (${name}): ${e.message}`); report(); }
  }
  process.exit(bad);
})();
