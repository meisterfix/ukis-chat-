/* UKI CHAT – anonymer Messenger (Testversion)
 *
 * Aufbau:
 *  - UI, Passwort-Sperre und die gesamte Ende-zu-Ende-Verschlüsselung laufen hier in JavaScript (WebCrypto).
 *  - Der Transport läuft in der Android-App über das Tor-Netz (natives Plugin "TorChat").
 *    Im normalen Browser gibt es nur einen Test-Transport zwischen zwei Tabs (BroadcastChannel).
 *  - Nichts wird dauerhaft gespeichert außer dem Passwort-Prüfwert und dem Fehlversuchszähler.
 */
'use strict';

const CFG = {
  MESSAGE_TTL_MS: 60 * 60 * 1000,      // jede Nachricht lebt höchstens 60 Minuten
  QR_TTL_MS: 10 * 60 * 1000,           // ein angezeigter Code gilt 10 Minuten
  MAX_FILE_BYTES: 15 * 1024 * 1024,    // 15 MB pro Datei
  FRAME_BYTES: 192 * 1024,             // Größe der Übertragungsstücke
  LOGIN_ITER: 600000,                  // PBKDF2-Runden für das App-Passwort
  CHANNEL_ITER: 300000,                // PBKDF2-Runden für das Kanal-Passwort
  MAX_ATTEMPTS: 3,
  MAX_CHATS: 12,                       // so viele Chats und Gruppen gleichzeitig
  MAX_MEMBERS: 10,                     // Mitglieder pro Gruppe, dich eingeschlossen
  INVITE_TTL_MS: 10 * 60 * 1000,       // ein Einmal-Code für eine Gruppe gilt 10 Minuten
  IMAGE_MAX_SIDE: 2560,                // Bilder werden auf diese Kantenlänge verkleinert
  MAX_IMAGE_INPUT: 80 * 1024 * 1024,   // so groß darf ein Originalfoto vor dem Verkleinern sein
  AUTOLOCK_MS: 2 * 60 * 1000,          // nach 2 Minuten im Hintergrund wieder sperren
  MAX_SKIP: 200,                       // so viele übersprungene Schlüssel werden höchstens aufgehoben
  MAX_GAP: 5000,                       // so weit darf die Schlüsselkette nach einer Störung nachziehen
  CHANNEL_IDLE_MS: 12 * 60 * 60 * 1000, // Chat schließt sich 12 Stunden nach der letzten Nachricht
  CTL_MAX_AGE_MS: 24 * 60 * 60 * 1000, // Lebenszeichen älter als das werden nicht angenommen
};

const LS_HASH = 'siegel.pw';
const LS_FAILS = 'siegel.fails';

// ---------------------------------------------------------------- Hilfsfunktionen
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = crypto.subtle;

function b64(bytes) {
  bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
function concat(...arrs) {
  const len = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
function rand(n) { return crypto.getRandomValues(new Uint8Array(n)); }
function randId() { return b64(rand(9)).replace(/[+/=]/g, 'x'); }
function u32(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; }
function readU32(b, o) { return new DataView(b.buffer, b.byteOffset).getUint32(o); }
function wipeBytes(b) { if (b && b.fill) b.fill(0); }
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

let toastTimer = null;
function toast(text, ms = 2600) {
  const t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, ms);
}

// ---------------------------------------------------------------- Bildschirme
let currentScreen = null;
const backStack = [];
function show(id, { push = true } = {}) {
  if (currentScreen && push) backStack.push(currentScreen);
  document.querySelectorAll('.screen').forEach((s) => { s.hidden = s.id !== id; });
  currentScreen = id;
}
function goMenu() { backStack.length = 0; show('screen-menu', { push: false }); renderMenu(); }

// ---------------------------------------------------------------- Passwort und Sperre
// Erlaubt sind alle Zeichen: Buchstaben groß und klein, Zahlen, Sonderzeichen, Leerzeichen, Umlaute.
// Kurze Passwörter (unter 16 Zeichen) müssen gemischt sein, lange Sätze dürfen einfach sein.
function passwordKinds(pw) {
  return [/\p{Ll}/u, /\p{Lu}/u, /\p{Nd}/u, /[^\p{L}\p{Nd}\s]/u].filter((r) => r.test(pw)).length;
}
function validatePassword(pw) {
  const len = [...pw].length;
  if (len < 10) return 'Bitte mindestens 10 Zeichen verwenden.';
  if (len > 200) return 'Das Passwort ist zu lang (höchstens 200 Zeichen).';
  if (pw !== pw.trim()) return 'Bitte am Anfang und Ende keine Leerzeichen.';
  if (len < 16 && passwordKinds(pw) < 3) return 'Bitte mischen: mindestens 3 von 4 Arten (klein, GROSS, Zahl, Zeichen wie !?#), oder einen Satz mit 16 Zeichen oder mehr.';
  if (/^(.)\1+$/u.test(pw)) return 'Bitte nicht nur ein Zeichen wiederholen.';
  return null;
}

// Aus dem Login-Passwort entstehen zwei getrennte Werte: ein Prüfwert (gespeichert) und ein
// Tresor-Schlüssel (nie gespeichert), mit dem der offene Kanal verschlüsselt aufbewahrt wird.
async function deriveLogin(pw, salt, iter) {
  const raw = await pbkdf2(pw, salt, iter);
  const ikm = await subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits', 'deriveKey']);
  wipeBytes(raw);
  const verifier = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('uki-login-verify') }, ikm, 256));
  const vault = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('uki-login-vault') }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { verifier, vault };
}
let vaultKey = null;

async function pbkdf2(pw, salt, iter, bits = 256) {
  const key = await subtle.importKey('raw', enc.encode(pw.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, bits));
}

function lsGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* ignore */ } }

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

async function setupPassword() {
  const p1 = $('setup-pw1').value;
  const p2 = $('setup-pw2').value;
  const err = $('setup-error');
  const problem = validatePassword(p1);
  if (problem) { err.textContent = problem; err.hidden = false; return; }
  if (p1 !== p2) { err.textContent = 'Die Passwörter stimmen nicht überein.'; err.hidden = false; return; }
  err.hidden = true;
  $('setup-btn').disabled = true;
  $('setup-btn').textContent = 'Wird gesichert …';
  const salt = rand(16);
  const lg = await deriveLogin(p1, salt, CFG.LOGIN_ITER);
  vaultKey = lg.vault;
  lsSet(LS_HASH, JSON.stringify({ v: 2, s: b64(salt), h: b64(lg.verifier), i: CFG.LOGIN_ITER }));
  lsSet(LS_FAILS, '0');
  $('setup-pw1').value = ''; $('setup-pw2').value = '';
  $('setup-btn').disabled = false;
  $('setup-btn').textContent = 'Passwort festlegen';
  unlocked();
}

async function tryUnlock() {
  const pw = $('lock-pw').value;
  const err = $('lock-error');
  if (!pw) return;
  let rec;
  try { rec = JSON.parse(lsGet(LS_HASH)); } catch (e) { rec = null; }
  if (!rec || rec.v !== 2) { await wipeEverything(); return; }
  // Den Versuch ZUERST zählen: Wer die App während der Prüfung abwürgt, bekommt keinen Gratis-Versuch.
  const fails = (parseInt(lsGet(LS_FAILS) || '0', 10) || 0) + 1;
  lsSet(LS_FAILS, String(fails));
  if (lsGet(LS_FAILS) !== String(fails)) { await wipeEverything(); return; }
  $('lock-btn').disabled = true;
  const lg = await deriveLogin(pw, unb64(rec.s), rec.i);
  $('lock-btn').disabled = false;
  $('lock-pw').value = '';
  if (timingSafeEqual(lg.verifier, unb64(rec.h))) {
    lsSet(LS_FAILS, '0');
    vaultKey = lg.vault;
    err.hidden = true;
    unlocked();
    return;
  }
  if (fails >= CFG.MAX_ATTEMPTS) {
    await wipeEverything();
    toast('3 falsche Versuche: Die App wurde vollständig zurückgesetzt.', 5000);
    return;
  }
  const left = CFG.MAX_ATTEMPTS - fails;
  err.textContent = `Falsches Passwort. Noch ${left} ${left === 1 ? 'Versuch' : 'Versuche'}, danach wird alles gelöscht.`;
  err.hidden = false;
}

let isUnlocked = false;
function unlocked() {
  isUnlocked = true;
  unlockAudio();
  if (shown) showChat(shown);
  else goMenu();
  restoreChats();
}

function lockApp() {
  isUnlocked = false;
  backStack.length = 0;
  stopScanner();
  stopRecording(true);
  closeViewer();
  cancelSetup();
  show('screen-lock', { push: false });
}

async function wipeEverything() {
  await cancelSetup();
  await Promise.all([...chats.values()].map((c) => closeChat(c, { notify: true, silent: true })));
  shown = null;
  vaultKey = null;
  await clearSavedState();
  try { localStorage.clear(); } catch (e) { /* ignore */ }
  try { sessionStorage.clear(); } catch (e) { /* ignore */ }
  try {
    if (indexedDB.databases) {
      const dbs = await indexedDB.databases();
      for (const d of dbs) if (d.name) indexedDB.deleteDatabase(d.name);
    }
  } catch (e) { /* ignore */ }
  try { if (window.caches) for (const k of await caches.keys()) await caches.delete(k); } catch (e) { /* ignore */ }
  try { await transport.shutdown(); } catch (e) { /* ignore */ }
  if (native) { try { await native.wipe(); } catch (e) { /* ignore */ } }
  isUnlocked = false;
  restored = false;
  backStack.length = 0;
  show('screen-setup', { push: false });
}

// Automatisch sperren, wenn die App länger im Hintergrund war
let hiddenAt = 0;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hiddenAt = Date.now(); stopScanner(); return; }
  if (isUnlocked && hiddenAt && Date.now() - hiddenAt > CFG.AUTOLOCK_MS) lockApp();
  hiddenAt = 0;
  reviveLinks();
});

// ---------------------------------------------------------------- Ton
let audioCtx = null;
function unlockAudio() {
  try {
    if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    if (audioCtx.state === 'suspended') audioCtx.resume();
  } catch (e) { audioCtx = null; }
}
function beep() {
  if (native && document.hidden) return; // im Hintergrund spielt die App den Systemton (Android und iPhone)
  if (!audioCtx) return;
  const t0 = audioCtx.currentTime;
  [880, 1320].forEach((f, i) => {
    const o = audioCtx.createOscillator();
    const g = audioCtx.createGain();
    o.frequency.value = f;
    g.gain.setValueAtTime(0.0001, t0 + i * 0.12);
    g.gain.exponentialRampToValueAtTime(0.18, t0 + i * 0.12 + 0.02);
    g.gain.exponentialRampToValueAtTime(0.0001, t0 + i * 0.12 + 0.11);
    o.connect(g).connect(audioCtx.destination);
    o.start(t0 + i * 0.12);
    o.stop(t0 + i * 0.12 + 0.12);
  });
}

// ---------------------------------------------------------------- Transport
// Android: natives Tor-Plugin. Browser: Test-Transport zwischen zwei Tabs.
const isNative = !!(window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform());
const native = isNative ? window.Capacitor.registerPlugin('TorChat') : null;
const AppPlugin = isNative ? window.Capacitor.registerPlugin('App') : null;
const isIOS = isNative && !!(window.Capacitor.getPlatform && window.Capacitor.getPlatform() === 'ios');

// iPhone: Kamera/Mikrofon zuerst über iOS anfragen, damit die App in den Einstellungen erscheint
// und der Nutzer den Zugriff dort später ändern kann. type: 'camera' | 'microphone'
async function ensureMedia(type) {
  if (!isIOS || !native.requestMedia) return true;
  try { const r = await native.requestMedia({ type }); return !!r.granted; } catch (e) { return true; }
}
function openAppSettings() { if (isIOS && native.openSettings) native.openSettings().catch(() => {}); }
const PERM_TEXT = { granted: 'erlaubt', denied: 'nicht erlaubt', prompt: 'noch nicht gefragt', restricted: 'gesperrt (Bildschirmzeit)' };
async function refreshPerms() {
  if (!isIOS || !native.mediaStatus) return;
  try {
    const r = await native.mediaStatus();
    $('perm-cam').textContent = PERM_TEXT[r.camera] || r.camera;
    $('perm-mic').textContent = PERM_TEXT[r.microphone] || r.microphone;
    $('perm-cam-btn').hidden = r.camera !== 'prompt';
    $('perm-mic-btn').hidden = r.microphone !== 'prompt';
  } catch (e) { /* ignore */ }
}

// Jeder Chat (und jede Gruppe) hat eine EIGENE Tor-Adresse. So kann niemand erkennen, dass zwei
// verschiedene Chats zum selben Handy gehören. Jede Verbindung hat eine Nummer (conn). Erst wenn über
// eine Verbindung ein gültig verschlüsseltes Paket ankommt, gilt sie als bestätigt ("promote").
function makeNativeTransport() {
  const handlers = { data: () => {}, state: () => {}, progress: () => {} };
  let started = null;
  native.addListener('data', (ev) => handlers.data(unb64(ev.data), ev.conn));
  native.addListener('state', (ev) => handlers.state(ev));
  native.addListener('progress', (ev) => handlers.progress(ev.progress, ev.summary || ''));
  return {
    onData(cb) { handlers.data = cb; },
    onState(cb) { handlers.state = cb; },
    onProgress(cb) { handlers.progress = cb; },
    async boot() {
      if (!started) started = native.start().catch((e) => { started = null; throw e; });
      await started;
    },
    // key: gespeicherter Schlüssel der eigenen Tor-Adresse (nur nach einer Wiederherstellung)
    async open(key) { await this.boot(); return native.addOnion(key ? { key } : {}); },
    async closeAddress(address) { await native.removeOnion({ address }); },
    async connect(local, address) { await native.connect({ local, address }); },
    async send(bytes, notify, conn) { await native.send({ data: b64(bytes), notify: !!notify, conn }); },
    async promote(conn) { await native.promote({ conn }); },
    async drop(conn) { await native.drop({ conn }); },
    async clearFiles() { await native.clearFiles(); },
    async shutdown() { started = null; await native.stop(); },
  };
}

function makeLoopbackTransport() {
  const handlers = { data: () => {}, state: () => {}, progress: () => {} };
  const bc = ('BroadcastChannel' in window) ? new BroadcastChannel('siegel-dev') : null;
  const mine = new Set();      // eigene Adressen
  const conns = new Map();     // conn -> { cid, local, peer }
  let nextId = 1;
  const idFor = (cid) => { for (const [id, c] of conns) if (c.cid === cid) return id; return null; };
  const post = (c, m) => bc.postMessage({ ...m, cid: c.cid, to: c.peer, from: c.local });
  if (bc) {
    bc.onmessage = (ev) => {
      const m = ev.data;
      if (!m || !mine.has(m.to)) return;
      if (m.t === 'hello') {
        const id = nextId++; const c = { cid: m.cid, local: m.to, peer: m.from };
        conns.set(id, c);
        post(c, { t: 'welcome' });
        handlers.state({ state: 'connected', conn: id, local: c.local, out: false });
        return;
      }
      const id = idFor(m.cid);
      if (!id) return;
      const c = conns.get(id);
      if (m.t === 'welcome') handlers.state({ state: 'connected', conn: id, local: c.local, peer: c.peer, out: true });
      else if (m.t === 'data') handlers.data(new Uint8Array(m.d), id);
      else if (m.t === 'bye') { conns.delete(id); handlers.state({ state: 'disconnected', conn: id }); }
    };
  }
  const drop = (id) => { const c = conns.get(id); if (c) { conns.delete(id); post(c, { t: 'bye' }); } };
  // Fenster weg = Leitung weg, wie bei einer echten Verbindung.
  window.addEventListener('pagehide', () => { for (const id of [...conns.keys()]) drop(id); });
  return {
    onData(cb) { handlers.data = cb; },
    onState(cb) { handlers.state = cb; },
    onProgress(cb) { handlers.progress = cb; },
    async boot() { if (!bc) throw new Error('Dieser Browser kann den Testmodus nicht.'); handlers.progress(100, 'Testmodus'); },
    async open(key) { await this.boot(); const a = key || 'test' + randId().toLowerCase() + '.local'; mine.add(a); return { address: a, key: a }; },
    async closeAddress(address) { for (const [id, c] of [...conns]) if (c.local === address) drop(id); mine.delete(address); },
    async connect(local, address) { const c = { cid: randId(), local, peer: address }; conns.set(nextId++, c); post(c, { t: 'hello' }); },
    async send(bytes, notify, conn) {
      const c = conns.get(conn);
      if (!c) throw new Error('nicht verbunden');
      post(c, { t: 'data', d: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) });
    },
    async promote() {},
    async drop(conn) { drop(conn); },
    async clearFiles() {},
    async shutdown() { for (const id of [...conns.keys()]) drop(id); mine.clear(); },
  };
}

const transport = native ? makeNativeTransport() : makeLoopbackTransport();

// ---------------------------------------------------------------- Kryptografie des Kanals
/*
 * Schlüsselaufbau:
 *  - Jede Seite erzeugt pro Leitung ein neues ECDH-Schlüsselpaar (P-256). Der öffentliche Teil steht im QR-Code.
 *  - Gemeinsames Geheimnis = ECDH  +  PBKDF2(Kanal-Passwort). Ohne das Passwort entsteht ein anderer Schlüssel.
 *  - Daraus per HKDF zwei Kettenschlüssel (je Richtung).
 *  - Pro Nachricht: Nachrichtenschlüssel = HMAC(Kette, 1), neue Kette = HMAC(Kette, 2). Alte Schlüssel werden verworfen.
 *  - Verschlüsselung: AES-256-GCM mit Zähler als Zusatzdaten.
 */
async function hmac(keyBytes, data) {
  const k = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}
async function sha256(data) { return new Uint8Array(await subtle.digest('SHA-256', data)); }

async function newKeyPair() {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  return { priv: kp.privateKey, pub };
}

async function deriveChannelKeys(myPriv, myPub, theirPub, channelPw, iAmA, label = 'siegel-v2') {
  const theirKey = await subtle.importKey('raw', theirPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: theirKey }, myPriv, 256));
  const pubA = iAmA ? myPub : theirPub;
  const pubB = iAmA ? theirPub : myPub;
  const transcript = await sha256(concat(enc.encode(label), pubA, pubB));
  const pwKey = await pbkdf2(channelPw, transcript, CFG.CHANNEL_ITER);
  const ikm = await subtle.importKey('raw', concat(shared, pwKey), 'HKDF', false, ['deriveBits']);
  const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: transcript, info: enc.encode('siegel-chains') }, ikm, 512));
  const ctl = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: transcript, info: enc.encode('uki-control') }, ikm, 256));
  wipeBytes(shared); wipeBytes(pwKey);
  const chainAB = okm.slice(0, 32);
  const chainBA = okm.slice(32, 64);
  wipeBytes(okm);
  return {
    send: { chain: iAmA ? chainAB : chainBA, n: 0 },
    recv: { chain: iAmA ? chainBA : chainAB, n: 0, skipped: new Map() },
    ctl,
    ctlSeen: new Map(),
    fingerprint: fingerprintSymbols(await sha256(concat(enc.encode('siegel-fp'), pubA, pubB))),
  };
}

/*
 * Lebenszeichen ("hallo", "ping") laufen NICHT über die Schlüsselkette, sondern mit einem eigenen
 * Kanalschlüssel. So bringt eine lange Funkstille (Handy gesperrt, kein Netz) die Kette nie aus dem Takt.
 * Schutz vor Wiederholung: Zeitstempel plus Zufallswert, jeder Wert wird nur einmal angenommen.
 */
const CTL_MARK = 0xffffffff;
async function encryptControl(keys, type) {
  const iv = rand(12);
  const k = await subtle.importKey('raw', keys.ctl, 'AES-GCM', false, ['encrypt']);
  const body = enc.encode(JSON.stringify({ type, t: Date.now(), r: b64(rand(12)) }));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: u32(CTL_MARK) }, k, body));
  return concat(u32(CTL_MARK), iv, ct);
}
async function decryptControl(keys, packet) {
  const k = await subtle.importKey('raw', keys.ctl, 'AES-GCM', false, ['decrypt']);
  const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: packet.subarray(4, 16), additionalData: u32(CTL_MARK) }, k, packet.subarray(16)));
  const m = JSON.parse(dec.decode(plain));
  if (!m || (m.type !== 'hello' && m.type !== 'ping') || typeof m.t !== 'number' || typeof m.r !== 'string') throw new Error('ctl');
  const now = Date.now();
  if (Math.abs(now - m.t) > CFG.CTL_MAX_AGE_MS) throw new Error('alt');
  if (keys.ctlSeen.has(m.r)) throw new Error('replay');
  keys.ctlSeen.set(m.r, m.t);
  if (keys.ctlSeen.size > 6000) for (const [r, t] of keys.ctlSeen) if (now - t > CFG.CTL_MAX_AGE_MS || keys.ctlSeen.size > 6000) keys.ctlSeen.delete(r);
  return m;
}

const FP_SYMBOLS = ['🍎','🍋','🍇','🍒','🥝','🌽','🥕','🍄','🌵','🌲','🌻','🌙','⭐','🔥','💧','❄️','⚡','🌈','🐶','🐱','🦊','🐻','🐼','🐸','🐙','🦋','🐝','🐢','🦉','🐳','🚀','⚓','🎈','🎸','🎲','🔑','💎','🔔','📌','🧭','⛵','🏠','🗻','🧩','🎯','🪁','🧲','🌀'];
function fingerprintSymbols(hash) {
  const out = [];
  for (let i = 0; i < 6; i++) out.push(FP_SYMBOLS[hash[i] % FP_SYMBOLS.length]);
  return out.join(' ');
}

async function ratchetStep(chain) {
  const mk = await hmac(chain, new Uint8Array([1]));
  const next = await hmac(chain, new Uint8Array([2]));
  return { mk, next };
}

async function encryptPayload(keys, plain) {
  const n = keys.send.n;
  const { mk, next } = await ratchetStep(keys.send.chain);
  wipeBytes(keys.send.chain);
  keys.send.chain = next;
  keys.send.n = n + 1;
  const iv = rand(12);
  const k = await subtle.importKey('raw', mk, 'AES-GCM', false, ['encrypt']);
  wipeBytes(mk);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: u32(n) }, k, plain));
  return concat(u32(n), iv, ct);
}

async function decryptPayload(keys, packet) {
  const n = readU32(packet, 0);
  const iv = packet.subarray(4, 16);
  const ct = packet.subarray(16);
  const r = keys.recv;
  let mk;
  if (n < r.n) {
    mk = r.skipped.get(n);
    if (!mk) throw new Error('replay');
    r.skipped.delete(n);
  } else {
    if (n - r.n > CFG.MAX_GAP) throw new Error('too far');
    let chain = r.chain;
    let i = r.n;
    const newSkipped = [];
    while (i < n) {
      if (n - i > CFG.MAX_SKIP) {
        // Weit zurückliegende Schlüssel werden nicht aufgehoben, nur die Kette wird nachgezogen.
        chain = await hmac(chain, new Uint8Array([2])); i++;
        continue;
      }
      const s = await ratchetStep(chain);
      newSkipped.push([i, s.mk]);
      chain = s.next; i++;
    }
    const s = await ratchetStep(chain);
    // Erst nach erfolgreicher Entschlüsselung übernehmen
    const k = await subtle.importKey('raw', s.mk, 'AES-GCM', false, ['decrypt']);
    const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: u32(n) }, k, ct));
    wipeBytes(s.mk);
    for (const [j, key] of newSkipped) r.skipped.set(j, key);
    while (r.skipped.size > CFG.MAX_SKIP) { const first = r.skipped.keys().next().value; wipeBytes(r.skipped.get(first)); r.skipped.delete(first); }
    r.chain = s.next; r.n = n + 1;
    return plain;
  }
  const k = await subtle.importKey('raw', mk, 'AES-GCM', false, ['decrypt']);
  wipeBytes(mk);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: u32(n) }, k, ct));
}

// ---------------------------------------------------------------- Chats, Leitungen, Verbindungen
/*
 * Chat    = ein Eins-zu-eins-Chat oder eine Gruppe. Eigene Tor-Adresse, eigene Nachrichten, eigene Löschzeit.
 * Leitung = verschlüsselte Strecke zu genau EINEM anderen Gerät, mit eigener Schlüsselkette.
 *           Ein Eins-zu-eins-Chat hat eine Leitung, eine Gruppe je eine zu jedem anderen Mitglied.
 *           Gruppen-Nachrichten gehen direkt an jedes Mitglied, für jedes einzeln verschlüsselt.
 *
 * Eins-zu-eins:
 *  A: "Mein Code"    -> Kanal-Passwort -> zeigt Code A
 *  B: "Code scannen" -> Kanal-Passwort -> scannt Code A -> zeigt Code B und wartet
 *  A: scannt Code B  -> verbindet sich über Tor mit B
 *
 * Gruppe:
 *  1. Der Gründer zeigt einen Einmal-Code (Tor-Adresse, Schlüssel, Zufallsgeheimnis) auf seinem Bildschirm.
 *  2. Die neue Person scannt ihn vor Ort und gibt das Gruppen-Passwort ein. Nur wer beides hat, kann eine
 *     Leitung zum Gründer öffnen.
 *  3. Der Gründer sieht die Anfrage mit Sicherheits-Symbolen und nimmt sie an oder lehnt ab.
 *  4. Der Gründer teilt allen mit, wer in der Gruppe ist ("members"). Fehlt zwischen zwei Mitgliedern noch eine
 *     Leitung, vermittelt er je ein frisches Schlüsselpaar ("offer" -> "intro" -> "answer"). Danach reden beide
 *     direkt miteinander. Dem Gründer muss man dabei vertrauen; wer sichergehen will, vergleicht in der
 *     Mitgliederliste die Symbole. Eine schon benutzte Leitung lässt sich so nie ersetzen.
 *  Nur der Gründer kann Leute aufnehmen, entfernen und die Gruppe auflösen.
 */
const chats = new Map();     // id -> Chat
const conns = new Map();     // conn -> { conn, chat, link, trusted, fails, rx }
let shown = null;            // gerade geöffneter Chat
let setup = null;            // Eins-zu-eins-Chat, der gerade gekoppelt wird

function newChat(kind, name) {
  const el = document.createElement('div');
  el.className = 'msg-list';
  return {
    id: randId(), kind, name,
    role: null,            // Eins-zu-eins: 'A' oder 'B'
    pw: null, kp: null,
    myAddr: null, savedAddr: null, onionKey: null, opening: null,
    state: 'setup',        // setup -> (joining) -> open -> closed
    links: new Map(),
    messages: [], el, unread: 0, banner: '',
    seen: new Set(),
    rxChain: Promise.resolve(),
    lastMsgAt: Date.now(), // letzte Nachricht: bestimmt, wann sich der Chat schließt
    // nur Gruppen
    admin: false, gid: null, secret: null, alias: '', myId: null, adminId: null,
    invites: new Map(),    // eigene Einmal-Codes (nur im Arbeitsspeicher)
    offers: new Map(),     // laufende Schlüssel-Angebote an andere Mitglieder
    roster: new Map(),     // Mitglieder, zu denen noch eine Leitung fehlt: id -> Name
    removed: new Set(),    // wer gegangen ist oder entfernt wurde
  };
}

function newLink(chat, o) {
  return {
    id: randId(), chat,
    peerAddr: null, dial: false, keys: null, status: 'ok', // 'ok' | 'request' (wartet auf Aufnahme)
    memberId: null, alias: '', joinFrame: null, joinPub: null,
    active: null, verified: false, lastRx: 0, closed: false,
    outbox: new Map(),     // id -> Paket, bis zur Bestätigung
    queue: [], pumping: null,
    timer: null, delay: 8000,
    ...o,
  };
}
const okLinks = (chat) => [...chat.links.values()].filter((l) => l.status === 'ok');
const onlineCount = (chat) => okLinks(chat).filter((l) => l.active).length;
const memberLink = (chat, id) => [...chat.links.values()].find((l) => l.memberId === id);
const adminLink = (chat) => (chat.admin ? null : memberLink(chat, chat.adminId)); // Leitung zum Gründer
const memberCount = (chat) => okLinks(chat).length + chat.roster.size + 1;

async function ensureAddress(chat) {
  if (chat.myAddr) return chat.myAddr;
  if (!chat.opening) {
    chat.opening = transport.open(chat.onionKey).then((r) => {
      if (chat.state === 'closed') { transport.closeAddress(r.address).catch(() => {}); throw new Error('geschlossen'); }
      if (chat.onionKey && chat.savedAddr && r.address !== chat.savedAddr) throw new Error('Tor-Adresse konnte nicht wiederhergestellt werden');
      chat.myAddr = r.address;
      chat.onionKey = r.key || null;
      return r.address;
    }).finally(() => { chat.opening = null; });
  }
  return chat.opening;
}

function dialLink(link) {
  const chat = link.chat;
  if (link.closed || chat.state === 'closed' || !link.dial || link.active) return;
  clearTimeout(link.timer);
  // Fällt der Aufbau still aus, wird es später von selbst noch einmal versucht.
  link.timer = setTimeout(() => dialLink(link), 150000);
  ensureAddress(chat).then((local) => transport.connect(local, link.peerAddr)).catch(() => redial(link));
}
function redial(link) {
  if (link.closed || !link.dial || link.active) return;
  clearTimeout(link.timer);
  link.timer = setTimeout(() => dialLink(link), link.delay);
  // Ist die andere Seite länger weg (Handy aus, kein Netz), wird seltener versucht: höchstens alle 45 Sekunden.
  link.delay = Math.min(45000, Math.round(link.delay * 1.5));
}
function closeLink(link) {
  link.closed = true;
  clearTimeout(link.timer);
  for (const c of [...conns.values()]) if (c.link === link) dropConn(c);
  link.active = null;
  link.outbox.clear(); link.queue.length = 0;
  if (link.keys) { wipeBytes(link.keys.send.chain); wipeBytes(link.keys.recv.chain); wipeBytes(link.keys.ctl); link.keys.recv.skipped.forEach(wipeBytes); }
  link.keys = null;
  link.chat.links.delete(link.id);
}
function dropConn(c) {
  if (conns.get(c.conn) !== c) return;
  conns.delete(c.conn);
  transport.drop(c.conn).catch(() => {});
}
function linkDown(link) {
  link.active = null;
  redial(link);
  refreshState(link.chat);
}

transport.onState((ev) => {
  if (ev.state === 'connected') {
    const chat = [...chats.values(), setup].find((x) => x && x.myAddr === ev.local);
    const c = { conn: ev.conn, chat, link: null, out: !!ev.out, trusted: false, fails: 0, rx: null };
    if (!chat || chat.state === 'closed') { transport.drop(ev.conn).catch(() => {}); return; }
    const links = [...chat.links.values()];
    if (ev.out) {
      c.link = links.find((l) => l.dial && l.peerAddr === ev.peer) || null;
      if (!c.link || c.link.active) { transport.drop(ev.conn).catch(() => {}); return; }
    } else if (chat.kind === 'direct') c.link = links[0] || null;
    conns.set(ev.conn, c);
    // Noch nicht vertrauenswürdig: Hallo schicken und auf ein gültiges Paket der Gegenseite warten.
    if (c.link) {
      if (c.link.joinFrame) enqueue(c.link, { raw: c.link.joinFrame, conn: c.conn });
      enqueue(c.link, { ctl: 'hello', conn: c.conn });
    }
    setTimeout(() => {
      if (conns.get(c.conn) !== c || c.trusted) return;
      dropConn(c);
      if (c.link) redial(c.link);
    }, 60000);
  } else if (ev.state === 'disconnected') {
    const c = conns.get(ev.conn);
    if (!c) return;
    conns.delete(ev.conn);
    if (c.link && c.link.active === c.conn) linkDown(c.link);
    else if (c.link) redial(c.link);
  }
});

// Nach dem Zurückkehren in die App sofort neu verbinden, statt auf den nächsten Versuch zu warten.
function reviveLinks() {
  for (const chat of chats.values()) for (const link of chat.links.values()) {
    if (link.active && Date.now() - link.lastRx > 45000) { const c = conns.get(link.active); if (c) dropConn(c); linkDown(link); }
    if (!link.active && link.dial) { link.delay = 8000; clearTimeout(link.timer); link.timer = setTimeout(() => dialLink(link), 300); }
  }
}

// ---------------------------------------------------------------- Übertragung (Rahmen)
// Rahmen: [typ 1 Byte][...]. 0 = ganzes Paket, 1 = Anfang (Gesamtlänge 4 Byte), 2 = Fortsetzung,
// 3 = Beitrittswunsch [Code-Nummer 8 Byte][öffentlicher Schlüssel 65 Byte], 4 = Beitritt abgewiesen
async function sendPacket(packet, notify, conn) {
  const F = CFG.FRAME_BYTES;
  if (packet.length <= F) { await transport.send(concat(new Uint8Array([0]), packet), notify, conn); return; }
  await transport.send(concat(new Uint8Array([1]), u32(packet.length), packet.subarray(0, F)), false, conn);
  for (let o = F; o < packet.length; o += F) {
    const last = o + F >= packet.length;
    await transport.send(concat(new Uint8Array([2]), packet.subarray(o, o + F)), last && notify, conn);
  }
}

// Empfang je Chat strikt nacheinander, damit die Schlüsselketten nie durcheinanderkommen.
transport.onData((frame, conn) => {
  const c = conns.get(conn);
  if (!c) return;
  c.chat.rxChain = c.chat.rxChain.then(() => onFrame(frame, c)).catch(() => {});
});

async function onFrame(frame, c) {
  if (conns.get(c.conn) !== c || c.chat.state === 'closed' || frame.length < 1) return;
  const t = frame[0];
  if (!c.trusted) {
    // Noch nicht ausgewiesene Verbindungen dürfen nur kleine Einzelpakete schicken (Schutz vor Speicher-Flutung).
    if (frame.length > 8192) return rejectFrom(c);
    if (t === 3) return onJoinFrame(frame, c);
    if (t === 4) return onJoinRefused(c);
    if (t !== 0) return rejectFrom(c);
  }
  if (t === 0) return handlePacket(frame.subarray(1), c);
  if (t === 1 && frame.length >= 5) {
    const total = readU32(frame, 1);
    const part = frame.subarray(5);
    c.rx = null;
    if (total > CFG.MAX_FILE_BYTES + 65536 || part.length > total) return;
    // Wer noch nicht aufgenommen ist, darf keine großen Pakete schicken.
    if (c.link.status !== 'ok') return;
    c.rx = { buf: new Uint8Array(total), off: part.length };
    c.rx.buf.set(part, 0);
    return;
  }
  if (t === 2 && c.rx) {
    const st = c.rx, part = frame.subarray(1);
    if (st.off + part.length > st.buf.length) { c.rx = null; return; }
    st.buf.set(part, st.off); st.off += part.length;
    if (st.off === st.buf.length) { c.rx = null; return handlePacket(st.buf, c); }
  }
}

// Ungültige Daten: Verbindung nach 3 Fehlern trennen. Der Chat selbst bleibt bestehen.
function rejectFrom(c) {
  if (c.trusted) return;
  c.fails++;
  const chat = c.chat, link = c.link;
  if (chat.kind === 'direct' && link && !link.verified) {
    const txt = 'Verbindung abgelehnt: Das Kanal-Passwort ist bei euch verschieden, oder ein Fremder versucht sich einzuklinken. Bitte Chat schließen und neu beginnen.';
    if (setup === chat && currentScreen === 'screen-show') $('show-status').textContent = txt;
    setBanner(chat, txt);
  }
  if (c.fails >= 3) { dropConn(c); if (link) redial(link); }
}

// Nutzlast: [Kopf-Länge 4 Byte][Kopf JSON][Datei-Bytes]
function encodePayload(head, body) {
  const h = enc.encode(JSON.stringify(head));
  return concat(u32(h.length), h, body || new Uint8Array(0));
}
function decodePayload(plain) {
  const hl = readU32(plain, 0);
  if (hl > plain.length - 4 || hl > 65536) throw new Error('Kopf');
  const head = JSON.parse(dec.decode(plain.subarray(4, 4 + hl)));
  if (!head || typeof head !== 'object' || typeof head.type !== 'string') throw new Error('Kopf');
  return { head, body: plain.subarray(4 + hl) };
}

// Senden je Leitung strikt nacheinander. Eine langsame Leitung bremst die anderen nicht.
function enqueue(link, job) {
  if (link.closed) return;
  link.queue.push(job);
  if (!link.pumping) startPump(link);
}
function startPump(link) {
  link.pumping = pump(link).finally(() => { link.pumping = null; if (link.queue.length) startPump(link); });
}
async function pump(link) {
  await null;
  while (link.queue.length) {
    const job = link.queue.shift();
    const conn = job.conn || link.active;
    if (!conn || !link.keys) continue; // nicht verbunden: bleibt im Postausgang und wird später erneut gesendet
    try {
      if (job.raw) await transport.send(job.raw, false, conn);
      else if (job.ctl) await sendPacket(await encryptControl(link.keys, job.ctl), false, conn);
      else {
        let head = job.head;
        if (job.expires) {
          const ttl = job.expires - Date.now();
          if (ttl <= 0) { link.outbox.delete(head.id); continue; }
          head = { ...head, ttl };
        }
        const packet = await encryptPayload(link.keys, encodePayload(head, job.body));
        await persist(link.chat); // Kettenstand sichern, BEVOR gesendet wird
        await sendPacket(packet, job.notify, conn);
      }
    } catch (e) { /* bei Verbindungsabbruch wird später erneut gesendet */ }
  }
}
// Mit Bestätigung: wird wiederholt, bis die andere Seite den Empfang meldet.
function sendTracked(link, head, { body = null, notify = false, expires = 0 } = {}) {
  const p = { head: { id: randId(), ...head }, body, notify, expires };
  link.outbox.set(p.head.id, p);
  enqueue(link, p);
}
function sendOnce(link, head) { enqueue(link, { head: { id: randId(), ...head }, body: null, notify: false }); }
async function flushLink(link, ms = 4000) { if (link.pumping) await Promise.race([link.pumping, sleep(ms)]); }

async function handlePacket(packet, c) {
  const chat = c.chat;
  if (packet.length < 17) return rejectFrom(c);
  let head = null, body = null;
  let link = c.link;
  if (readU32(packet, 0) === CTL_MARK) {
    // Eingehende Verbindung in einer Gruppe: welches Mitglied ist es? Nur ein passender Schlüssel öffnet das Paket.
    for (const l of link ? [link] : okLinks(chat)) {
      if (!l.keys) continue;
      try { head = await decryptControl(l.keys, packet); link = l; break; } catch (e) { /* nächster */ }
    }
    if (!head) {
      if (link && link.status === 'request' && !link.verified) return joinFailed(c);
      return rejectFrom(c);
    }
  } else {
    if (!link || !link.keys) return rejectFrom(c);
    let plain;
    try { plain = await decryptPayload(link.keys, packet); } catch (e) { return rejectFrom(c); }
    try { ({ head, body } = decodePayload(plain)); } catch (e) { return rejectFrom(c); }
    persist(chat);
  }
  if (link.closed || chat.state === 'closed' || conns.get(c.conn) !== c) return;
  link.lastRx = Date.now();
  if (link.active !== c.conn) {
    // Gültig verschlüsselt: Diese Verbindung gehört wirklich zur anderen Seite.
    const old = conns.get(link.active);
    if (link.status === 'request' && !link.verified) {
      // Beitrittswunsch ist echt (Code und Passwort stimmen): Der Einmal-Code ist damit verbraucht.
      const code = b64(link.invite.iid);
      if (!chat.invites.has(code)) { c.link = null; return refuseJoin(c); }
      chat.invites.delete(code);
      chat.links.set(link.id, link);
    }
    c.link = link; c.trusted = true;
    link.active = c.conn;
    link.verified = true;
    if (old) dropConn(old);
    transport.promote(c.conn).catch(() => {});
    clearTimeout(link.timer);
    link.delay = 8000;
    if (!c.out) enqueue(link, { ctl: 'hello' });
    linkUp(link);
  }
  if (head.type === 'hello' || head.type === 'ping') return;
  if (typeof head.id !== 'string' || head.id.length > 40) return;
  if (head.type === 'ack') { link.outbox.delete(head.id); markDelivered(chat, link, head.id); return; }
  if (head.type === 'bye') return onBye(link);
  sendOnce(link, { type: 'ack', id: head.id });
  const key = (link.memberId || link.id) + ':' + head.id;
  if (chat.seen.has(key)) return;
  chat.seen.add(key);
  if (chat.seen.size > 4000) chat.seen.delete(chat.seen.values().next().value);
  if (chat.kind === 'group' && GROUP_CTL[head.type]) return GROUP_CTL[head.type](chat, link, head);
  if (link.status !== 'ok' || chat.state !== 'open') return;
  if (!['text', 'image', 'audio', 'file'].includes(head.type)) return;
  if (head.type === 'text' && (typeof head.text !== 'string' || head.text.length > 20000)) return;
  const ttl = Math.min(CFG.MESSAGE_TTL_MS, Math.max(1000, Number(head.ttl) || CFG.MESSAGE_TTL_MS));
  renderMessage(chat, { ...head, mine: false, link }, body, Date.now() + ttl);
  touchChat(chat);
  if (shown !== chat || currentScreen !== 'screen-chat') { chat.unread++; renderMenu(); }
  beep();
}

function linkUp(link) {
  const chat = link.chat;
  if (chat.kind === 'direct' && chat.state === 'setup') openChat(chat);
  if (chat.kind === 'direct') setBanner(chat, 'Vergleicht die Symbole. Sind sie bei euch beiden gleich, hört niemand mit.');
  if (chat.state === 'joining' && !link.asked) { link.asked = true; sendTracked(link, { type: 'join', alias: chat.alias, addr: chat.myAddr }); }
  // Unbestätigtes erneut senden
  for (const p of link.outbox.values()) if (!link.queue.includes(p)) enqueue(link, p);
  if (chat.kind === 'group' && link.status === 'ok') { sendMembers(chat, link); offerMissing(chat); }
  refreshState(chat);
}

async function onBye(link) {
  const chat = link.chat;
  if (link.status === 'request') { removeRequestCard(link); closeLink(link); return; }
  if (chat.kind === 'direct') {
    await closeChat(chat, { notify: false });
    toast(`„${chat.name}“: Dein Partner hat den Chat verlassen. Alles wurde gelöscht.`, 4000);
  } else if (chat.state === 'joining' || link === adminLink(chat)) {
    await closeChat(chat, { notify: false });
    toast(`Die Gruppe „${chat.name}“ wurde geschlossen oder du wurdest entfernt. Alles wurde gelöscht.`, 5000);
  } else memberGone(chat, link.memberId, 'hat die Gruppe verlassen');
}

// Lebenszeichen: alle 20 Sekunden. Kommt 70 Sekunden lang nichts, wird neu verbunden.
setInterval(() => {
  for (const chat of chats.values()) if (chat.kind === 'group') offerMissing(chat);
  for (const chat of chats.values()) for (const link of chat.links.values()) {
    if (!link.active) continue;
    if (Date.now() - link.lastRx > 70000) { const c = conns.get(link.active); if (c) dropConn(c); linkDown(link); continue; }
    if (!link.queue.length) enqueue(link, { ctl: 'ping' });
  }
}, 20000);

// ---------------------------------------------------------------- Eins-zu-eins koppeln
function nextChatName() {
  let n = 1;
  while ([...chats.values()].some((c) => c.name === 'Chat ' + n)) n++;
  return 'Chat ' + n;
}
function startChannelFlow(role) {
  if (!roomForChat()) return;
  show('screen-chpw');
  $('chpw').value = '';
  $('chname').value = nextChatName();
  $('chpw-error').hidden = true;
  $('chpw-btn').onclick = async () => {
    const pw = $('chpw').value;
    if (pw.trim().length < 6) { $('chpw-error').textContent = 'Bitte mindestens 6 Zeichen.'; $('chpw-error').hidden = false; return; }
    $('chpw').value = '';
    await cancelSetup();
    const chat = newChat('direct', cleanName($('chname').value) || nextChatName());
    chat.role = role; chat.pw = pw;
    chat.kp = await newKeyPair();
    setup = chat;
    if (role === 'A') showMyCode(chat, 'Mein Code', 'Lass deinen Partner diesen Code scannen. Danach scannst du seinen Code.');
    else startScan('Code des Partners scannen', (t) => onScanned(chat, t));
  };
}
async function cancelSetup() { const c = setup; setup = null; if (c && c.state === 'setup') await closeChat(c, { notify: false, silent: true }); }
function roomForChat() {
  if (chats.size < CFG.MAX_CHATS) return true;
  toast(`Höchstens ${CFG.MAX_CHATS} Chats gleichzeitig. Bitte zuerst einen schließen.`, 4000);
  return false;
}
function cleanName(s) { return String(s || '').replace(/[\p{C}\s]+/gu, ' ').trim().slice(0, 24); }

function qrPayload(chat) {
  return JSON.stringify({ s: 2, r: chat.role, a: chat.myAddr, k: b64(chat.kp.pub), t: Date.now() });
}

function renderQr(text) {
  const qr = qrcode(0, 'M');
  qr.addData(text, 'Byte');
  qr.make();
  const n = qr.getModuleCount();
  const quiet = 2;
  let path = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) path += `M${c + quiet},${r + quiet}h1v1h-1z`;
  const size = n + quiet * 2;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
}

transport.onProgress((p) => {
  if (p >= 100) return;
  const txt = `Anonyme Verbindung wird aufgebaut … ${p} %`;
  // Steht der Code schon da, darf eine verspätete Meldung ihn nicht wieder als "im Aufbau" ausgeben.
  if (currentScreen === 'screen-show' && setup && !setup.myAddr) $('show-status').textContent = txt;
  if (currentScreen === 'screen-invite' && shown && !shown.myAddr) $('invite-status').textContent = txt;
});

async function showMyCode(chat, title, hint) {
  show('screen-show');
  $('show-title').textContent = title;
  $('show-hint').textContent = hint;
  $('qr-box').innerHTML = '';
  $('show-next').hidden = true;
  $('show-status').textContent = 'Anonyme Verbindung wird aufgebaut …';
  try {
    await ensureAddress(chat);
  } catch (e) {
    $('show-status').textContent = 'Tor konnte nicht starten: ' + (e && e.message ? e.message : e);
    return;
  }
  if (setup !== chat || chat.state !== 'setup') return;
  $('qr-box').innerHTML = renderQr(qrPayload(chat));
  if (chat.role === 'A') {
    $('show-status').textContent = 'Code ist 10 Minuten gültig.';
    $('show-next').hidden = false;
    $('show-next').onclick = () => startScan('Code des Partners scannen', (t) => onScanned(chat, t));
  } else {
    $('show-status').textContent = 'Warte, bis dein Partner diesen Code scannt …';
  }
  setTimeout(() => {
    if (setup === chat && chat.state === 'setup' && currentScreen === 'screen-show') {
      $('qr-box').innerHTML = '';
      $('show-status').textContent = 'Der Code ist abgelaufen. Bitte neu beginnen.';
      $('show-next').hidden = true;
    }
  }, CFG.QR_TTL_MS);
}

async function onScanned(chat, text) {
  if (text.startsWith(INVITE_PREFIX)) { toast('Das ist ein Gruppen-Code. Bitte im Menü „Gruppe beitreten“ wählen.', 4500); return false; }
  let d;
  try { d = JSON.parse(text); } catch (e) { d = null; }
  if (d && d.s === 1) { toast('Dein Partner hat noch eine alte Version von UKI CHAT. Bitte beide aktualisieren.', 5000); return false; }
  if (!d || d.s !== 2 || !ADDR.test(d.a) || !d.k || !d.r) { toast('Das ist kein gültiger Code dieser App.'); return false; }
  if (Math.abs(Date.now() - d.t) > CFG.QR_TTL_MS + 60000) { toast('Dieser Code ist abgelaufen, oder die Uhrzeit ist bei einem Handy falsch.', 4000); return false; }
  if (setup !== chat) return false;
  if (d.r === chat.role) { toast(chat.role === 'A' ? 'Bitte den Code deines Partners scannen, nicht deinen eigenen.' : 'Dein Partner muss zuerst „Mein Code“ öffnen.'); return false; }
  let theirPub;
  try { theirPub = unb64(d.k); } catch (e) { toast('Ungültiger Code.'); return false; }
  if (theirPub.length !== 65) { toast('Ungültiger Code.'); return false; }
  let keys;
  try {
    keys = await deriveChannelKeys(chat.kp.priv, chat.kp.pub, theirPub, chat.pw, chat.role === 'A');
  } catch (e) {
    toast('Fehler: ' + (e && e.message ? e.message : e));
    return false;
  }
  if (setup !== chat) return false;
  chat.pw = null; // Kanal-Passwort wird nicht mehr gebraucht
  const link = newLink(chat, { peerAddr: d.a, dial: chat.role === 'A', keys });
  chat.links.set(link.id, link);
  if (chat.role === 'B') showMyCode(chat, 'Dein Code', 'Jetzt scannt dein Partner diesen Code.');
  else { openChat(chat); dialLink(link); }
  return true;
}

// ---------------------------------------------------------------- Gruppen
const INVITE_PREFIX = 'UKIG2.';
const ADDR = native ? /^[a-z2-7]{56}\.onion$/ : /^(test[a-z0-9]+\.local|[a-z2-7]{56}\.onion)$/;
const ALIAS_WORDS = ['Fuchs', 'Eule', 'Wolf', 'Falke', 'Luchs', 'Otter', 'Rabe', 'Dachs', 'Biber', 'Panda', 'Tiger', 'Delfin', 'Igel', 'Adler', 'Koala', 'Gecko'];
function randomAlias() { const r = rand(2); return ALIAS_WORDS[r[0] % ALIAS_WORDS.length] + ' ' + (10 + (r[1] % 90)); }

function b64url(bytes) { return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64url(s) { return unb64(s.replace(/-/g, '+').replace(/_/g, '/')); }
// Einmal-Code: [Adresslänge][Adresse][Schlüssel 65][Nummer 8][Geheimnis 16][Ablauf in Sekunden 4]
function encodeInvite(addr, inv) {
  const a = enc.encode(addr);
  return INVITE_PREFIX + b64url(concat(new Uint8Array([a.length]), a, inv.kp.pub, inv.iid, inv.secret, u32(Math.floor(inv.expires / 1000))));
}
function decodeInvite(text) {
  const m = String(text).replace(/\s+/g, '').match(/UKIG2\.([A-Za-z0-9_-]+)/);
  if (!m) return null;
  try {
    const b = unb64url(m[1]);
    const n = b[0];
    if (b.length !== 1 + n + 65 + 8 + 16 + 4) return null;
    let o = 1;
    const take = (k) => b.slice(o, (o += k));
    const addr = dec.decode(take(n));
    if (!ADDR.test(addr)) return null;
    return { addr, pub: take(65), iid: take(8), secret: take(16), expires: readU32(take(4), 0) * 1000 };
  } catch (e) { return null; }
}
const joinPw = (pw, secret) => pw.normalize('NFC') + '\n' + b64(secret);

function startGroupCreate() {
  if (!roomForChat()) return;
  show('screen-group-new');
  $('gn-name').value = ''; $('gn-alias').value = randomAlias(); $('gn-pw').value = '';
  $('gn-error').hidden = true;
}
function formError(id, text) { $(id).textContent = text; $(id).hidden = false; }
async function createGroup() {
  const name = cleanName($('gn-name').value), alias = cleanName($('gn-alias').value), pw = $('gn-pw').value;
  if (!name) return formError('gn-error', 'Bitte einen Gruppennamen eingeben.');
  if (!alias) return formError('gn-error', 'Bitte einen Spitznamen eingeben.');
  if (pw.trim().length < 6) return formError('gn-error', 'Das Gruppen-Passwort braucht mindestens 6 Zeichen.');
  $('gn-pw').value = '';
  const chat = newChat('group', name);
  Object.assign(chat, { admin: true, alias, pw, gid: randId(), secret: rand(32), myId: randId() });
  chat.adminId = chat.myId;
  openChat(chat);
  showInvite(chat);
}

async function showInvite(chat) {
  if (!chat.admin) return;
  if (memberCount(chat) >= CFG.MAX_MEMBERS) { toast(`Eine Gruppe hat höchstens ${CFG.MAX_MEMBERS} Mitglieder.`); return; }
  show('screen-invite');
  $('invite-qr').innerHTML = ''; $('invite-new').disabled = true;
  $('invite-status').textContent = 'Anonyme Verbindung wird aufgebaut …';
  try { await ensureAddress(chat); } catch (e) { $('invite-status').textContent = 'Tor konnte nicht starten: ' + (e && e.message ? e.message : e); return; }
  const inv = { iid: rand(8), secret: rand(16), kp: await newKeyPair(), expires: Date.now() + CFG.INVITE_TTL_MS, fails: 0 };
  if (chat.state !== 'open') return;
  chat.invites.set(b64(inv.iid), inv);
  if (shown !== chat || currentScreen !== 'screen-invite') return;
  $('invite-qr').innerHTML = renderQr(encodeInvite(chat.myAddr, inv));
  $('invite-new').disabled = false;
  $('invite-status').textContent = `Nur für eine Person, gültig bis ${fmtTime(inv.expires)}. Lass UKI CHAT so lange geöffnet.`;
}
function startGroupJoin() {
  if (!roomForChat()) return;
  show('screen-group-join');
  $('gj-alias').value = randomAlias(); $('gj-pw').value = '';
  $('gj-error').hidden = true;
}
function joinFields() {
  const alias = cleanName($('gj-alias').value), pw = $('gj-pw').value;
  $('gj-error').hidden = true;
  if (!alias) { formError('gj-error', 'Bitte einen Spitznamen eingeben.'); return null; }
  if (pw.trim().length < 6) { formError('gj-error', 'Bitte zuerst das Gruppen-Passwort eingeben (mindestens 6 Zeichen).'); return null; }
  return { alias, pw };
}
function joinByScan() {
  const f = joinFields();
  if (f) startScan('Gruppen-Code scannen', (t) => joinGroup(t, f));
}
async function joinGroup(text, { alias, pw }) {
  const d = decodeInvite(text);
  if (!d) { toast('Das ist kein gültiger Gruppen-Code.'); return false; }
  if (Date.now() > d.expires) { toast('Dieser Gruppen-Code ist abgelaufen. Bitte einen neuen zeigen lassen.', 4000); return false; }
  $('gj-pw').value = '';
  const chat = newChat('group', 'Gruppe');
  chat.alias = alias;
  const kp = await newKeyPair();
  const keys = await deriveChannelKeys(kp.priv, kp.pub, d.pub, joinPw(pw, d.secret), true, 'uki-gruppe-v1');
  const link = newLink(chat, { peerAddr: d.addr, dial: true, keys, joinFrame: concat(new Uint8Array([3]), d.iid, kp.pub) });
  chat.links.set(link.id, link);
  chat.state = 'joining';
  chats.set(chat.id, chat);
  setBanner(chat, 'Sicherheits-Symbole: ' + keys.fingerprint + '. Beim Gründer müssen dieselben stehen.');
  addSys(chat, 'Anfrage wird über Tor geschickt. Der Gründer muss dich noch aufnehmen.');
  showChat(chat);
  dialLink(link);
  return true;
}

// Gründer: Jemand meldet sich mit einem Einmal-Code.
async function onJoinFrame(frame, c) {
  const chat = c.chat;
  if (c.link || !chat.admin || chat.state !== 'open' || frame.length !== 1 + 8 + 65) return rejectFrom(c);
  const iid = b64(frame.subarray(1, 9)), pub = frame.slice(9), pubText = b64(pub);
  // Dieselbe Person verbindet sich erneut (z. B. nach einem Funkloch).
  const known = [...chat.links.values()].find((l) => l.joinPub === pubText);
  if (known) { c.link = known; return; }
  const inv = chat.invites.get(iid);
  if (!inv || Date.now() > inv.expires) return refuseJoin(c);
  let keys;
  try { keys = await deriveChannelKeys(inv.kp.priv, inv.kp.pub, pub, joinPw(chat.pw, inv.secret), false, 'uki-gruppe-v1'); } catch (e) { return refuseJoin(c); }
  c.link = newLink(chat, { keys, status: 'request', joinPub: pubText, invite: inv });
}
function refuseJoin(c) {
  transport.send(new Uint8Array([4]), false, c.conn).catch(() => {}).then(() => sleep(1500)).then(() => dropConn(c));
}
function joinFailed(c) {
  const inv = c.link.invite;
  // Falsches Passwort: Nach 3 Versuchen wird der Einmal-Code ungültig.
  if (inv && ++inv.fails >= 3) c.chat.invites.delete(b64(inv.iid));
  c.link = null;
  refuseJoin(c);
}
async function onJoinRefused(c) {
  const chat = c.chat;
  if (chat.state !== 'joining' || !c.link || c.link.verified) return;
  await closeChat(chat, { notify: false });
  toast('Beitritt nicht möglich: Passwort falsch, oder der Code ist abgelaufen oder schon benutzt.', 6000);
}

function requestCard(chat, link) {
  removeRequestCard(link);
  const el = document.createElement('div');
  el.className = 'msg request';
  const p = document.createElement('p');
  p.textContent = `„${link.alias}“ möchte in die Gruppe. Vergleicht am besten kurz diese Symbole, sie müssen bei beiden gleich sein:`;
  const fp = document.createElement('div'); fp.className = 'fp-big'; fp.textContent = link.keys.fingerprint;
  const row = document.createElement('div'); row.className = 'row';
  const no = document.createElement('button'); no.className = 'small-btn'; no.textContent = 'Ablehnen';
  const yes = document.createElement('button'); yes.className = 'small-btn primary'; yes.textContent = 'Aufnehmen';
  no.onclick = () => denyJoin(chat, link);
  yes.onclick = () => acceptJoin(chat, link);
  row.append(no, yes); el.append(p, fp, row);
  chat.el.appendChild(el);
  link.card = el;
  scrollDown(chat);
}
function removeRequestCard(link) { if (link.card) { link.card.remove(); link.card = null; } }

function acceptJoin(chat, link) {
  if (link.closed || link.status !== 'request') return;
  if (memberCount(chat) >= CFG.MAX_MEMBERS) { toast(`Eine Gruppe hat höchstens ${CFG.MAX_MEMBERS} Mitglieder.`); return; }
  const members = memberList(chat);
  removeRequestCard(link);
  link.status = 'ok';
  link.memberId = randId();
  link.invite = null;
  sendTracked(link, { type: 'welcome', gid: chat.gid, name: chat.name, secret: b64(chat.secret), you: link.memberId, founder: { id: chat.myId, alias: chat.alias }, members });
  addSys(chat, `„${link.alias}“ ist jetzt in der Gruppe.`);
  touchChat(chat);
  refreshState(chat);
  for (const l of okLinks(chat)) sendMembers(chat, l);
}
async function denyJoin(chat, link) {
  removeRequestCard(link);
  sendOnce(link, { type: 'deny' });
  await flushLink(link); await sleep(500);
  closeLink(link);
}

const isId = (s) => typeof s === 'string' && /^[A-Za-z0-9]{1,40}$/.test(s);
const isPub = (s) => typeof s === 'string' && s.length < 100;
const GROUP_CTL = {
  // an den Gründer: Wer bin ich, wo bin ich erreichbar
  join(chat, link, h) {
    if (!chat.admin || link.status !== 'request' || !ADDR.test(h.addr) || link.alias) return;
    link.alias = uniqueAlias(chat, h.alias); link.peerAddr = h.addr;
    requestCard(chat, link);
    if (currentScreen === 'screen-invite' && shown === chat) showChat(chat);
    else if (shown !== chat || currentScreen !== 'screen-chat') { chat.unread++; renderMenu(); toast(`„${chat.name}“: Jemand möchte beitreten.`); }
    beep();
  },
  deny(chat) {
    if (chat.state !== 'joining') return;
    closeChat(chat, { notify: false }).then(() => toast('Deine Anfrage wurde abgelehnt.', 5000));
  },
  welcome(chat, link, h) {
    if (chat.state !== 'joining' || !isId(h.gid) || !isId(h.you) || !h.founder || !isId(h.founder.id) || !Array.isArray(h.members)) return;
    let secret;
    try { secret = unb64(h.secret); } catch (e) { return; }
    if (secret.length !== 32) return;
    Object.assign(chat, { gid: h.gid, name: cleanName(h.name) || 'Gruppe', secret, myId: h.you, adminId: h.founder.id });
    link.memberId = h.founder.id; link.alias = uniqueAlias(chat, h.founder.alias);
    link.joinFrame = null;
    learnMembers(chat, h.members);
    chat.state = 'open';
    setBanner(chat, 'Die Sicherheits-Symbole jedes Mitglieds stehen in der Mitgliederliste.');
    addSys(chat, `Du bist jetzt in der Gruppe „${chat.name}“. ${TTL_TEXT}`);
    touchChat(chat);
    keepAwake();
    offerMissing(chat);
    refreshState(chat);
  },
  // Abgleich, wer in der Gruppe ist. Das zählt nur, wenn es vom Gründer kommt.
  members(chat, link, h) {
    if (link !== adminLink(chat) || chat.state !== 'open') return;
    if (Array.isArray(h.removed)) for (const id of h.removed.slice(0, 200)) if (isId(id) && id !== chat.myId) memberGone(chat, id, 'ist nicht mehr in der Gruppe');
    learnMembers(chat, h.list);
    offerMissing(chat);
    refreshState(chat);
  },
  // Mitglied A -> Gründer -> Mitglied B: frischer Schlüssel für die gemeinsame Leitung
  offer(chat, link, h) {
    const to = isId(h.to) && memberLink(chat, h.to);
    if (!chat.admin || link.status !== 'ok' || !to || to === link || to.status !== 'ok' || !isPub(h.pub)) return;
    sendTracked(to, { type: 'intro', from: link.memberId, alias: link.alias, addr: link.peerAddr, pub: h.pub });
  },
  async intro(chat, link, h) {
    if (link !== adminLink(chat) || chat.state !== 'open' || !isId(h.from) || h.from === chat.myId || h.from === chat.adminId || chat.removed.has(h.from) || !ADDR.test(h.addr) || !isPub(h.pub)) return;
    const old = memberLink(chat, h.from);
    if (old && old.verified) return; // eine schon benutzte Leitung wird nie ersetzt
    if (!old && !chat.roster.has(h.from) && memberCount(chat) >= CFG.MAX_MEMBERS) return;
    const kp = await newKeyPair();
    const keys = await deriveMemberKeys(chat, kp, h.pub, false);
    const l = newLink(chat, { memberId: h.from, alias: old ? old.alias : aliasFor(chat, h.from, h.alias), peerAddr: h.addr, keys });
    if (old) { l.outbox = new Map(old.outbox); closeLink(old); } // noch nicht zugestellte Nachrichten mitnehmen
    addMemberLink(chat, l, !old);
    sendTracked(link, { type: 'answer', to: h.from, pub: b64(kp.pub), re: h.pub });
  },
  async answer(chat, link, h) {
    if (link.status !== 'ok' || !isPub(h.pub) || !isPub(h.re)) return;
    if (chat.admin) { // der Gründer reicht die Antwort nur weiter
      const to = isId(h.to) && memberLink(chat, h.to);
      if (to && to !== link && to.status === 'ok') sendTracked(to, { type: 'answer', from: link.memberId, addr: link.peerAddr, pub: h.pub, re: h.re });
      return;
    }
    const off = isId(h.from) && chat.offers.get(h.from);
    if (link !== adminLink(chat) || !off || !off.kp || b64(off.kp.pub) !== h.re || !ADDR.test(h.addr) || memberLink(chat, h.from)) return;
    const keys = await deriveMemberKeys(chat, off.kp, h.pub, true);
    const l = newLink(chat, { memberId: h.from, alias: aliasFor(chat, h.from), peerAddr: h.addr, dial: true, keys });
    addMemberLink(chat, l, true);
    dialLink(l);
  },
  gone(chat, link, h) {
    if (link === adminLink(chat) && isId(h.member) && h.member !== chat.adminId) memberGone(chat, h.member, 'ist nicht mehr in der Gruppe');
  },
};
function deriveMemberKeys(chat, kp, theirPubText, first) {
  const pub = unb64(theirPubText);
  if (pub.length !== 65) throw new Error('Schlüssel');
  return deriveChannelKeys(kp.priv, kp.pub, pub, chat.gid + '\n' + b64(chat.secret), first, 'uki-mitglied-v1');
}
function addMemberLink(chat, l, isNew) {
  chat.links.set(l.id, l);
  chat.roster.delete(l.memberId); chat.offers.delete(l.memberId);
  if (isNew) addSys(chat, `„${l.alias}“ ist in der Gruppe.`);
  persist(chat); refreshState(chat);
}
// Doppelte Namen unterscheidbar machen, damit sich niemand als ein anderer ausgibt.
function uniqueAlias(chat, alias) {
  const base = cleanName(alias) || 'Gast';
  const names = new Set([chat.alias, ...[...chat.links.values()].map((l) => l.alias), ...chat.roster.values()].map((s) => s.toLowerCase()));
  let out = base;
  for (let i = 2; names.has(out.toLowerCase()); i++) out = `${base} (${i})`;
  return out;
}
const aliasFor = (chat, id, alias) => (chat.roster.has(id) ? chat.roster.get(id) : uniqueAlias(chat, alias));

const memberList = (chat) => okLinks(chat).map((l) => ({ id: l.memberId, alias: l.alias }));
function sendMembers(chat, link) {
  if (!chat.admin || !link.active || chat.state !== 'open') return; // sonst beim nächsten Verbinden
  sendOnce(link, { type: 'members', list: memberList(chat).filter((m) => m.id !== link.memberId), removed: [...chat.removed] });
}
function learnMembers(chat, list) {
  if (!Array.isArray(list)) return;
  for (const m of list.slice(0, CFG.MAX_MEMBERS)) {
    if (!m || !isId(m.id) || m.id === chat.myId || chat.removed.has(m.id) || memberLink(chat, m.id) || chat.roster.has(m.id)) continue;
    if (memberCount(chat) < CFG.MAX_MEMBERS) chat.roster.set(m.id, uniqueAlias(chat, m.alias));
  }
}
// Fehlende Leitungen anbieten. Damit nicht beide gleichzeitig anfangen, beginnt immer die kleinere Mitglieds-Nummer.
async function offerMissing(chat) {
  const admin = adminLink(chat);
  if (chat.state !== 'open' || !admin || !admin.active) return;
  for (const id of [...chat.roster.keys()]) {
    if (!(chat.myId < id)) continue;
    const off = chat.offers.get(id);
    if (off && Date.now() - off.at < 120000) continue;
    const entry = { at: Date.now(), kp: null };
    chat.offers.set(id, entry);
    entry.kp = await newKeyPair();
    if (chat.offers.get(id) === entry) sendTracked(admin, { type: 'offer', to: id, pub: b64(entry.kp.pub) });
  }
}
function memberGone(chat, id, text) {
  const link = memberLink(chat, id);
  if (chat.removed.has(id)) return;
  const alias = link ? link.alias : chat.roster.get(id);
  chat.removed.add(id);
  chat.roster.delete(id); chat.offers.delete(id);
  if (link) {
    // Wer geht, dessen Nachrichten verschwinden auch bei den anderen.
    chat.messages = chat.messages.filter((m) => { if (m.from !== id) return true; destroyMessage(m); return false; });
    closeLink(link);
  }
  if (chat.admin) for (const l of okLinks(chat)) sendTracked(l, { type: 'gone', member: id });
  if (alias) addSys(chat, `„${alias}“ ${text}. Diese Nachrichten wurden gelöscht.`);
  persist(chat); refreshState(chat);
}
async function removeMember(chat, link) {
  if (!window.confirm(`„${link.alias}“ aus der Gruppe entfernen?`)) return;
  sendOnce(link, { type: 'bye' });
  await flushLink(link); await sleep(300);
  if (!link.closed) memberGone(chat, link.memberId, 'wurde entfernt');
}

function renderMembers() {
  const chat = shown;
  if (!chat || chat.kind !== 'group') return;
  $('members-title').textContent = chat.name;
  $('members-invite').hidden = !chat.admin;
  const list = $('members-list');
  list.innerHTML = '';
  const add = (name, sub, link) => {
    const el = document.createElement('div'); el.className = 'info-card member';
    const t = document.createElement('div'); t.className = 'grow';
    const b = document.createElement('b'); b.textContent = name;
    const s = document.createElement('div'); s.className = 'muted small'; s.textContent = sub;
    t.append(b, s);
    if (link) { const f = document.createElement('div'); f.className = 'fp-line'; f.textContent = link.keys.fingerprint; t.append(f); }
    el.append(t);
    if (link && chat.admin) {
      const r = document.createElement('button'); r.className = 'small-btn'; r.textContent = 'Entfernen';
      r.onclick = () => removeMember(chat, link); el.append(r);
    }
    list.append(el);
  };
  add(chat.alias + ' (du)', chat.admin ? 'Gründer' : 'Mitglied');
  for (const l of okLinks(chat)) add(l.alias, (l.memberId === chat.adminId ? 'Gründer · ' : '') + (l.active ? 'verbunden' : 'gerade nicht verbunden'), l);
  for (const alias of chat.roster.values()) add(alias, 'Verbindung wird vorbereitet …');
}

// ---------------------------------------------------------------- Chat-Oberfläche
const TTL_TEXT = 'Nachrichten löschen sich nach 60 Minuten. Der Chat schließt sich 12 Stunden nach der letzten Nachricht.';
function keepAwake() { if (native && native.keepAwake) native.keepAwake().catch(() => {}); }
function setBanner(chat, text) { chat.banner = text; if (shown === chat) { $('chat-banner').textContent = text; $('chat-banner').hidden = !text; } }

function stateOf(chat) {
  if (chat.state === 'joining') {
    const l = [...chat.links.values()][0];
    return { text: l && l.active ? 'wartet auf Aufnahme …' : 'verbinde …', warn: true };
  }
  if (chat.kind === 'group') {
    const all = okLinks(chat).length;
    if (!all) return { text: 'noch keine Mitglieder', warn: true };
    const on = onlineCount(chat);
    return { text: `${on} von ${all} verbunden`, warn: !on };
  }
  const l = okLinks(chat)[0];
  if (l && l.active) return { text: 'verbunden', warn: false };
  return { text: l && l.verified ? 'getrennt, verbinde neu …' : 'verbinde …', warn: true };
}
function refreshState(chat) {
  if (shown === chat) {
    const st = stateOf(chat);
    $('chat-state').textContent = chat.state === 'open' ? `${st.text} · bis ${fmtTime(chatDeadline(chat))}` : st.text;
    $('chat-state').classList.toggle('warn', st.warn);
    $('chat-title').textContent = chat.name;
    if (currentScreen === 'screen-members') renderMembers();
  }
  renderMenu();
}

function openChat(chat, { restored = false } = {}) {
  chat.state = 'open';
  chat.kp = null;
  if (setup === chat) setup = null;
  if (!restored) chat.lastMsgAt = Date.now();
  chats.set(chat.id, chat);
  if (restored) {
    addSys(chat, 'Chat wiederhergestellt. Frühere Nachrichten wurden nicht gespeichert.');
    refreshState(chat);
  } else {
    if (chat.kind === 'direct') setBanner(chat, 'Vergleicht die Symbole. Sind sie bei euch beiden gleich, hört niemand mit.');
    else setBanner(chat, 'Die Sicherheits-Symbole jedes Mitglieds stehen in der Mitgliederliste.');
    addSys(chat, (chat.kind === 'group' ? `Gruppe „${chat.name}“ erstellt. ` : 'Chat geöffnet. ') + TTL_TEXT);
    if (isUnlocked) showChat(chat);
    keepAwake();
  }
  persist(chat);
}

function showChat(chat) {
  shown = chat;
  chat.unread = 0;
  const box = $('messages');
  box.textContent = ''; box.appendChild(chat.el);
  $('emoji-panel').hidden = true;
  const direct = chat.kind === 'direct';
  $('chat-members').hidden = direct;
  $('chat-fp').hidden = !direct;
  const l = okLinks(chat)[0];
  $('chat-fp').textContent = direct && l && l.keys ? 'Symbole: ' + l.keys.fingerprint : '';
  setBanner(chat, chat.banner);
  backStack.length = 0;
  show('screen-chat', { push: false });
  refreshState(chat);
  scrollDown(chat);
}
function leaveChatView() { stopRecording(true); shown = null; $('messages').textContent = ''; $('input').value = ''; autoGrow(); goMenu(); }

function renderMenu() {
  if (currentScreen !== 'screen-menu') return;
  const box = $('chat-list');
  box.textContent = '';
  $('chat-list-head').hidden = !chats.size;
  for (const chat of [...chats.values()].sort((a, b) => b.lastMsgAt - a.lastMsgAt)) {
    const st = stateOf(chat);
    const b = document.createElement('button');
    b.className = 'tile chat-tile'; b.dataset.chat = chat.id;
    const ic = document.createElement('span'); ic.className = 'avatar' + (chat.kind === 'group' ? ' group' : '');
    ic.textContent = [...chat.name][0] || '?';
    const t = document.createElement('span'); t.className = 'grow';
    const n = document.createElement('b'); n.textContent = chat.name;
    const s = document.createElement('span'); s.className = 'state' + (st.warn ? ' warn' : ''); s.textContent = (chat.kind === 'group' ? 'Gruppe · ' : '') + st.text;
    t.append(n, document.createElement('br'), s);
    b.append(ic, t);
    if (chat.unread) { const u = document.createElement('span'); u.className = 'badge'; u.textContent = chat.unread > 99 ? '99+' : chat.unread; b.append(u); }
    b.onclick = () => showChat(chat);
    box.append(b);
  }
}

// ---------------------------------------------------------------- Lebensdauer
// Nachrichten: höchstens 60 Minuten. Chat: bleibt offen, solange geschrieben wird, und schließt sich
// 12 Stunden nach der letzten Nachricht von selbst, auf allen Handys, auch wenn eines offline ist.
function chatDeadline(chat) { return chat.lastMsgAt + CFG.CHANNEL_IDLE_MS; }
function touchChat(chat) {
  if (chat.state !== 'open') return;
  chat.lastMsgAt = Date.now();
  refreshState(chat);
  persist(chat);
}
setInterval(() => {
  const now = Date.now();
  for (const chat of [...chats.values()]) {
    if (chat.state === 'open' && now >= chatDeadline(chat)) {
      closeChat(chat, { notify: true }).then(() => toast(`„${chat.name}“ wurde nach 12 Stunden ohne Nachricht geschlossen und gelöscht.`, 5000));
      continue;
    }
    chat.messages = chat.messages.filter((m) => { if (m.expires > now) return true; destroyMessage(m); return false; });
    // Auch nicht zugestellte Nachrichten verschwinden nach 60 Minuten aus dem Postausgang.
    for (const l of chat.links.values()) for (const [id, p] of l.outbox) if (p.expires && p.expires <= now) l.outbox.delete(id);
    for (const [id, inv] of chat.invites) if (inv.expires <= now) chat.invites.delete(id);
  }
}, 5000);

// ---------------------------------------------------------------- Tresor: offene Chats überstehen einen Neustart
/*
 * Damit ein Chat 12 Stunden hält, auch wenn das Handy die App im Hintergrund beendet, wird NUR der
 * Zustand (Schlüssel, Tor-Adresse, Namen, Ablaufzeit) verschlüsselt im privaten App-Speicher abgelegt,
 * je Chat eine eigene Datei. Verschlüsselt mit einem Schlüssel aus dem Login-Passwort, der nie gespeichert
 * wird. Ohne Passwort ist die Datei wertlos. Nachrichten werden NICHT gespeichert. Läuft ein Chat ab,
 * löscht Android die Datei per Wecker, auch wenn die App gar nicht läuft.
 */
const stateAad = (id) => enc.encode('uki-state-v2:' + id);
const store = native ? {
  save: (id, data, expires) => native.saveState({ id, data, expires }),
  load: () => native.loadStates().then((r) => (r && r.items) || []),
  clear: (id) => native.clearState(id ? { id } : {}),
} : {
  // Browser-Testmodus
  save: async (id, data, expires) => { try { sessionStorage.setItem('uki.state.' + id, JSON.stringify({ data, expires })); } catch (e) { /* ignore */ } },
  load: async () => {
    const out = [];
    for (const k of Object.keys(sessionStorage)) {
      if (!k.startsWith('uki.state.')) continue;
      const o = JSON.parse(sessionStorage.getItem(k));
      if (o.expires > Date.now()) out.push({ id: k.slice(10), data: o.data });
    }
    return out;
  },
  clear: async (id) => { for (const k of Object.keys(sessionStorage)) if (id ? k === 'uki.state.' + id : k.startsWith('uki.state')) sessionStorage.removeItem(k); },
};

let saveChain = Promise.resolve();
function persist(chat) {
  saveChain = saveChain.then(async () => {
    if (!vaultKey || chat.state !== 'open' || !chats.has(chat.id)) return;
    const st = {
      v: 2, kind: chat.kind, role: chat.role, name: chat.name, last: chat.lastMsgAt,
      addr: chat.myAddr || chat.savedAddr,
      okey: chat.kind === 'group' || chat.role === 'B' ? chat.onionKey : null,
      g: chat.kind === 'group' ? {
        admin: chat.admin, gid: chat.gid, secret: b64(chat.secret), alias: chat.alias, myId: chat.myId, adminId: chat.adminId,
        pw: chat.pw, roster: [...chat.roster], removed: [...chat.removed],
      } : null,
      links: okLinks(chat).filter((l) => l.keys).map((l) => ({
        peer: l.peerAddr, dial: l.dial, member: l.memberId, alias: l.alias, verified: l.verified, fp: l.keys.fingerprint,
        s: { c: b64(l.keys.send.chain), n: l.keys.send.n },
        r: { c: b64(l.keys.recv.chain), n: l.keys.recv.n, sk: [...l.keys.recv.skipped].map(([n, mk]) => [n, b64(mk)]) },
        ctl: b64(l.keys.ctl),
      })),
    };
    const iv = rand(12);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: stateAad(chat.id) }, vaultKey, enc.encode(JSON.stringify(st))));
    if (chat.state !== 'open') return;
    await store.save(chat.id, b64(concat(iv, ct)), chatDeadline(chat));
  }).catch(() => {});
  return saveChain;
}
async function clearSavedState(id) {
  await saveChain;
  try { await store.clear(id); } catch (e) { /* ignore */ }
}

let restored = false;
async function restoreChats() {
  if (restored || !vaultKey) return;
  restored = true;
  let items = [];
  try { items = await store.load(); } catch (e) { return; }
  for (const { id, data } of items) {
    if (chats.has(id)) continue;
    let st = null;
    try {
      const raw = unb64(data);
      const plain = await subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: stateAad(id) }, vaultKey, raw.subarray(12));
      st = JSON.parse(dec.decode(new Uint8Array(plain)));
    } catch (e) { st = null; }
    if (!st || st.v !== 2 || st.last + CFG.CHANNEL_IDLE_MS <= Date.now()) { await clearSavedState(id); continue; }
    const chat = newChat(st.kind, st.name);
    Object.assign(chat, { id, role: st.role, savedAddr: st.okey ? st.addr : null, onionKey: st.okey || null, lastMsgAt: st.last });
    if (st.g) Object.assign(chat, { admin: st.g.admin, gid: st.g.gid, secret: unb64(st.g.secret), alias: st.g.alias, myId: st.g.myId, adminId: st.g.adminId, pw: st.g.pw, roster: new Map(st.g.roster), removed: new Set(st.g.removed) });
    for (const l of st.links) {
      const keys = {
        send: { chain: unb64(l.s.c), n: l.s.n },
        recv: { chain: unb64(l.r.c), n: l.r.n, skipped: new Map(l.r.sk.map(([n, mk]) => [n, unb64(mk)])) },
        ctl: unb64(l.ctl), ctlSeen: new Map(), fingerprint: l.fp,
      };
      // Sicherheitsabstand: Falls die App kurz vor dem Speichern beendet wurde, nie einen Zähler doppelt verwenden.
      for (let i = 0; i < 16; i++) { keys.send.chain = await hmac(keys.send.chain, new Uint8Array([2])); keys.send.n++; }
      const link = newLink(chat, { peerAddr: l.peer, dial: l.dial, memberId: l.member, alias: l.alias, verified: l.verified, keys });
      chat.links.set(link.id, link);
    }
    openChat(chat, { restored: true });
    ensureAddress(chat).then(() => { persist(chat); for (const l of chat.links.values()) dialLink(l); })
      .catch(() => addSys(chat, 'Die anonyme Verbindung konnte nicht wiederhergestellt werden. Bitte den Chat neu aufbauen.'));
  }
}

// ---------------------------------------------------------------- Nachrichten
function addSys(chat, text) {
  const el = document.createElement('div');
  el.className = 'msg sys';
  el.textContent = text;
  chat.el.appendChild(el);
  scrollDown(chat);
}
function scrollDown(chat) { if (shown === chat) { const m = $('messages'); m.scrollTop = m.scrollHeight; } }
function fmtTime(ts) { const d = new Date(ts); return d.toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' }); }
function destroyMessage(m) {
  m.urls.forEach((u) => { if ($('viewer-img').src === u) closeViewer(); URL.revokeObjectURL(u); });
  m.el.remove();
}
function aliasColor(id) { let h = 0; for (const c of String(id)) h = (h * 31 + c.charCodeAt(0)) % 360; return `hsl(${h} 80% 72%)`; }

const EMOJI_ONLY = /^(\p{Extended_Pictographic}|\p{Emoji_Component}|‍|️|\s){1,12}$/u;

function fileLink(m, body, url) {
  const a = document.createElement('a');
  a.href = url; a.download = (m.name || 'Dokument').replace(/[\\/]/g, '_');
  a.textContent = '📄 ' + (m.name || 'Dokument') + ' (' + fmtSize(body.length) + ')';
  if (native) {
    // WebViews können keine Blob-Downloads: Datei kurz im App-Cache ablegen und öffnen (wird beim Schließen gelöscht)
    a.addEventListener('click', (e) => {
      e.preventDefault();
      if (!window.confirm('Dokument mit einer anderen App öffnen? Öffne nur Dateien, die du erwartest.')) return;
      native.openFile({ data: b64(body), name: m.name || 'Dokument', mime: mimeFor(m.name, m.mime) }).catch(() => toast('Keine App zum Öffnen gefunden.'));
    });
  }
  return a;
}

function renderMessage(chat, m, body, expires) {
  const el = document.createElement('div');
  el.className = 'msg ' + (m.mine ? 'mine' : 'theirs');
  if (!m.mine && chat.kind === 'group') {
    const who = document.createElement('div');
    who.className = 'who'; who.textContent = m.link.alias; who.style.color = aliasColor(m.link.memberId);
    el.appendChild(who);
  }
  const urls = [];
  if (m.type === 'text') {
    const t = document.createElement('span'); t.textContent = m.text; el.appendChild(t);
    if (EMOJI_ONLY.test(m.text) && !/[0-9#*]/.test(m.text)) el.classList.add('big-emoji');
  } else {
    if (m.type === 'image' && !SAFE_IMAGE.test(m.mime || '')) m = { ...m, type: 'file' };
    if (m.type === 'audio' && !SAFE_AUDIO.test(m.mime || '')) m = { ...m, type: 'file' };
    const shownMime = m.type === 'file' ? 'application/octet-stream' : safeMime(m.mime);
    const url = URL.createObjectURL(new Blob([body], { type: shownMime }));
    urls.push(url);
    if (m.type === 'image') {
      const img = document.createElement('img');
      img.src = url; img.alt = 'Bild';
      img.onload = () => scrollDown(chat);
      img.onclick = () => openViewer(url);
      // Lässt sich das Bild hier nicht darstellen, bleibt es wenigstens als Datei erreichbar.
      img.onerror = () => { if (img.isConnected || el.contains(img)) img.replaceWith(fileLink(m, body, url)); };
      el.appendChild(img);
    } else if (m.type === 'audio') {
      const a = document.createElement('audio');
      a.controls = true; a.src = url; a.preload = 'metadata';
      el.appendChild(a);
    } else el.appendChild(fileLink(m, body, url));
  }
  const meta = document.createElement('div');
  meta.className = 'meta';
  meta.textContent = fmtTime(Date.now()) + (m.mine ? ' · gesendet' : '');
  el.appendChild(meta);
  chat.el.appendChild(el);
  chat.messages.push({ id: m.id, el, meta, base: fmtTime(Date.now()), expires, urls, mine: m.mine, from: m.mine ? null : m.link.memberId, to: m.to || 1, got: new Set() });
  scrollDown(chat);
}

function markDelivered(chat, link, id) {
  const m = chat.messages.find((x) => x.mine && x.id === id);
  if (!m) return;
  m.got.add(link.id);
  m.meta.textContent = m.base + (m.to > 1 ? ` · zugestellt ${m.got.size}/${m.to}` : ' · zugestellt');
}

function openViewer(url) { $('viewer-img').src = url; $('viewer').hidden = false; }
function closeViewer() { $('viewer').hidden = true; $('viewer-img').removeAttribute('src'); }

// Nur harmlose Bildformate werden als Bild angezeigt. SVG/HTML usw. gelten immer als Dokument
// und werden nie im App-Fenster geöffnet (Schutz vor eingeschleustem Code).
const SAFE_IMAGE = /^image\/(png|jpe?g|gif|webp)$/i;
const SAFE_AUDIO = /^audio\/(webm|mp4|ogg|mpeg|aac|x-m4a)$/i;
function safeMime(m) { return /^[a-z]+\/[a-z0-9.+-]+$/i.test(m || '') ? m : 'application/octet-stream'; }
const EXT_MIME = { pdf: 'application/pdf', txt: 'text/plain', csv: 'text/csv', doc: 'application/msword', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ppt: 'application/vnd.ms-powerpoint', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  zip: 'application/zip', mp4: 'video/mp4', mov: 'video/quicktime', mp3: 'audio/mpeg', m4a: 'audio/mp4', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', heic: 'image/heic', heif: 'image/heif' };
const extOf = (name) => ((/\.([A-Za-z0-9]{1,5})$/.exec(name || '') || [])[1] || '').toLowerCase();
// Manche Handys melden keinen Dateityp. Dann entscheidet die Endung, sonst findet das andere Handy keine passende App.
function mimeFor(name, mime) {
  const m = safeMime(mime);
  return m === 'application/octet-stream' ? EXT_MIME[extOf(name)] || m : m;
}
function fmtSize(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB'; }

const canSend = (chat) => !!chat && chat.state === 'open' && (chat.kind === 'group' || okLinks(chat).length > 0);
function sendMessage(chat, head, body) {
  const links = okLinks(chat);
  if (!links.length) { toast('In der Gruppe ist noch niemand außer dir.'); return false; }
  const expires = Date.now() + CFG.MESSAGE_TTL_MS;
  renderMessage(chat, { ...head, mine: true, to: links.length }, body, expires);
  for (const l of links) sendTracked(l, head, { body, notify: true, expires });
  touchChat(chat);
  return true;
}
function sendText() {
  const ta = $('input');
  const text = ta.value.trim();
  if (!text || !canSend(shown)) return;
  if (text.length > 20000) { toast('Der Text ist zu lang (höchstens 20.000 Zeichen).'); return; }
  if (sendMessage(shown, { type: 'text', id: randId(), text }, null)) { ta.value = ''; autoGrow(); }
}

/*
 * Bilder werden VOR dem Senden immer in ein normales JPEG umgewandelt:
 *  - iPhones (und manche Android-Kameras) speichern Fotos als HEIC. Das kann Android im Chat nicht anzeigen.
 *  - Aufnahmeort, Uhrzeit und Handymodell stecken unsichtbar im Originalfoto. Beim Umwandeln fallen sie weg.
 *  - Kleinere Bilder kommen über Tor deutlich schneller an.
 * GIFs bleiben unverändert, damit sie sich weiter bewegen.
 */
const IMAGE_EXT = /^(jpe?g|png|webp|heic|heif|avif|bmp|tiff?|dng)$/;
function isImageFile(file) { return /^image\/(?!svg)/i.test(file.type) || (!file.type && IMAGE_EXT.test(extOf(file.name))); }
async function toJpeg(file) {
  try {
    const url = URL.createObjectURL(file);
    try {
      const img = new Image();
      await new Promise((ok, no) => { img.onload = ok; img.onerror = () => no(new Error('Format')); img.src = url; });
      const s = Math.min(1, CFG.IMAGE_MAX_SIDE / Math.max(img.naturalWidth, img.naturalHeight));
      const cv = document.createElement('canvas');
      cv.width = Math.max(1, Math.round(img.naturalWidth * s)); cv.height = Math.max(1, Math.round(img.naturalHeight * s));
      const ctx = cv.getContext('2d');
      ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, cv.width, cv.height);
      ctx.drawImage(img, 0, 0, cv.width, cv.height);
      const blob = await new Promise((r) => cv.toBlob(r, 'image/jpeg', 0.88));
      cv.width = cv.height = 0;
      if (blob && blob.type === 'image/jpeg') return new Uint8Array(await blob.arrayBuffer());
    } finally { URL.revokeObjectURL(url); }
  } catch (e) { /* der Web-Teil kennt das Format nicht: das Handy selbst umwandeln lassen */ }
  if (native) {
    try { const r = await native.toJpeg({ data: b64(new Uint8Array(await file.arrayBuffer())), max: CFG.IMAGE_MAX_SIDE }); return unb64(r.data); } catch (e) { /* ignore */ }
  }
  return null;
}

async function sendFile(file) {
  const chat = shown;
  if (!file || !canSend(chat)) return;
  const image = isImageFile(file);
  const gif = /^image\/gif$/i.test(file.type);
  if (file.size > (image && !gif ? CFG.MAX_IMAGE_INPUT : CFG.MAX_FILE_BYTES)) { toast('Die Datei ist zu groß (höchstens 15 MB).'); return; }
  let head, body;
  if (image && !gif) {
    toast('Bild wird vorbereitet …');
    body = await toJpeg(file);
    if (body) head = { type: 'image', id: randId(), name: 'Bild.jpg', mime: 'image/jpeg' };
    else if (!window.confirm('Dieses Bild konnte nicht umgewandelt werden. Als Datei senden? Dann können Aufnahmeort und Handymodell darin stehen.')) return;
  }
  if (!head) {
    if (file.size > CFG.MAX_FILE_BYTES) { toast('Die Datei ist zu groß (höchstens 15 MB).'); return; }
    body = new Uint8Array(await file.arrayBuffer());
    head = gif ? { type: 'image', id: randId(), name: 'Bild.gif', mime: 'image/gif' } : { type: 'file', id: randId(), name: file.name, mime: mimeFor(file.name, file.type) };
  }
  if (canSend(chat)) sendMessage(chat, head, body);
}

// ---------------------------------------------------------------- Chat schließen und löschen
async function closeChat(chat, { notify = true, silent = false } = {}) {
  if (!chat || chat.state === 'closed') return;
  const links = [...chat.links.values()];
  const wasOpen = chat.state === 'open' || chat.state === 'joining';
  if (notify && wasOpen) {
    await Promise.all(links.filter((l) => l.active && l.keys).map(async (l) => {
      l.queue.length = 0;
      sendOnce(l, { type: 'bye' });
      await flushLink(l);
    }));
    await sleep(300);
  }
  if (chat.state === 'closed') return;
  chat.state = 'closed';
  chats.delete(chat.id);
  await clearSavedState(chat.id);
  links.forEach(closeLink);
  chat.messages.forEach(destroyMessage);
  chat.messages = [];
  chat.invites.clear(); chat.offers.clear(); chat.roster.clear(); chat.seen.clear();
  wipeBytes(chat.secret);
  chat.secret = null; chat.kp = null; chat.pw = null; chat.onionKey = null;
  chat.el.textContent = '';
  if (setup === chat) setup = null;
  if (chat.myAddr) transport.closeAddress(chat.myAddr).catch(() => {});
  if (!chats.size) transport.clearFiles().catch(() => {});
  if (shown === chat) {
    stopRecording(true); closeViewer();
    shown = null; $('messages').textContent = ''; $('input').value = '';
    $('invite-qr').innerHTML = '';
    if (!silent && isUnlocked) goMenu();
  } else renderMenu();
}

// ---------------------------------------------------------------- Scanner
let scanStream = null;
let scanLoop = null;
// onText bekommt den Inhalt des Codes und meldet, ob er passte.
async function startScan(title, onText) {
  show('screen-scan');
  $('scan-title').textContent = title;
  $('scan-status').textContent = 'Halte die Kamera auf den Code deines Partners.';
  const video = $('scan-video');
  $('scan-perm').hidden = true;
  const denied = () => {
    $('scan-status').textContent = isIOS
      ? 'Kein Kamerazugriff. Tippe unten, um die Kamera in den iPhone-Einstellungen zu erlauben.'
      : 'Kein Kamerazugriff. Bitte die Kamera für diese App erlauben.';
    if (isIOS) $('scan-perm').hidden = false;
  };
  if (isIOS && native.scanQR) {
    // iPhone: nativer Scanner mit der iPhone-Kamera (zuverlässiger als die Kamera im Web-Teil)
    $('scan-status').textContent = 'Kamera wird geöffnet …';
    let r;
    try { r = await native.scanQR({ title }); } catch (e) { r = { error: String(e && e.message || e) }; }
    if (currentScreen !== 'screen-scan') return;
    if (r.denied) { denied(); return; }
    if (r.cancelled) { goBack(); return; }
    if (r.error || !r.data) { $('scan-status').textContent = 'Kamera-Fehler: ' + (r.error || 'kein Code'); return; }
    const ok = await onText(r.data);
    if (!ok && currentScreen === 'screen-scan') startScan(title, onText);
    return;
  }
  if (!(await ensureMedia('camera'))) { denied(); return; }
  if (currentScreen !== 'screen-scan') return;
  try {
    scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
  } catch (e) {
    denied();
    return;
  }
  video.srcObject = scanStream;
  await video.play().catch(() => {});
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  let busy = false;
  scanLoop = setInterval(async () => {
    if (busy || !video.videoWidth) return;
    const scale = Math.min(1, 720 / Math.max(video.videoWidth, video.videoHeight));
    canvas.width = Math.round(video.videoWidth * scale);
    canvas.height = Math.round(video.videoHeight * scale);
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
    if (code && code.data) {
      busy = true;
      stopScanner();
      const ok = await onText(code.data);
      if (!ok && currentScreen === 'screen-scan') { busy = false; startScan(title, onText); }
    }
  }, 150);
}
function stopScanner() {
  clearInterval(scanLoop); scanLoop = null;
  if (scanStream) { scanStream.getTracks().forEach((t) => t.stop()); scanStream = null; }
  const v = $('scan-video'); if (v) v.srcObject = null;
}

// ---------------------------------------------------------------- Sprachnachrichten
let rec = null;
async function startRecording() {
  const chat = shown;
  if (rec || !canSend(chat)) return;
  let stream;
  if (!(await ensureMedia('microphone'))) { toast('Kein Mikrofonzugriff. Im Menü unter „Kamera & Mikrofon“ erlauben.', 4000); return; }
  try { stream = await navigator.mediaDevices.getUserMedia({ audio: true }); } catch (e) { toast('Kein Mikrofonzugriff. Bitte erlauben.'); return; }
  // AAC zuerst: Das spielen iPhone und Android beide ab.
  const types = ['audio/mp4;codecs=mp4a.40.2', 'audio/webm;codecs=opus', 'audio/mp4', 'audio/webm', 'audio/ogg;codecs=opus'];
  const mimeType = types.find((t) => window.MediaRecorder && MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(t)) || '';
  let mr;
  try { mr = new MediaRecorder(stream, mimeType ? { mimeType } : undefined); } catch (e) { stream.getTracks().forEach((t) => t.stop()); toast('Aufnahme wird hier nicht unterstützt.'); return; }
  const chunks = [];
  mr.ondataavailable = (e) => { if (e.data && e.data.size) chunks.push(e.data); };
  rec = { chat, mr, stream, chunks, start: Date.now(), timer: null, cancel: false };
  rec.timer = setInterval(() => {
    const s = Math.floor((Date.now() - rec.start) / 1000);
    $('rec-time').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
    if (s >= 300) finishRecording();
  }, 250);
  mr.start(250);
  $('rec-time').textContent = '0:00';
  $('rec-bar').hidden = false;
}
function finishRecording() {
  if (!rec) return;
  const r = rec;
  r.mr.onstop = async () => {
    r.stream.getTracks().forEach((t) => t.stop());
    if (r.cancel || !canSend(r.chat)) return;
    const blob = new Blob(r.chunks, { type: r.mr.mimeType || 'audio/webm' });
    const body = new Uint8Array(await blob.arrayBuffer());
    if (body.length > CFG.MAX_FILE_BYTES) { toast('Sprachnachricht zu lang.'); return; }
    const head = { type: 'audio', id: randId(), mime: (r.mr.mimeType || 'audio/webm').split(';')[0] };
    sendMessage(r.chat, head, body);
  };
  clearInterval(r.timer);
  try { r.mr.stop(); } catch (e) { /* ignore */ }
  rec = null;
  $('rec-bar').hidden = true;
}
function stopRecording(cancel) {
  if (!rec) return;
  rec.cancel = !!cancel;
  finishRecording();
}

// ---------------------------------------------------------------- Emojis
const EMOJIS = '😀 😂 🥲 😊 😍 😘 😎 🤔 😴 😢 😭 😡 🤯 🥳 😇 🙃 👍 👎 👏 🙏 💪 🤝 👋 ✌️ ❤️ 🧡 💛 💚 💙 💜 🖤 💯 🔥 ✨ 🎉 🎁 ☕ 🍕 🍻 ⚽ 🚗 ✈️ 🏠 📷 🎵 📞 ⏰ ✅ ❌ ❓ ❗ 🔒 🌙 ☀️ 🌧️ 🌹'.split(' ');
function buildEmojiPanel() {
  const p = $('emoji-panel');
  EMOJIS.forEach((e) => {
    const b = document.createElement('button');
    b.textContent = e;
    b.onclick = () => {
      const ta = $('input');
      const s = ta.selectionStart ?? ta.value.length;
      ta.value = ta.value.slice(0, s) + e + ta.value.slice(ta.selectionEnd ?? s);
      ta.focus();
      ta.selectionStart = ta.selectionEnd = s + e.length;
      autoGrow();
    };
    p.appendChild(b);
  });
}
function autoGrow() { const ta = $('input'); ta.style.height = 'auto'; ta.style.height = Math.min(120, ta.scrollHeight) + 'px'; }

// ---------------------------------------------------------------- Verdrahtung
function wire() {
  $('setup-btn').onclick = setupPassword;
  $('setup-pw2').addEventListener('keydown', (e) => { if (e.key === 'Enter') setupPassword(); });
  $('lock-btn').onclick = tryUnlock;
  $('lock-pw').addEventListener('keydown', (e) => { if (e.key === 'Enter') tryUnlock(); });
  $('menu-lock').onclick = lockApp;
  $('btn-new').onclick = () => startChannelFlow('A');
  $('btn-scan').onclick = () => startChannelFlow('B');
  $('btn-gnew').onclick = startGroupCreate;
  $('btn-gjoin').onclick = startGroupJoin;
  $('gn-btn').onclick = createGroup;
  $('gj-scan').onclick = joinByScan;
  $('invite-new').onclick = () => shown && showInvite(shown);
  $('chat-back').onclick = leaveChatView;
  $('chat-members').onclick = () => { show('screen-members'); renderMembers(); };
  $('members-invite').onclick = () => shown && showInvite(shown);
  $('viewer').onclick = closeViewer;
  $('btn-info').onclick = () => show('screen-info');
  if (isIOS) {
    $('btn-perms').hidden = false;
    $('btn-perms').onclick = () => { show('screen-perms'); refreshPerms(); };
    $('perm-cam-btn').onclick = async () => { await ensureMedia('camera'); refreshPerms(); };
    $('perm-mic-btn').onclick = async () => { await ensureMedia('microphone'); refreshPerms(); };
    $('perm-settings').onclick = openAppSettings;
    $('scan-settings').onclick = openAppSettings;
    document.addEventListener('visibilitychange', () => { if (!document.hidden && currentScreen === 'screen-perms') refreshPerms(); });
  }
  $('btn-reset').onclick = async () => {
    if (window.confirm('Wirklich alles löschen? Das Passwort wird entfernt und die App neu eingerichtet.')) await wipeEverything();
  };
  $('chpw').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('chpw-btn').click(); });
  document.querySelectorAll('[data-back]').forEach((b) => { b.onclick = goBack; });
  $('chat-leave').onclick = () => {
    const chat = shown;
    if (!chat) return;
    const text = chat.kind === 'direct' ? 'Chat verlassen? Alle Nachrichten werden bei beiden gelöscht.'
      : chat.admin ? 'Gruppe auflösen? Sie wird bei allen Mitgliedern gelöscht.'
        : 'Gruppe verlassen? Deine Nachrichten werden auch bei den anderen gelöscht.';
    if (window.confirm(text)) closeChat(chat, { notify: true });
  };
  $('btn-send').onclick = sendText;
  $('input').addEventListener('input', autoGrow);
  $('input').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey && !('ontouchstart' in window)) { e.preventDefault(); sendText(); } });
  $('btn-attach').onclick = () => $('file-input').click();
  $('file-input').onchange = (e) => { const f = e.target.files && e.target.files[0]; e.target.value = ''; sendFile(f); };
  $('btn-emoji').onclick = () => { $('emoji-panel').hidden = !$('emoji-panel').hidden; };
  $('btn-mic').onclick = () => { if (rec) finishRecording(); else startRecording(); };
  $('rec-send').onclick = () => finishRecording();
  $('rec-cancel').onclick = () => stopRecording(true);
  buildEmojiPanel();
}

async function goBack() {
  stopScanner();
  if (!$('viewer').hidden) { closeViewer(); return; }
  if (currentScreen === 'screen-chat') { leaveChatView(); return; }
  if (setup) await cancelSetup();
  if (shown && (currentScreen === 'screen-invite' || currentScreen === 'screen-members')) {
    $('invite-qr').innerHTML = '';
    showChat(shown);
    return;
  }
  goMenu();
}

if (native && window.Capacitor.getPlatform && window.Capacitor.getPlatform() === 'ios') {
  // iPhone: iOS hält Apps im Hintergrund nur kurz wach und erlaubt keine Sperre für Bildschirmfotos.
  const info = $('info-platform');
  if (info) info.textContent = 'Auf dem iPhone hält die Verbindung nur, solange die App offen ist (nach dem Wechsel in eine andere App noch etwa 30 Sekunden). Danach friert iOS die App ein. Öffnest du sie wieder, verbinden sich deine Chats neu. Dafür liegen nur Schlüssel, Namen und Tor-Adressen der Chats verschlüsselt im App-Speicher, nie die Nachrichten. Der erste Verbindungsaufbau über Tor dauert meist einige Sekunden bis etwa eine Minute. Im App-Umschalter und bei Bildschirmaufnahmen wird der Inhalt verdeckt; einzelne Bildschirmfotos kann iOS nicht verhindern. Öffne nur Dokumente, die du erwartest.';
}

if (native) {
  // Android-Zurück-Taste
  try { AppPlugin.addListener('backButton', () => { if (currentScreen !== 'screen-lock' && currentScreen !== 'screen-setup') goBack(); }); } catch (e) { /* ignore */ }
}

wire();
if (lsGet(LS_HASH) && (parseInt(lsGet(LS_FAILS) || '0', 10) || 0) >= CFG.MAX_ATTEMPTS) wipeEverything();
else show(lsGet(LS_HASH) ? 'screen-lock' : 'screen-setup', { push: false });
