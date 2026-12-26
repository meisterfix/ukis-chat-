/* Prüft Chats, Gruppen und Bildversand in echten Browser-Fenstern (Test-Transport statt Tor).
 * Aufruf: node test/chat.test.js        (braucht Playwright mit Chromium)
 * Mit BILDER=/pfad werden zusätzlich Bildschirmfotos abgelegt. */
'use strict';
const http = require('http'), fs = require('fs'), path = require('path');
const { chromium } = require('playwright');
const ROOT = path.join(__dirname, '..', 'www');
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
const PW = 'Sonne#Tisch27!blau';
let checks = 0;
function ok(cond, text) { if (!cond) throw new Error('FEHLER: ' + text); checks++; console.log('  ok  ' + text); }

(async () => {
  const srv = http.createServer((q, r) => {
    const f = path.join(ROOT, q.url === '/' ? 'index.html' : path.normalize(q.url.split('?')[0]));
    if (!f.startsWith(ROOT) || !fs.existsSync(f)) { r.writeHead(404); r.end(); return; }
    r.writeHead(200, { 'content-type': TYPES[path.extname(f)] || 'application/octet-stream' }); r.end(fs.readFileSync(f));
  }).listen(0);
  const url = `http://localhost:${srv.address().port}/`;
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: process.env.BILDER ? 2 : 1 });
  const errors = [];
  async function phone(name) {
    const p = await ctx.newPage();
    p.on('pageerror', (e) => errors.push(name + ': ' + e.message));
    p.on('dialog', (d) => d.accept());
    await p.goto(url);
    if (await p.isVisible('#setup-btn')) {
      await p.fill('#setup-pw1', PW); await p.fill('#setup-pw2', PW); await p.click('#setup-btn');
    } else { await p.fill('#lock-pw', PW); await p.click('#lock-btn'); }
    await p.waitForSelector('#screen-menu:not([hidden])');
    p.tag = name;
    return p;
  }
  const shot = async (p, n) => { if (process.env.BILDER) { await p.waitForTimeout(400); await p.screenshot({ path: path.join(process.env.BILDER, n + '.png') }); } };
  const until = (p, fn, arg, what) => p.waitForFunction(fn, arg, { timeout: 20000 }).catch(() => { throw new Error('FEHLER (Zeit): ' + p.tag + ': ' + what); });
  const texts = (p) => p.$$eval('#messages .msg:not(.sys)', (e) => e.map((x) => x.textContent));
  const say = async (p, t) => { await p.fill('#input', t); await p.click('#btn-send'); };
  const sees = (p, t) => until(p, (x) => [...document.querySelectorAll('#messages .msg:not(.sys)')].some((e) => e.textContent.includes(x)), t, 'sieht nicht: ' + t);
  const menu = async (p) => { for (const x of ['invite', 'members']) if (await p.isVisible(`#screen-${x} .back`)) await p.click(`#screen-${x} .back`); if (await p.isVisible('#chat-back')) await p.click('#chat-back'); };
  const open = async (p, name) => { await menu(p); await p.click(`.chat-tile:has-text("${name}")`); };

  // A zeigt Code, B scannt, B zeigt Code, A scannt (die Kamera wird durch direkten Aufruf ersetzt)
  async function pair(a, b, nameA, nameB, pwB = 'Garten42') {
    for (const [p, btn, n, pw] of [[a, '#btn-new', nameA, 'Garten42'], [b, '#btn-scan', nameB, pwB]]) {
      await menu(p); await p.click(btn); await p.fill('#chname', n); await p.fill('#chpw', pw); await p.click('#chpw-btn');
    }
    await a.waitForSelector('#show-next:not([hidden])');
    await until(b, () => !!setup, null, 'Kopplung bereit');
    ok(await b.evaluate((t) => onScanned(setup, t), await a.evaluate(() => qrPayload(setup))), `${b.tag} scannt Code von ${a.tag}`);
    await until(b, () => setup && setup.myAddr && document.querySelector('#qr-box svg'), null, 'Antwort-Code');
    ok(await a.evaluate((t) => onScanned(setup, t), await b.evaluate(() => qrPayload(setup))), `${a.tag} scannt Code von ${b.tag}`);
  }
  async function join(inviter, p, alias, group, pw = 'Gruppe#1') {
    await open(inviter, group); await inviter.click('#chat-members'); await inviter.click('#members-invite');
    await inviter.waitForSelector('#invite-qr svg');
    const code = await inviter.evaluate(() => encodeInvite(shown.myAddr, [...shown.invites.values()].pop()));
    await menu(p); await p.click('#btn-gjoin'); await p.fill('#gj-alias', alias); await p.fill('#gj-pw', pw);
    ok(await p.evaluate((t) => joinGroup(t, joinFields()), code), `${p.tag} scannt Gruppen-Code von ${inviter.tag}`);
    return code;
  }
  async function accept(inviter, p, alias) {
    await inviter.waitForSelector('.msg.request');
    const fp = await inviter.textContent('.fp-big');
    ok((await p.textContent('#chat-banner')).includes(fp), 'Symbole bei beiden gleich');
    ok((await inviter.textContent('.msg.request')).includes(alias), 'Anfrage zeigt Spitznamen');
    await shot(inviter, 'gruppe-anfrage');
    await inviter.click('.msg.request .primary');
    await until(p, () => shown && shown.state === 'open', null, 'aufgenommen');
  }
  const full = (p, group, n) => until(p, ([g, k]) => { const c = [...chats.values()].find((x) => x.name === g); return c && c.roster.size === 0 && okLinks(c).length === k && onlineCount(c) === k; }, [group, n], `${n} Leitungen in ${group}`);

  try {
    const [a, b, c, d] = [await phone('A'), await phone('B'), await phone('C'), await phone('D')];
    console.log('Mehrere Chats gleichzeitig');
    await pair(a, b, 'Bea', 'Anton');
    await until(b, () => shown && shown.name === 'Anton', null, 'Chat offen');
    await say(a, 'Hallo Bea'); await sees(b, 'Hallo Bea');
    await pair(a, c, 'Clara', 'Anton');
    await until(c, () => shown && shown.name === 'Anton', null, 'Chat offen');
    await say(a, 'Hallo Clara'); await sees(c, 'Hallo Clara');
    ok(await a.evaluate(() => chats.size) === 2, 'A hat zwei Chats offen');
    ok(!(await texts(c)).some((t) => t.includes('Bea')), 'C sieht nichts aus dem Chat mit B');
    ok(await a.evaluate(() => new Set([...chats.values()].map((x) => x.myAddr)).size) === 2, 'jeder Chat hat eine eigene Adresse');
    await say(b, 'Antwort von Bea');
    await menu(a); await a.waitForSelector('.badge');
    ok((await a.textContent('.badge')) === '1', 'ungelesene Nachricht wird im Menü gezählt');
    await open(a, 'Bea'); await sees(a, 'Antwort von Bea');

    console.log('Bilder');
    // Testfoto 4000x3000 als JPEG mit Aufnahmeort (EXIF) im Original
    const photo = await a.evaluate(async () => {
      const cv = document.createElement('canvas'); cv.width = 4000; cv.height = 3000;
      const x = cv.getContext('2d'); const g = x.createLinearGradient(0, 0, 4000, 3000); g.addColorStop(0, '#f80'); g.addColorStop(1, '#08f'); x.fillStyle = g; x.fillRect(0, 0, 4000, 3000);
      const j = new Uint8Array(await (await new Promise((r) => cv.toBlob(r, 'image/jpeg'))).arrayBuffer());
      const tag = new TextEncoder().encode('Exif\0\0GEHEIMER-ORT');
      return b64(concat(j.subarray(0, 2), new Uint8Array([0xff, 0xe1, 0, tag.length + 2]), tag, j.subarray(2)));
    });
    await b.setInputFiles('#file-input', { name: 'IMG_0001.jpg', mimeType: 'image/jpeg', buffer: Buffer.from(photo, 'base64') });
    await a.waitForSelector('.msg.theirs img');
    await until(a, () => { const i = document.querySelector('.msg.theirs img'); return i.complete && i.naturalWidth === 2560; }, null, 'Bild sichtbar und verkleinert');
    const got = await a.evaluate(() => new Promise((r) => { const x = new XMLHttpRequest(); x.open('GET', document.querySelector('.msg.theirs img').src); x.responseType = 'text'; x.overrideMimeType('text/plain; charset=x-user-defined'); x.onload = () => r(x.responseText.includes('GEHEIMER')); x.onerror = () => r('?'); x.send(); })).catch(() => '?');
    if (got === '?') { // Inhaltsschutz verbietet das Auslesen: dann direkt an der Umwandlung prüfen
      const clean = await b.evaluate(async (p) => !String.fromCharCode(...(await toJpeg(new File([unb64(p)], 'x.jpg', { type: 'image/jpeg' }))).subarray(0, 4000)).includes('GEHEIMER'), photo);
      ok(clean, 'Aufnahmeort ist aus dem Bild entfernt');
    } else ok(got === false, 'Aufnahmeort ist aus dem Bild entfernt');
    await a.click('.msg.theirs img'); ok(await a.isVisible('#viewer'), 'Bild lässt sich groß öffnen'); await a.click('#viewer');
    // HEIC: Der Browser kennt das Format nicht, das Handy muss umwandeln
    const heic = await b.evaluate(async () => {
      const f = new File([new Uint8Array([0, 0, 0, 24, 102, 116, 121, 112, 104, 101, 105, 99])], 'IMG_2.HEIC', { type: 'image/heic' });
      return { image: isImageFile(f), noType: isImageFile(new File(['x'], 'IMG_2.HEIC')), r: await toJpeg(f) };
    });
    ok(heic.image && heic.noType && heic.r === null, 'HEIC wird als Bild erkannt und nie ungeprüft als JPEG ausgegeben');
    await b.setInputFiles('#file-input', { name: 'Vertrag.pdf', mimeType: '', buffer: Buffer.alloc(700000, 7) });
    await sees(a, 'Vertrag.pdf');

    console.log('Gruppe');
    await menu(a); await a.click('#btn-gnew'); await a.fill('#gn-name', 'Freunde'); await a.fill('#gn-alias', 'Anton'); await a.fill('#gn-pw', 'Gruppe#1');
    await shot(a, 'gruppe-neu');
    await a.click('#gn-btn'); await a.waitForSelector('#invite-qr svg'); await shot(a, 'gruppe-einladen'); await a.click('#screen-invite .secondary[data-back]');
    // falsches Passwort
    const code = await join(a, b, 'Bea', 'Freunde', 'falsch123');
    await until(b, () => ![...chats.values()].some((x) => x.kind === 'group'), null, 'abgewiesen');
    ok(!(await a.$('.msg.request')), 'falsches Gruppen-Passwort: keine Anfrage, kein Zutritt');
    const joined = await join(a, b, 'Bea', 'Freunde'); await accept(a, b, 'Bea'); await full(a, 'Freunde', 1);
    // Code ist verbraucht
    await menu(c); await c.click('#btn-gjoin'); await c.fill('#gj-pw', 'Gruppe#1');
    await c.evaluate((t) => joinGroup(t, joinFields()), joined);
    await until(c, () => ![...chats.values()].some((x) => x.kind === 'group'), null, 'abgewiesen');
    ok(true, 'ein benutzter Code gilt nicht noch einmal');
    await open(b, 'Freunde'); await b.click('#chat-members');
    ok(!(await b.isVisible('#members-invite')), 'nur der Gründer kann einladen');
    await join(a, c, 'Bea', 'Freunde'); await accept(a, c, 'Bea (2)');
    for (const p of [a, b, c]) await full(p, 'Freunde', 2);
    ok(true, 'C aufgenommen, alle drei direkt verbunden');
    await join(a, d, 'Dora', 'Freunde'); await accept(a, d, 'Dora');
    for (const p of [a, b, c, d]) await full(p, 'Freunde', 3);
    ok(true, 'D aufgenommen, alle vier direkt verbunden');
    for (const p of [a, b, c, d]) await open(p, 'Freunde');
    await say(d, 'Hallo Gruppe'); for (const p of [a, b, c]) await sees(p, 'Hallo Gruppe');
    ok(true, 'Nachricht kommt bei allen an');
    await until(d, () => document.querySelector('.msg.mine .meta').textContent.includes('3/3'), null, 'zugestellt 3/3');
    await b.setInputFiles('#file-input', { name: 'IMG_3.jpg', mimeType: 'image/jpeg', buffer: Buffer.from(photo, 'base64') });
    for (const p of [a, c, d]) await p.waitForSelector('.msg.theirs img');
    ok(true, 'Bild kommt bei allen an');
    const symbols = (p) => p.evaluate(() => Object.fromEntries(okLinks(shown).map((l) => [l.memberId, l.keys.fingerprint])));
    const ids = await Promise.all([a, b, c, d].map((p) => p.evaluate(() => shown.myId)));
    const fps = await Promise.all([a, b, c, d].map(symbols));
    ok(ids.every((x, i) => ids.every((y, j) => i === j || fps[i][y] === fps[j][x])), 'Symbole stimmen zwischen allen Paaren überein');
    await say(a, 'Schön, dass alle da sind'); await sees(b, 'Schön'); await shot(a, 'gruppe-chat');
    await a.click('#chat-members'); await shot(a, 'gruppe-mitglieder');
    ok(await a.locator('#members-list .small-btn').count() === 3, 'Gründer kann entfernen');
    await b.click('#chat-members'); ok(await b.locator('#members-list .small-btn').count() === 0, 'andere können nicht entfernen'); await b.click('#screen-members .back');

    console.log('Weitere Mitglieder, Neustart, Entfernen, Verlassen');
    const e = await phone('E'), f = await phone('F');
    await join(a, e, 'Emil', 'Freunde'); await accept(a, e, 'Emil');
    await join(a, f, 'Fritz', 'Freunde'); await accept(a, f, 'Fritz');
    for (const p of [a, b, c, d, e, f]) await full(p, 'Freunde', 5);
    ok(true, 'zwei kurz nacheinander Aufgenommene finden sich');
    await b.reload(); await b.fill('#lock-pw', PW); await b.click('#lock-btn');
    for (const p of [b, a, c, d]) await until(p, () => { const x = [...chats.values()].find((y) => y.name === 'Freunde'); return x && onlineCount(x) === 5; }, null, 'nach Neustart wieder verbunden').catch(async (err) => { console.log(await p.evaluate(() => [...chats.values()].map((x) => [x.name, onlineCount(x), okLinks(x).map((l) => [l.alias, l.dial, !!l.active, l.delay])]))); throw err; });
    ok(await b.evaluate(() => chats.size) === 2, 'nach App-Neustart sind Chat und Gruppe wieder da');
    await open(b, 'Freunde'); ok((await texts(b)).length === 0, 'alte Nachrichten wurden nicht gespeichert');
    await say(b, 'Bin wieder da'); await open(d, 'Freunde'); await sees(d, 'Bin wieder da');
    await open(a, 'Freunde'); await a.click('#chat-members');
    await a.locator('.member:has-text("Dora") .small-btn').click();
    await until(d, () => ![...chats.values()].some((x) => x.name === 'Freunde'), null, 'entfernt');
    for (const p of [a, b, c, e, f]) await full(p, 'Freunde', 4);
    ok(true, 'entfernte Person ist bei allen draußen, Gruppe bei ihr gelöscht');
    await open(b, 'Freunde'); await b.click('#chat-leave');
    for (const p of [a, c, e, f]) await full(p, 'Freunde', 3);
    await open(c, 'Freunde'); ok(!(await texts(c)).some((t) => t.includes('Bin wieder da')), 'wer geht, dessen Nachrichten verschwinden');
    await a.click('#screen-members .back'); await a.click('#chat-leave');
    for (const p of [a, c, e, f]) await until(p, () => ![...chats.values()].some((x) => x.kind === 'group'), null, 'aufgelöst');
    ok(true, 'Gründer löst die Gruppe bei allen auf');
    ok(await a.evaluate(() => chats.size) === 2, 'die anderen Chats von A bleiben bestehen');

    console.log('Löschen nach 60 Minuten, 3 Fehlversuche');
    await open(a, 'Clara'); await say(a, 'verschwindet');
    await a.evaluate(() => { for (const m of shown.messages) m.expires = Date.now(); });
    await until(a, () => !document.querySelector('#messages .msg.mine'), null, 'gelöscht'); ok(true, 'abgelaufene Nachricht ist weg');
    await menu(a); await a.waitForTimeout(100); await a.screenshot({ path: process.env.BILDER ? path.join(process.env.BILDER, 'chat-liste.png') : undefined });
    await a.click('#menu-lock');
    for (let i = 0; i < 3; i++) { await a.fill('#lock-pw', 'falsch'); await a.click('#lock-btn'); await a.waitForTimeout(100); await until(a, () => !document.getElementById('lock-btn').disabled || currentScreen === 'screen-setup', null, 'geprüft'); }
    await until(a, () => currentScreen === 'screen-setup', null, 'zurückgesetzt');
    ok(await a.evaluate(() => chats.size === 0 && Object.keys(sessionStorage).length === 0 && localStorage.length === 0), 'nach 3 falschen Passwörtern ist alles weg');
    await until(c, () => chats.size === 0, null, 'Partner gelöscht'); ok(true, 'auch beim Partner gelöscht');
    ok(errors.length === 0, 'keine Programmfehler ' + errors.join(' | '));
    console.log(`\nAlle ${checks} Prüfungen bestanden.`);
  } catch (err) { console.error(err.message, errors); process.exitCode = 1; }
  await browser.close(); srv.close();
})();
