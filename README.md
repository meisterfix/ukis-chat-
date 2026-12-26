# UKI CHAT (Testversion)

Anonymer Messenger für Android und iPhone, mit mehreren Chats zu zweit und geschlossenen Gruppen. Kontakt nur per QR-Scan, Verbindung über das Tor-Netz, Ende-zu-Ende-verschlüsselt, nichts wird gespeichert.

## Installation auf Android

1. Unter **Actions → APK bauen** den neuesten erfolgreichen Lauf öffnen und unten `UKI-CHAT-test-apk` herunterladen (ZIP, darin die APK).
2. APK auf das Handy kopieren und öffnen. Android fragt, ob Installationen aus dieser Quelle erlaubt sind: einmal erlauben.
3. Für eine neue Testversion die alte vorher deinstallieren (jede Testversion hat einen eigenen Signaturschlüssel).

## iPhone (Testversion)

GitHub baut die iPhone-App bei jeder Änderung auf einem Mac in der Cloud (**Actions → iPhone-App bauen**). Das Ergebnis ist eine **unsignierte** Datei `UKI-CHAT-iPhone-unsigniert.ipa`. Apple lässt nur signierte Apps auf ein iPhone. Zwei Wege:

- **Kostenlos mit eigener Apple-ID:** Ein PC-Programm (z. B. Sideloadly oder AltStore) signiert die IPA mit der eigenen Apple-ID und spielt sie per Kabel auf. Läuft nach 7 Tagen ab und muss dann neu aufgespielt werden. Nur für das eigene iPhone sinnvoll.
- **Apple-Entwicklerkonto (99 € pro Jahr):** Dann kann GitHub eine signierte Version bauen und über TestFlight verteilen, auch an andere.

Grenzen auf dem iPhone: iOS friert Apps im Hintergrund nach kurzer Zeit (meist etwa 30 Sekunden) ein. Die Tor-Verbindung hält deshalb nur, solange die App offen ist. Einzelne Bildschirmfotos kann iOS nicht sperren; im App-Umschalter und bei Bildschirmaufnahmen wird der Inhalt verdeckt.

## Aufbau

| Teil | Datei | Aufgabe |
| --- | --- | --- |
| Oberfläche, Passwort, Verschlüsselung | `www/app.js` | WebCrypto: ECDH P-256 + Kanal-Passwort (PBKDF2) → HKDF → Schlüsselkette pro Richtung, neuer AES-256-GCM-Schlüssel pro Nachricht |
| Tor-Transport | `android/app/src/main/java/chat/uki/app/TorChatPlugin.java` | Startet Tor (`tor-android`), erzeugt eine flüchtige Onion-Adresse, verbindet über SOCKS |
| Hintergrund | `KeepAliveService.java` | Hält die Verbindung offen, Benachrichtigung ohne Inhalt |
| Bildschirmschutz | `MainActivity.java` | `FLAG_SECURE`: keine Bildschirmfotos |
| APK-Bau | `.github/workflows/build-apk.yml` | Baut bei jedem Push eine signierte Release-APK |
| iPhone: Tor-Transport | `ios/App/UkiTorChat/Sources/TorChatPlugin.swift` | Gleiche Schnittstelle wie unter Android, Tor über Tor.framework, Verbindungen über SOCKS5 |
| iPhone: Bildschirmschutz | `ios/App/UkiTorChat/Sources/PrivacyShield.swift` | Verdeckt den Inhalt im App-Umschalter und bei Aufnahmen |
| iPhone-Bau | `.github/workflows/build-ios.yml` | Baut eine unsignierte IPA auf einem macOS-Runner |

## Gruppen

Der Gründer zeigt für jede Person einen Einmal-Code, die Person scannt ihn vor Ort und gibt das Gruppen-Passwort ein, der Gründer nimmt sie auf. Danach hat jedes Mitglied zu jedem anderen eine eigene verschlüsselte Leitung; Nachrichten gehen einzeln verschlüsselt an jedes Mitglied. Den genauen Ablauf beschreibt der Kommentar über „Chats, Leitungen, Verbindungen“ in `www/app.js`.

## Tests

`node test/chat.test.js` prüft Chats, Gruppen, Bildversand und Löschung in mehreren Browser-Fenstern (braucht Playwright mit Chromium, Test-Transport statt Tor).

## Fremde Bausteine

- [tor-android](https://github.com/guardianproject/tor-android) (Guardian Project) und jtorctl
- [Tor.framework](https://github.com/iCepa/Tor.framework) (iCepa), MIT, für das iPhone
- [jsQR](https://github.com/cozmo/jsQR) 1.4.0, Apache-2.0 (`www/vendor/jsQR.LICENSE`)
- [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 1.4.4, MIT
- [Capacitor](https://capacitorjs.com/) 7

## Bekannte Grenzen

- Keine unabhängige Sicherheitsprüfung bisher.
- Nur symmetrische Schlüsselkette (Forward Secrecy), noch kein Diffie-Hellman-Ratchet wie bei Signal.
- Nachrichten kommen nur an, wenn beide Geräte gleichzeitig verbunden sind (Zustellung wird bis zu 60 Minuten lang wiederholt).
- In Gruppen vermittelt der Gründer die Schlüssel zwischen den Mitgliedern. Wer ihm dabei nicht vertrauen will, vergleicht die Symbole in der Mitgliederliste.
- Version 0.7 kann sich nicht mit 0.6 oder älter verbinden.
