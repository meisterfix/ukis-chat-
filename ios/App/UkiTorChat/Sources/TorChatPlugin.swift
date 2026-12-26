import Foundation
import UIKit
import Network
import AVFoundation
import Security
import WebKit
import UserNotifications
import Capacitor
import Tor

/// Anonymer Transport über Tor-Onion-Dienste (iPhone-Gegenstück zu TorChatPlugin.java).
///
/// Gleiche Schnittstelle wie unter Android, damit www/app.js unverändert bleibt:
/// start, addOnion, removeOnion, connect, promote, drop, send, clearFiles, stop, wipe,
/// openFile, toJpeg, saveState, loadStates, clearState, keepAwake.
/// Jeder Chat bekommt eine eigene Tor-Adresse, damit niemand zwei Chats demselben iPhone zuordnen kann.
/// Ereignisse: "progress", "state", "data".
///
/// Rahmenformat auf der Leitung (identisch zu Android, damit iPhone und Android miteinander reden können):
/// [4 Byte Länge, Big Endian][1 Byte Ton ja/nein][Daten]. Die Daten sind schon Ende-zu-Ende-verschlüsselt.
@objc(TorChatPlugin)
public class TorChatPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "TorChatPlugin"
    public let jsName = "TorChat"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "start", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "addOnion", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "removeOnion", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "connect", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "promote", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "drop", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "send", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "clearFiles", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "stop", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "wipe", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "openFile", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "toJpeg", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "saveState", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "loadStates", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "clearState", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "keepAwake", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "mediaStatus", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "requestMedia", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "openSettings", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "scanQR", returnType: CAPPluginReturnPromise)
    ]

    private static let virtualPort = 4747
    private static let maxFrame = 1024 * 1024
    private static let maxConns = 160
    private static let maxUnverifiedPerOnion = 6

    /// Alle Zustände werden nur auf dieser Warteschlange verändert.
    private let q = DispatchQueue(label: "uki.torchat")

    // Tor läuft einmal pro App-Prozess (C-Tor lässt sich im selben Prozess nicht zuverlässig neu starten).
    private static var torThread: TorThread?
    private static var torConf: TorConfiguration?
    private var controller: TorController?
    private var progressObserver: Any?
    private var circuitObserver: Any?
    private var booting = false
    private var torReady = false
    private var socksPort: UInt16 = 0

    private var pendingStart: [CAPPluginCall] = []

    /// Eine eigene Tor-Adresse (eine je Chat) mit ihrem lokalen Empfang.
    private final class Onion {
        let host: String
        let key: String
        let listener: NWListener
        init(host: String, key: String, listener: NWListener) { self.host = host; self.key = key; self.listener = listener }
    }
    private var onions: [String: Onion] = [:]

    private final class Conn {
        let id: Int
        let nw: NWConnection
        let local: String
        let peer: String?
        var verified = false // hat sich mit gültiger Verschlüsselung ausgewiesen
        init(id: Int, nw: NWConnection, local: String, peer: String?) { self.id = id; self.nw = nw; self.local = local; self.peer = peer }
    }
    private var conns: [Int: Conn] = [:]
    private var nextConn = 1

    private var inForeground = true
    private var bgTask: UIBackgroundTaskIdentifier = .invalid
    private var observers: [NSObjectProtocol] = []

    // MARK: - Lebenszyklus

    override public func load() {
        let nc = NotificationCenter.default
        observers.append(nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.q.async { self?.inForeground = true }
        })
        observers.append(nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.q.async { self?.inForeground = false }
        })
        // iOS hält Apps im Hintergrund nur kurz am Leben. Wir bitten um die übliche Schonfrist
        // (meist etwa 30 Sekunden), danach friert iOS die App ein und die Tor-Verbindung ruht.
        observers.append(nc.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in
            self?.beginBackgroundTime()
        })
        observers.append(nc.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main) { [weak self] _ in
            self?.endBackgroundTime()
        })
        StateStore.purgeExpired()
        clearSharedFiles()
    }

    deinit {
        observers.forEach { NotificationCenter.default.removeObserver($0) }
    }

    private func beginBackgroundTime() {
        guard bgTask == .invalid else { return }
        bgTask = UIApplication.shared.beginBackgroundTask(withName: "uki-tor") { [weak self] in
            self?.endBackgroundTime()
        }
    }

    private func endBackgroundTime() {
        guard bgTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(bgTask)
        bgTask = .invalid
    }

    // MARK: - Tor starten

    @objc func start(_ call: CAPPluginCall) {
        q.async {
            if self.torReady { call.resolve(); return }
            self.pendingStart.append(call)
            self.clearSharedFiles()
            self.requestSoundPermission()
            if !self.booting { self.bootTor() }
        }
    }

    private func failStart(_ message: String) {
        booting = false
        let calls = pendingStart
        pendingStart = []
        calls.forEach { $0.reject(message) }
    }

    private func emitProgress(_ progress: Int, _ summary: String) {
        notifyListeners("progress", data: ["progress": progress, "summary": summary])
    }

    private static func torDirectory() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("tor", isDirectory: true)
    }

    private func bootTor() {
        booting = true
        emitProgress(0, "Starte")
        let fm = FileManager.default
        if TorChatPlugin.torThread == nil {
            let dir = TorChatPlugin.torDirectory()
            try? fm.removeItem(at: dir)
            do {
                try fm.createDirectory(at: dir, withIntermediateDirectories: true,
                                       attributes: [.posixPermissions: 0o700, .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
            } catch {
                failStart("Tor-Ordner konnte nicht angelegt werden")
                return
            }
            var exclude = URLResourceValues()
            exclude.isExcludedFromBackup = true
            var d = dir
            try? d.setResourceValues(exclude)

            let conf = TorConfiguration()
            conf.ignoreMissingTorrc = true
            conf.cookieAuthentication = true
            conf.autoControlPort = true
            conf.avoidDiskWrites = true
            conf.clientOnly = true
            conf.dataDirectory = dir
            conf.options.addEntries(from: [
                "SocksPort": "127.0.0.1:auto",
                "SafeLogging": "1",
                "Log": "err file /dev/null"
            ])
            TorChatPlugin.torConf = conf
            let thread = TorThread(configuration: conf)
            TorChatPlugin.torThread = thread
            thread.start()
        }
        connectController(attempt: 0)
    }

    /// Wartet, bis Tor seine Steuerverbindung bereitstellt, und meldet sich dort an.
    private func connectController(attempt: Int) {
        guard let conf = TorChatPlugin.torConf else { failStart("Tor nicht konfiguriert"); return }
        if attempt > 60 { failStart("Tor startet nicht"); return }
        let portFile = conf.controlPortFile
        let ready = portFile.map { FileManager.default.fileExists(atPath: $0.path) } ?? false
        guard ready, let cookie = conf.cookie, let pf = portFile else {
            q.asyncAfter(deadline: .now() + 0.5) { self.connectController(attempt: attempt + 1) }
            return
        }
        let c = controller ?? TorController(controlPortFile: pf)
        controller = c
        if !c.isConnected {
            do {
                try c.connect()
            } catch {
                controller = nil
                q.asyncAfter(deadline: .now() + 0.5) { self.connectController(attempt: attempt + 1) }
                return
            }
        }
        c.authenticate(with: cookie) { [weak self] success, _ in
            guard let self = self else { return }
            self.q.async {
                if !success { self.failStart("Tor-Anmeldung fehlgeschlagen"); return }
                self.watchBootstrap(c)
            }
        }
    }

    private func watchBootstrap(_ c: TorController) {
        var last = -1
        progressObserver = c.addObserver(forStatusEvents: { [weak self] type, _, action, arguments in
            guard type == "STATUS_CLIENT", action == "BOOTSTRAP" else { return false }
            let p = Int(arguments?["PROGRESS"] ?? "0") ?? 0
            if p != last {
                last = p
                self?.emitProgress(min(p, 99), arguments?["SUMMARY"] ?? "")
            }
            return true
        })
        circuitObserver = c.addObserver(forCircuitEstablished: { [weak self] established in
            guard established, let self = self else { return }
            self.q.async {
                guard !self.torReady else { return }
                if let o = self.progressObserver { c.removeObserver(o); self.progressObserver = nil }
                if let o = self.circuitObserver { c.removeObserver(o); self.circuitObserver = nil }
                self.readSocksPort(c)
            }
        })
    }

    /// Fragt Tor nach dem automatisch gewählten SOCKS-Port (nur 127.0.0.1).
    private func readSocksPort(_ c: TorController) {
        command(c, "GETINFO", ["net/listeners/socks"]) { [weak self] ok, lines in
            guard let self = self else { return }
            self.q.async {
                var port: UInt16 = 0
                for line in lines where line.hasPrefix("net/listeners/socks=") {
                    let v = line.dropFirst("net/listeners/socks=".count).replacingOccurrences(of: "\"", with: "")
                    let first = v.split(separator: " ").first.map(String.init) ?? ""
                    if first.hasPrefix("127.0.0.1:"), let p = UInt16(first.dropFirst("127.0.0.1:".count)) { port = p }
                }
                if !ok || port == 0 { self.failStart("Kein SOCKS-Port"); return }
                self.socksPort = port
                self.torReady = true
                self.booting = false
                self.emitProgress(100, "Bereit")
                let calls = self.pendingStart
                self.pendingStart = []
                calls.forEach { $0.resolve() }
            }
        }
    }

    /// Schickt einen Befehl an die Tor-Steuerung und liefert die Antwortzeilen (ohne Statuscode).
    private func command(_ c: TorController, _ cmd: String, _ args: [String], _ done: @escaping (Bool, [String]) -> Void) {
        c.sendCommand(cmd, arguments: args, data: nil) { codes, lines, stop in
            // Ereignisse (650) gehören nicht zu diesem Befehl.
            if codes.first?.intValue == 650 { return false }
            stop.pointee = true
            let ok = codes.last?.intValue == 250
            let text = lines.map { String(data: $0, encoding: .utf8) ?? "" }
            done(ok, text)
            return true
        }
    }

    // MARK: - Eigene Adressen (eine je Chat)

    @objc func addOnion(_ call: CAPPluginCall) {
        let want = call.getString("key")
        if let k = want, k.range(of: "^ED25519-V3:[A-Za-z0-9+/=]{40,120}$", options: .regularExpression) == nil {
            call.reject("Ungültiger Schlüssel")
            return
        }
        q.async {
            guard self.torReady, let c = self.controller else { call.reject("Tor ist nicht bereit"); return }
            // Der Empfang startet vor der Adresse. Bis sie feststeht (owner.host), wird nichts angenommen.
            let owner = ListenerOwner()
            self.startListener(owner) { listener, port in
                guard let listener = listener else { call.reject("Lokaler Empfang konnte nicht starten"); return }
                // Ohne "Detach" und ohne Schlüsseldatei: Der Dienst verschwindet, sobald Tor endet.
                self.command(c, "ADD_ONION", [want ?? "NEW:ED25519-V3", "Port=\(TorChatPlugin.virtualPort),127.0.0.1:\(port)"]) { ok, lines in
                    self.q.async {
                        var service: String?
                        var priv: String?
                        for l in lines {
                            if l.hasPrefix("ServiceID=") { service = String(l.dropFirst("ServiceID=".count)) }
                            if l.hasPrefix("PrivateKey=") { priv = String(l.dropFirst("PrivateKey=".count)) }
                        }
                        guard ok, let s = service, s.range(of: "^[a-z2-7]{56}$", options: .regularExpression) != nil else {
                            listener.cancel()
                            call.reject("Tor-Fehler: keine Onion-Adresse")
                            return
                        }
                        let o = Onion(host: s + ".onion", key: want ?? priv ?? "", listener: listener)
                        owner.host = o.host
                        self.onions[o.host] = o
                        call.resolve(["address": o.host, "key": o.key])
                    }
                }
            }
        }
    }

    @objc func removeOnion(_ call: CAPPluginCall) {
        let address = call.getString("address") ?? ""
        q.async {
            self.dropOnion(address)
            call.resolve()
        }
    }

    private func dropOnion(_ host: String) {
        guard let o = onions.removeValue(forKey: host) else { return }
        o.listener.cancel()
        for c in Array(conns.values) where c.local == host { closeConn(c.id, announce: false) }
        if let c = controller {
            command(c, "DEL_ONION", [host.replacingOccurrences(of: ".onion", with: "")]) { _, _ in }
        }
    }

    private final class ListenerOwner { var host: String? }

    private func startListener(_ owner: ListenerOwner, _ done: @escaping (NWListener?, UInt16) -> Void) {
        let params = NWParameters.tcp
        // Nur auf dem Gerät selbst erreichbar; Tor leitet die Onion-Verbindungen hierher.
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: .any)
        let l: NWListener
        do { l = try NWListener(using: params) } catch { done(nil, 0); return }
        var answered = false
        l.newConnectionHandler = { [weak self] nw in
            dlog("eingehende Verbindung")
            // Läuft auf q (siehe start(queue:)), genau wie das Setzen von owner.host.
            guard let self = self, let host = owner.host else { nw.cancel(); return }
            self.attach(nw, local: host, peer: nil)
        }
        l.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let port = l.port?.rawValue ?? 0
                dlog("Empfang bereit auf Port \(port)")
                if !answered { answered = true; done(port == 0 ? nil : l, port) }
            case .failed, .cancelled:
                if !answered { answered = true; done(nil, 0) }
            default:
                break
            }
        }
        l.start(queue: q)
    }

    // MARK: - Verbinden (über den SOCKS-Port von Tor)

    @objc func connect(_ call: CAPPluginCall) {
        let address = call.getString("address") ?? ""
        let local = call.getString("local") ?? ""
        guard address.range(of: "^[a-z2-7]{56}\\.onion$", options: .regularExpression) != nil else {
            call.reject("Ungültige Adresse")
            return
        }
        q.async {
            guard self.onions[local] != nil else { call.reject("Unbekannte eigene Adresse"); return }
            guard self.torReady, self.socksPort != 0 else { call.reject("Verbindung fehlgeschlagen: Tor ist nicht bereit"); return }
            let nw = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: self.socksPort)!, using: .tcp)
            var finished = false
            let finish: (String?) -> Void = { err in
                if finished { return }
                finished = true
                if let e = err {
                    nw.cancel()
                    call.reject("Verbindung fehlgeschlagen: \(e)")
                } else {
                    self.attach(nw, local: local, peer: address)
                    call.resolve()
                }
            }
            self.q.asyncAfter(deadline: .now() + 120) { finish("Zeitüberschreitung") }
            nw.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    nw.stateUpdateHandler = nil
                    self.socksHandshake(nw, host: address) { err in finish(err) }
                case .failed(let e):
                    finish(e.localizedDescription)
                case .cancelled:
                    finish("abgebrochen")
                default:
                    break
                }
            }
            nw.start(queue: self.q)
        }
    }

    /// SOCKS5 ohne Passwort, Ziel als Hostname (die .onion-Adresse wird von Tor aufgelöst, nie lokal).
    private func socksHandshake(_ nw: NWConnection, host: String, _ done: @escaping (String?) -> Void) {
        nw.send(content: Data([0x05, 0x01, 0x00]), completion: .contentProcessed { err in
            if err != nil { done("SOCKS"); return }
            self.receiveExactly(nw, 2) { d in
                guard let d = d, d[d.startIndex] == 0x05, d[d.startIndex + 1] == 0x00 else { done("SOCKS-Anmeldung"); return }
                var req = Data([0x05, 0x01, 0x00, 0x03, UInt8(host.utf8.count)])
                req.append(contentsOf: Array(host.utf8))
                req.append(UInt8(TorChatPlugin.virtualPort >> 8))
                req.append(UInt8(TorChatPlugin.virtualPort & 0xff))
                nw.send(content: req, completion: .contentProcessed { err in
                    if err != nil { done("SOCKS"); return }
                    self.receiveExactly(nw, 4) { h in
                        guard let h = h, h[h.startIndex] == 0x05 else { done("SOCKS-Antwort"); return }
                        let rep = h[h.startIndex + 1]
                        if rep != 0x00 { done("Gegenstelle nicht erreichbar (\(rep))"); return }
                        let atyp = h[h.startIndex + 3]
                        let skip: (Int) -> Void = { n in
                            self.receiveExactly(nw, n) { r in done(r == nil ? "SOCKS-Antwort" : nil) }
                        }
                        switch atyp {
                        case 0x01: skip(4 + 2)
                        case 0x04: skip(16 + 2)
                        case 0x03:
                            self.receiveExactly(nw, 1) { l in
                                guard let l = l else { done("SOCKS-Antwort"); return }
                                skip(Int(l[l.startIndex]) + 2)
                            }
                        default: done("SOCKS-Antwort")
                        }
                    }
                })
            }
        })
    }

    private func receiveExactly(_ nw: NWConnection, _ n: Int, _ done: @escaping (Data?) -> Void) {
        if n == 0 { done(Data()); return }
        var buf = Data()
        func more() {
            nw.receive(minimumIncompleteLength: 1, maximumLength: n - buf.count) { data, _, isComplete, error in
                if let d = data, !d.isEmpty { buf.append(d) }
                if buf.count >= n { done(buf); return }
                if error != nil || isComplete { done(nil); return }
                more()
            }
        }
        more()
    }

    // MARK: - Verbindungen

    /// peer ist nur bei selbst aufgebauten Verbindungen bekannt, bei eingehenden nil.
    private func attach(_ nw: NWConnection, local: String, peer: String?) {
        let alreadyOpen = peer != nil
        let unverified = conns.values.filter { !$0.verified && $0.local == local }.count
        if conns.count >= TorChatPlugin.maxConns || onions[local] == nil || (peer == nil && unverified >= TorChatPlugin.maxUnverifiedPerOnion) {
            nw.cancel()
            return
        }
        let c = Conn(id: nextConn, nw: nw, local: local, peer: peer)
        nextConn += 1
        conns[c.id] = c
        let announce = { [weak self] in
            guard let self = self else { return }
            var info: [String: Any] = ["state": "connected", "conn": c.id, "local": local, "out": peer != nil]
            if let p = peer { info["peer"] = p }
            self.notifyListeners("state", data: info)
            self.readFrame(c)
            // Verbindungen, die sich nicht innerhalb von 60 Sekunden ausweisen, werden getrennt.
            self.q.asyncAfter(deadline: .now() + 60) {
                if !c.verified && self.conns[c.id] != nil { self.closeConn(c.id, announce: true) }
            }
        }
        if alreadyOpen {
            nw.stateUpdateHandler = { [weak self] state in
                switch state {
                case .failed, .cancelled: self?.closeConn(c.id, announce: true)
                default: break
                }
            }
            announce()
        } else {
            var started = false
            nw.stateUpdateHandler = { [weak self] state in
                dlog("eingehend #\(c.id): \(state)")
                switch state {
                case .ready:
                    if !started { started = true; announce() }
                case .failed, .cancelled:
                    self?.closeConn(c.id, announce: true)
                default:
                    break
                }
            }
            nw.start(queue: q)
        }
    }

    private func readFrame(_ c: Conn) {
        receiveExactly(c.nw, 5) { [weak self] head in
            guard let self = self else { return }
            guard let head = head else { self.closeConn(c.id, announce: true); return }
            let b = [UInt8](head)
            let len = Int(b[0]) << 24 | Int(b[1]) << 16 | Int(b[2]) << 8 | Int(b[3])
            let notify = b[4] == 1
            dlog("Rahmen #\(c.id): \(len) Bytes")
            if len < 0 || len > TorChatPlugin.maxFrame { self.closeConn(c.id, announce: true); return }
            self.receiveExactly(c.nw, len) { body in
                guard let body = body else { self.closeConn(c.id, announce: true); return }
                self.notifyListeners("data", data: ["data": body.base64EncodedString(), "conn": c.id])
                if notify && !self.inForeground && c.verified { self.playSound() }
                self.readFrame(c)
            }
        }
    }

    private func closeConn(_ id: Int, announce: Bool) {
        guard let c = conns.removeValue(forKey: id) else { return }
        c.nw.stateUpdateHandler = nil
        c.nw.cancel()
        if announce {
            notifyListeners("state", data: ["state": "disconnected", "conn": id])
        }
    }

    private func closeAll() {
        for id in Array(conns.keys) { closeConn(id, announce: false) }
    }

    @objc func promote(_ call: CAPPluginCall) {
        let id = call.getInt("conn") ?? 0
        q.async {
            guard let c = self.conns[id] else { call.reject("Unbekannte Verbindung"); return }
            c.verified = true
            call.resolve()
        }
    }

    @objc func drop(_ call: CAPPluginCall) {
        let id = call.getInt("conn") ?? 0
        q.async {
            self.closeConn(id, announce: false)
            call.resolve()
        }
    }

    // MARK: - Senden

    @objc func send(_ call: CAPPluginCall) {
        let data = call.getString("data") ?? ""
        let notify = call.getBool("notify") ?? false
        let id = call.getInt("conn") ?? 0
        guard let bytes = Data(base64Encoded: data, options: .ignoreUnknownCharacters) else {
            call.reject("Ungültige Daten")
            return
        }
        if bytes.count > TorChatPlugin.maxFrame { call.reject("Rahmen zu groß"); return }
        q.async {
            guard let c = self.conns[id] else { call.reject("Senden fehlgeschlagen"); return }
            let n = UInt32(bytes.count)
            var frame = Data([UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff), notify ? 1 : 0])
            frame.append(bytes)
            c.nw.send(content: frame, completion: .contentProcessed { err in
                if err != nil {
                    self.q.async { self.closeConn(c.id, announce: true) }
                    call.reject("Senden fehlgeschlagen")
                } else {
                    call.resolve()
                }
            })
        }
    }

    @objc func clearFiles(_ call: CAPPluginCall) {
        q.async {
            self.clearSharedFiles()
            call.resolve()
        }
    }

    // MARK: - Beenden und Löschen

    @objc func stop(_ call: CAPPluginCall) {
        q.async {
            self.shutdown()
            call.resolve()
        }
    }

    /// Baut alle Onion-Adressen und Verbindungen ab. Tor selbst läuft weiter, bis die App beendet wird,
    /// weil C-Tor im selben Prozess nicht sicher neu gestartet werden kann. Ohne Onion-Dienst
    /// ist das Gerät über Tor nicht erreichbar.
    private func shutdown() {
        for host in Array(onions.keys) { dropOnion(host) }
        closeAll()
        let calls = pendingStart
        pendingStart = []
        calls.forEach { $0.reject("Abgebrochen") }
        clearSharedFiles()
    }

    @objc func wipe(_ call: CAPPluginCall) {
        q.async {
            self.shutdown()
            StateStore.clear()
            DispatchQueue.main.async {
                let store = WKWebsiteDataStore.default()
                store.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: Date.distantPast) {
                    URLCache.shared.removeAllCachedResponses()
                    call.resolve()
                }
            }
        }
    }

    // MARK: - Dokument öffnen

    private static func sharedDir() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("shared", isDirectory: true)
    }

    @objc func openFile(_ call: CAPPluginCall) {
        let data = call.getString("data") ?? ""
        let name = call.getString("name") ?? "Dokument"
        q.async {
            guard let bytes = Data(base64Encoded: data, options: .ignoreUnknownCharacters) else {
                call.reject("Ungültige Daten")
                return
            }
            var rnd = [UInt8](repeating: 0, count: 8)
            _ = SecRandomCopyBytes(kSecRandomDefault, rnd.count, &rnd)
            let sub = rnd.map { String(format: "%02x", $0) }.joined()
            let dir = TorChatPlugin.sharedDir().appendingPathComponent(sub, isDirectory: true)
            var safe = name.replacingOccurrences(of: "[^A-Za-z0-9._ -]", with: "_", options: .regularExpression)
            if safe.isEmpty || safe.hasPrefix(".") { safe = "Dokument" + safe }
            let file = dir.appendingPathComponent(safe)
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                try bytes.write(to: file, options: [.atomic, .completeFileProtection])
            } catch {
                call.reject("Datei konnte nicht geöffnet werden")
                return
            }
            DispatchQueue.main.async {
                guard let vc = self.bridge?.viewController else { call.reject("Keine Ansicht"); return }
                let share = UIActivityViewController(activityItems: [file], applicationActivities: nil)
                if let pop = share.popoverPresentationController {
                    pop.sourceView = vc.view
                    pop.sourceRect = CGRect(x: vc.view.bounds.midX, y: vc.view.bounds.midY, width: 1, height: 1)
                    pop.permittedArrowDirections = []
                }
                vc.present(share, animated: true)
                call.resolve()
            }
        }
    }

    // MARK: - Bild umwandeln

    /// Wandelt Formate, die der Web-Teil nicht kennt (z. B. HEIC), in ein normales JPEG ohne Zusatzdaten um.
    @objc func toJpeg(_ call: CAPPluginCall) {
        let data = call.getString("data") ?? ""
        let maxSide = CGFloat(min(4096, max(256, call.getInt("max") ?? 2560)))
        DispatchQueue.global(qos: .userInitiated).async {
            guard let bytes = Data(base64Encoded: data, options: .ignoreUnknownCharacters),
                  let img = UIImage(data: bytes), img.size.width > 0, img.size.height > 0 else {
                call.reject("Bild konnte nicht umgewandelt werden")
                return
            }
            let px = CGSize(width: img.size.width * img.scale, height: img.size.height * img.scale)
            let f = min(1, maxSide / max(px.width, px.height))
            let size = CGSize(width: max(1, (px.width * f).rounded()), height: max(1, (px.height * f).rounded()))
            let format = UIGraphicsImageRendererFormat()
            format.scale = 1
            format.opaque = true
            // Neu gezeichnet: richtig gedreht und ohne Aufnahmeort, Uhrzeit oder Handymodell.
            let out = UIGraphicsImageRenderer(size: size, format: format).jpegData(withCompressionQuality: 0.88) { ctx in
                UIColor.white.setFill()
                ctx.fill(CGRect(origin: .zero, size: size))
                img.draw(in: CGRect(origin: .zero, size: size))
            }
            call.resolve(["data": out.base64EncodedString()])
        }
    }

    private func clearSharedFiles() {
        let dir = TorChatPlugin.sharedDir()
        if let e = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil) {
            for case let f as URL in e { StateStore.overwrite(f) }
        }
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: - Verschlüsselter Kanalzustand

    @objc func saveState(_ call: CAPPluginCall) {
        let id = call.getString("id") ?? ""
        let data = call.getString("data") ?? ""
        guard StateStore.validId(id), !data.isEmpty, data.count <= 2_000_000, let exp = call.getDouble("expires") else {
            call.reject("Ungültig")
            return
        }
        q.async {
            if StateStore.save(id, data, expires: Int64(exp)) { call.resolve() } else { call.reject("Speichern fehlgeschlagen") }
        }
    }

    @objc func loadStates(_ call: CAPPluginCall) {
        q.async {
            call.resolve(["items": StateStore.loadAll().map { ["id": $0.id, "data": $0.data] }])
        }
    }

    @objc func clearState(_ call: CAPPluginCall) {
        let id = call.getString("id")
        q.async {
            if let i = id { if StateStore.validId(i) { StateStore.clear(i) } } else { StateStore.clear() }
            call.resolve()
        }
    }

    // MARK: - Hintergrund

    /// Unter Android fragt das die Akku-Ausnahme an. iOS bietet so etwas für normale Apps nicht.
    @objc func keepAwake(_ call: CAPPluginCall) {
        call.resolve()
    }

    // MARK: - Kamera und Mikrofon

    private static func statusText(_ s: AVAuthorizationStatus) -> String {
        switch s {
        case .authorized: return "granted"
        case .denied: return "denied"
        case .restricted: return "restricted"
        case .notDetermined: return "prompt"
        @unknown default: return "prompt"
        }
    }

    @objc func mediaStatus(_ call: CAPPluginCall) {
        call.resolve([
            "camera": TorChatPlugin.statusText(AVCaptureDevice.authorizationStatus(for: .video)),
            "microphone": TorChatPlugin.statusText(AVCaptureDevice.authorizationStatus(for: .audio))
        ])
    }

    /// Fragt iOS einmal nach dem Zugriff. Danach erscheint die App in den iPhone-Einstellungen
    /// mit einem Schalter für Kamera bzw. Mikrofon.
    @objc func requestMedia(_ call: CAPPluginCall) {
        let media: AVMediaType = call.getString("type") == "microphone" ? .audio : .video
        switch AVCaptureDevice.authorizationStatus(for: media) {
        case .authorized:
            call.resolve(["granted": true])
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: media) { ok in call.resolve(["granted": ok]) }
        default:
            call.resolve(["granted": false])
        }
    }

    /// Öffnet den nativen QR-Scanner. Antwort: {data} oder {cancelled: true} oder {error}.
    @objc func scanQR(_ call: CAPPluginCall) {
        let title = call.getString("title") ?? "Code scannen"
        let present = {
            DispatchQueue.main.async {
                guard let vc = self.bridge?.viewController else { call.resolve(["error": "Keine Ansicht"]); return }
                let scanner = QRScannerViewController(title: title) { text, error in
                    if let t = text { call.resolve(["data": t]) }
                    else if let e = error { call.resolve(["error": e]) }
                    else { call.resolve(["cancelled": true]) }
                }
                vc.present(scanner, animated: true)
            }
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            present()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { ok in
                if ok { present() } else { call.resolve(["denied": true]) }
            }
        default:
            call.resolve(["denied": true])
        }
    }

    /// Öffnet die Seite dieser App in den iPhone-Einstellungen.
    @objc func openSettings(_ call: CAPPluginCall) {
        DispatchQueue.main.async {
            guard let url = URL(string: UIApplication.openSettingsURLString) else { call.reject("Keine Einstellungen"); return }
            UIApplication.shared.open(url) { _ in call.resolve() }
        }
    }

    // MARK: - Ton

    /// Nur Ton: Wir bitten iOS ausschließlich um die Erlaubnis für Töne, nicht für Banner oder Text.
    private func requestSoundPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.sound]) { _, _ in }
    }

    private func playSound() {
        let content = UNMutableNotificationContent()
        content.sound = .default
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req) { _ in }
    }
}

/// Protokoll nur in Entwickler-Bauten (Simulator-Selbsttest); in der installierbaren Version leer.
@inline(__always) func dlog(_ text: @autoclosure () -> String) {
    #if DEBUG
    NSLog("UKI: %@", text())
    #endif
}
