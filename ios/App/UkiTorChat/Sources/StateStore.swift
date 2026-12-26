import Foundation

/// Bewahrt den Zustand offener Chats auf (je Chat eine Datei), damit er einen App-Neustart übersteht.
/// Der Inhalt ist schon im JavaScript-Teil verschlüsselt (Schlüssel aus dem Login-Passwort, nie gespeichert).
/// Datei: erste Zeile Ablaufzeit (Millisekunden), danach die verschlüsselten Daten. Nachrichten werden nie gespeichert.
///
/// Unterschied zu Android: iOS erlaubt keinen Wecker, der eine geschlossene App aufweckt.
/// Abgelaufene Daten werden deshalb beim nächsten Start der App gelöscht (und bei jedem Laden geprüft).
/// Die Datei ist von iCloud-/iTunes-Sicherungen ausgenommen und nur bei entsperrtem Gerät lesbar.
enum StateStore {
    private static let lock = NSLock()

    private static let prefix = "uki.state."

    private static var dir: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }

    static func validId(_ id: String) -> Bool {
        id.range(of: "^[A-Za-z0-9]{1,40}$", options: .regularExpression) != nil
    }

    private static func file(_ id: String) -> URL { dir.appendingPathComponent(prefix + id) }

    /// "uki.state" (ohne Punkt am Ende) stammt aus Version 0.6 und wird nur noch gelöscht.
    private static func names() -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).filter { $0.hasPrefix("uki.state") }
    }

    static func save(_ id: String, _ data: String, expires: Int64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let fm = FileManager.default
        do {
            var d = dir
            try fm.createDirectory(at: d, withIntermediateDirectories: true)
            var v = URLResourceValues()
            v.isExcludedFromBackup = true
            try? d.setResourceValues(v)
            let content = "\(expires)\n\(data)"
            var f = file(id)
            try Data(content.utf8).write(to: f, options: [.atomic, .completeFileProtection])
            try? f.setResourceValues(v)
            return true
        } catch {
            return false
        }
    }

    /// Alle noch gültigen Chats. Abgelaufene oder beschädigte Dateien werden dabei gelöscht.
    static func loadAll() -> [(id: String, data: String)] {
        lock.lock(); defer { lock.unlock() }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        var out: [(id: String, data: String)] = []
        for name in names() {
            let url = dir.appendingPathComponent(name)
            guard name.hasPrefix(prefix), let raw = try? Data(contentsOf: url), let s = String(data: raw, encoding: .utf8),
                  let nl = s.firstIndex(of: "\n"), let exp = Int64(s[s.startIndex..<nl]), exp > now else {
                remove(url)
                continue
            }
            out.append((id: String(name.dropFirst(prefix.count)), data: String(s[s.index(after: nl)...])))
        }
        return out
    }

    static func clear(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        remove(file(id))
    }

    static func clear() {
        lock.lock(); defer { lock.unlock() }
        for name in names() { remove(dir.appendingPathComponent(name)) }
    }

    static func purgeExpired() { _ = loadAll() }

    private static func remove(_ url: URL) {
        overwrite(url)
        try? FileManager.default.removeItem(at: url)
    }

    /// Überschreibt eine Datei mit Nullen, bevor sie gelöscht wird.
    /// Hinweis: Auf Flash-Speicher ist das keine Garantie; den eigentlichen Schutz bietet die Verschlüsselung.
    static func overwrite(_ url: URL) {
        guard let h = try? FileHandle(forUpdating: url) else { return }
        defer { try? h.close() }
        let len = (try? h.seekToEnd()) ?? 0
        try? h.seek(toOffset: 0)
        let zero = Data(count: 4096)
        var off: UInt64 = 0
        while off < len {
            let n = Int(min(UInt64(zero.count), len - off))
            h.write(zero.prefix(n))
            off += UInt64(n)
        }
        try? h.synchronize()
    }
}
