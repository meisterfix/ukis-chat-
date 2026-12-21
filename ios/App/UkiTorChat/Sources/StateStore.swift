import Foundation

/// Bewahrt den Zustand EINES offenen Kanals auf, damit er einen App-Neustart übersteht.
/// Der Inhalt ist schon im JavaScript-Teil verschlüsselt (Schlüssel aus dem Login-Passwort, nie gespeichert).
/// Datei: erste Zeile Ablaufzeit (Millisekunden), danach die verschlüsselten Daten. Nachrichten werden nie gespeichert.
///
/// Unterschied zu Android: iOS erlaubt keinen Wecker, der eine geschlossene App aufweckt.
/// Abgelaufene Daten werden deshalb beim nächsten Start der App gelöscht (und bei jedem Laden geprüft).
/// Die Datei ist von iCloud-/iTunes-Sicherungen ausgenommen und nur bei entsperrtem Gerät lesbar.
enum StateStore {
    private static let lock = NSLock()

    private static var file: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("uki.state")
    }

    static func save(_ data: String, expires: Int64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let fm = FileManager.default
        do {
            var dir = file.deletingLastPathComponent()
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            var v = URLResourceValues()
            v.isExcludedFromBackup = true
            try? dir.setResourceValues(v)
            let content = "\(expires)\n\(data)"
            try Data(content.utf8).write(to: file, options: [.atomic, .completeFileProtection])
            var f = file
            try? f.setResourceValues(v)
            return true
        } catch {
            return false
        }
    }

    static func load() -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let raw = try? Data(contentsOf: file), let s = String(data: raw, encoding: .utf8),
              let nl = s.firstIndex(of: "\n"), let exp = Int64(s[s.startIndex..<nl]) else {
            clearLocked()
            return nil
        }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        if exp <= now { clearLocked(); return nil }
        return String(s[s.index(after: nl)...])
    }

    static func clear() {
        lock.lock(); defer { lock.unlock() }
        clearLocked()
    }

    static func purgeExpired() { _ = load() }

    private static func clearLocked() {
        overwrite(file)
        try? FileManager.default.removeItem(at: file)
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
