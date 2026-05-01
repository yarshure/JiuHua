#if canImport(Network)
import Foundation
import Security

/// Persisted config for the remote Explorer shell listener. JSON file
/// at `<group container>/latch-shell.json`. Mirrors the `monitor`
/// pattern (`nobel-config-server.json`) but with its own token — the
/// shell has wider reach than the config-server HTTP API, so no
/// shared secret.
public struct ShellSettings: Codable, Sendable, Equatable {

    public enum BindAddress: String, Codable, Sendable {
        case loopback       // 127.0.0.1 — same-device only
        case any            // 0.0.0.0 — LAN reachable
    }

    public var enabled: Bool
    public var port: UInt16
    public var bind: BindAddress
    /// 32-byte hex token. Clients send `AUTH <token>` as the first
    /// line; anything else drops the connection.
    public var token: String
    public var generatedAt: Date

    public init(
        enabled: Bool = false,
        port: UInt16 = 8999,
        bind: BindAddress = .loopback,
        token: String = ShellSettings.generateToken(),
        generatedAt: Date = Date()
    ) {
        self.enabled = enabled
        self.port = port
        self.bind = bind
        self.token = token
        self.generatedAt = generatedAt
    }

    public static func generateToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if rc != errSecSuccess {
            // Extremely unlikely — fall back to UUID-derived entropy.
            return UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    public func maskedToken() -> String {
        guard token.count >= 8 else { return "****" }
        let prefix = String(token.prefix(4))
        let suffix = String(token.suffix(4))
        return "\(prefix)…\(suffix)"
    }

    // MARK: - Persistence

    public static let fileName = "latch-shell.json"

    public static func load(in groupContainer: URL) -> ShellSettings? {
        let url = groupContainer.appendingPathComponent(fileName)
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(ShellSettings.self, from: data)
    }

    public static func loadOrCreate(in groupContainer: URL) -> ShellSettings {
        if let existing = load(in: groupContainer) { return existing }
        let fresh = ShellSettings()
        _ = fresh.save(in: groupContainer)
        return fresh
    }

    @discardableResult
    public func save(in groupContainer: URL) -> Bool {
        let url = groupContainer.appendingPathComponent(Self.fileName)
        guard let data = try? JSONEncoder().encode(self) else { return false }
        return (try? data.write(to: url, options: .atomic)) != nil
    }
}

#endif // canImport(Network)
