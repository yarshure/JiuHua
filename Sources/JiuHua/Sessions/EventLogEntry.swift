import Foundation

/// One JSONL row written by `Nobel.VPNEventLog`. Canonical Foundation-only
/// representation lifted from the iOS `LogListView.NobelProxyLogsModel`
/// private struct so Mac AppKit, iOS Insights, and tvOS surfaces all
/// decode the same shape.
public struct EventLogEntry: Decodable, Equatable, Sendable {
    public let sequence: UInt64?
    public let ts: String
    public let source: String
    public let event: String
    public let sessionID: String?
    public var vpnSessionStartedAt: String?
    public let metadata: [String: String]

    public init(
        sequence: UInt64?,
        ts: String,
        source: String,
        event: String,
        sessionID: String?,
        vpnSessionStartedAt: String?,
        metadata: [String: String]
    ) {
        self.sequence = sequence
        self.ts = ts
        self.source = source
        self.event = event
        self.sessionID = sessionID
        self.vpnSessionStartedAt = vpnSessionStartedAt
        self.metadata = metadata
    }
}

public enum EventLogParser {
    /// Decode a JSONL `event.log` file into entries. Lines that fail
    /// to parse are silently skipped — matches the existing iOS
    /// behavior so a single malformed row never strands the tail.
    /// `fallbackVPNSessionStartedAt` patches entries written before
    /// schema v2 added the field.
    public static func decodeEntries(
        from url: URL,
        fallbackVPNSessionStartedAt: String? = nil,
        decoder: JSONDecoder = JSONDecoder()
    ) throws -> [EventLogEntry] {
        let data = try Data(contentsOf: url)
        return decodeEntries(
            from: data,
            fallbackVPNSessionStartedAt: fallbackVPNSessionStartedAt,
            decoder: decoder
        )
    }

    public static func decodeEntries(
        from data: Data,
        fallbackVPNSessionStartedAt: String? = nil,
        decoder: JSONDecoder = JSONDecoder()
    ) -> [EventLogEntry] {
        let text = String(decoding: data, as: UTF8.self)
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")

        var parsed: [EventLogEntry] = []
        for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
            guard let lineData = String(line).data(using: .utf8),
                  var entry = try? decoder.decode(EventLogEntry.self, from: lineData) else {
                continue
            }
            if (entry.vpnSessionStartedAt?.isEmpty ?? true) {
                entry.vpnSessionStartedAt = fallbackVPNSessionStartedAt
            }
            parsed.append(entry)
        }
        return parsed
    }
}
