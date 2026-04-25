import Foundation

/// One JSONL row in `<group>/eventlog/<session>/event.log`.
///
/// Mirrors the wire shape of `VPNEventLog`'s entry struct (defined in
/// the Nobel package) so anything iOS-side that reads real session
/// events can also read mock-generated ones — there is no discriminator
/// distinguishing real from mock at the schema level. The directory
/// name (`mock-*`) is the only mock marker.
///
/// We keep this independent of Nobel because JiuHua sits below it in
/// the dependency graph and shouldn't import it. The fields are kept
/// in lockstep with Nobel's `VPNEventLogEntry` by hand — if the real
/// schema gains a field, mirror it here too.
public struct MockEvent: Codable, Sendable {
    public let schemaVersion: Int
    public let sequence: UInt64
    public let ts: String
    public let vpnSessionStartedAt: String?
    public let source: String
    public let level: String
    public let event: String
    public let sessionID: String?
    public let metadata: [String: String]

    public init(
        schemaVersion: Int = 1,
        sequence: UInt64,
        ts: String,
        vpnSessionStartedAt: String? = nil,
        source: String = "everest",
        level: String = "info",
        event: String,
        sessionID: String? = nil,
        metadata: [String: String] = [:]
    ) {
        self.schemaVersion = schemaVersion
        self.sequence = sequence
        self.ts = ts
        self.vpnSessionStartedAt = vpnSessionStartedAt
        self.source = source
        self.level = level
        self.event = event
        self.sessionID = sessionID
        self.metadata = metadata
    }
}
