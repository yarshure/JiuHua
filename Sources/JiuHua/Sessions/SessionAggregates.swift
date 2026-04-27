import Foundation

/// Per-domain rollup across one or more event-log windows.
public struct DomainSummary: Equatable, Sendable {
    public let domain: String
    public var ips: Set<String>
    public var sources: Set<String>
    public var queryCount: Int
    public var replyCount: Int
    public var sessionCount: Int
    public var proxies: Set<String>
    public var vpnSessions: Set<String>
    public var totalBytesUp: Int64
    public var totalBytesDown: Int64

    public init(domain: String) {
        self.domain = domain
        self.ips = []
        self.sources = []
        self.queryCount = 0
        self.replyCount = 0
        self.sessionCount = 0
        self.proxies = []
        self.vpnSessions = []
        self.totalBytesUp = 0
        self.totalBytesDown = 0
    }
}

public struct ProxySummary: Equatable, Sendable {
    public let proxy: String
    public var domains: Set<String>
    public var ips: Set<String>
    public var routeCount: Int
    public var successCount: Int
    public var failureCount: Int
    public var averageConnectLatencyMS: Double?
    public var averageFirstByteLatencyMS: Double?
    public var vpnSessions: Set<String>
    public var totalBytesUp: Int64
    public var totalBytesDown: Int64

    public init(proxy: String) {
        self.proxy = proxy
        self.domains = []
        self.ips = []
        self.routeCount = 0
        self.successCount = 0
        self.failureCount = 0
        self.averageConnectLatencyMS = nil
        self.averageFirstByteLatencyMS = nil
        self.vpnSessions = []
        self.totalBytesUp = 0
        self.totalBytesDown = 0
    }

    public var successRate: Double {
        guard routeCount > 0 else { return 0 }
        return Double(successCount) / Double(routeCount)
    }
}

public struct IPSummary: Equatable, Sendable {
    public let ip: String
    public var domains: Set<String>
    public var sessionCount: Int
    public var transports: Set<String>
    public var ports: Set<String>
    public var vpnSessions: Set<String>
    public var totalBytesUp: Int64
    public var totalBytesDown: Int64

    public init(ip: String) {
        self.ip = ip
        self.domains = []
        self.sessionCount = 0
        self.transports = []
        self.ports = []
        self.vpnSessions = []
        self.totalBytesUp = 0
        self.totalBytesDown = 0
    }
}

/// Per-session rollup. Byte counts come from the finish/tick events:
/// Everest `session.close` / `session.tick` use `total_up_bytes` /
/// `total_down_bytes`; Nobel `nobel.session.close` uses
/// `bytes_outbound` / `bytes_inbound` — unified into up/down here.
/// Direction convention matches the emitters:
///   bytesUp   = tunnel → remote (client uplink)
///   bytesDown = remote → tunnel (client downlink)
public struct SessionSummary: Equatable, Sendable, Identifiable {
    public let sessionID: String
    public var domain: String?
    public var ip: String?
    public var proxy: String?
    public var transport: String?
    public var connectLatencyMS: Double?
    public var firstByteLatencyMS: Double?
    public var vpnSessionStartedAt: String?
    /// Wall-clock timestamp of this flow's `session.open` event,
    /// parsed from `EventLogEntry.ts`. Used as the primary sort key
    /// for the dashboard's Active / History tables so row order
    /// matches request arrival order. Stays nil for malformed
    /// timestamps.
    public var startedAt: Date?
    public var didSucceed: Bool
    public var bytesUp: Int64
    public var bytesDown: Int64
    public var durationSeconds: Double?
    public var closedReason: String?
    /// Instantaneous up-link speed in bytes/sec, computed from the
    /// delta between the last two `session.tick` events. Stays at
    /// nil until at least two ticks have arrived.
    public var currentSpeedUpBPS: Double?
    /// Same as `currentSpeedUpBPS` for the down-link.
    public var currentSpeedDownBPS: Double?

    /// Source endpoint of the inbound dial — populated from the
    /// listener side. Loopback addr+port for Mac/iOS Lite (system proxy
    /// dial), LAN addr+port for clients dialing an Apple TV gateway.
    /// nil for events emitted by Everest's lwIP path.
    public var clientIP: String?
    public var clientPort: UInt16?

    /// Mac-only enrichment: which app/process owns the loopback dial.
    /// Populated by the libproc resolver wired into Nobel's
    /// `SessionLifecycleObserver.processResolver` at NobelService.start.
    /// nil on iOS/tvOS, on Apple TV peer-mirrored sessions, and on
    /// macOS sessions whose owner has already exited before we scan.
    public var processPath: String?
    public var processName: String?
    public var bundleID: String?

    public var id: String { sessionID }

    /// `true` while we haven't seen a `session.close` for this flow.
    /// Drives the Active vs History tab split in the dashboard.
    public var isActive: Bool { durationSeconds == nil && closedReason == nil }

    public init(sessionID: String) {
        self.sessionID = sessionID
        self.domain = nil
        self.ip = nil
        self.proxy = nil
        self.transport = nil
        self.connectLatencyMS = nil
        self.firstByteLatencyMS = nil
        self.vpnSessionStartedAt = nil
        self.startedAt = nil
        self.didSucceed = false
        self.bytesUp = 0
        self.bytesDown = 0
        self.durationSeconds = nil
        self.closedReason = nil
        self.currentSpeedUpBPS = nil
        self.currentSpeedDownBPS = nil
        self.clientIP = nil
        self.clientPort = nil
        self.processPath = nil
        self.processName = nil
        self.bundleID = nil
    }
}
