import Foundation

/// Environment access that commands need from their hosting process.
/// Implemented by the iOS app (wrapping VPNManager / FileManager) and
/// by the PacketTunnel extension (wrapping its own NE APIs + the
/// App-Group container it shares with the app).
///
/// Protocol methods are `async` so implementers can do IPC under the
/// hood (e.g., the app's `vpnConnectedSince` reads from an NE RPC
/// response in some call paths). Return nil for "unknown / not
/// available"; commands short-circuit to a friendly message.
public protocol ExplorerHost: Sendable {
    /// App-Group container URL (iOS) or equivalent shared mount. Nil
    /// means commands that need disk access should print "not
    /// available in this context".
    var groupContainerURL: URL? { get async }

    /// When the current VPN connection went .connected. Nil if not
    /// currently connected or not known.
    var vpnConnectedSince: Date? { get async }

    /// Whether the VPN is currently up. Commands tag their output
    /// with "direct" vs "via tunnel" based on this.
    var vpnIsConnected: Bool { get async }

    /// Memory the NE process reports (via RPC from the app's side,
    /// or direct mach_task_info on the NE's side). Nil if unreachable.
    var tunnelMemoryBytes: UInt64? { get async }

    /// Optional: lets the `service` chat command flip the local
    /// listener (start / stop / status). Used for cross-machine
    /// remote control via `ShellListener` — a paired Mac can run
    /// `service start` to bring up a remote machine's proxy without
    /// physical access. Nil for hosts that don't run a service
    /// (CLI, tests, the iOS share-extension).
    var serviceController: ServiceController? { get async }
}

extension ExplorerHost {
    /// Default-nil so existing hosts keep compiling without
    /// adopting the new property. Adopters return a real
    /// `ServiceController` to opt into remote-control via shell.
    public var serviceController: ServiceController? { get async { nil } }
}

/// Lifecycle handle for the local listener service. Implementers
/// wire it to their platform's listener (LiteProxyController on
/// Mac, VPNManager on iOS). All methods async so platforms whose
/// start/stop are async-by-nature don't have to fake it.
public protocol ServiceController: Sendable {
    /// Snapshot — running, when it started, listener label.
    var status: ServiceStatus { get async }
    /// Bring the listener up. Idempotent — start while running is
    /// a no-op (returns the existing status).
    func start() async throws
    /// Tear the listener down. Idempotent — stop while idle is a
    /// no-op.
    func stop() async throws
}

public struct ServiceStatus: Sendable, Equatable {
    public let isRunning: Bool
    public let startedAt: Date?
    /// Free-form label like "http://127.0.0.1:4591" / "NEPacketTunnel".
    /// Surfaced to the user; not parsed by the protocol.
    public let endpoint: String?

    public init(isRunning: Bool, startedAt: Date? = nil, endpoint: String? = nil) {
        self.isRunning = isRunning
        self.startedAt = startedAt
        self.endpoint = endpoint
    }
}

/// Bare-bones host impl for isolated / CLI / test contexts — everything
/// is nil / false. Commands that touch nothing environmental
/// (ping/traceroute/tls/nc) still work; ones that need the VPN state
/// or group container gracefully say "not available".
public struct NullExplorerHost: ExplorerHost {
    public init() {}
    public var groupContainerURL: URL? { get async { nil } }
    public var vpnConnectedSince: Date? { get async { nil } }
    public var vpnIsConnected: Bool { get async { false } }
    public var tunnelMemoryBytes: UInt64? { get async { nil } }
    public var serviceController: ServiceController? { get async { nil } }
}
