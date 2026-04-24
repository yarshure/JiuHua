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
}
