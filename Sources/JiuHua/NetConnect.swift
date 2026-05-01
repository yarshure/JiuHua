#if canImport(Network)
import Foundation
import Network

/// Outbound "connect + probe" engine. Dual-stack (IPv4/IPv6 via
/// `NWConnection`'s built-in resolver, which does Happy Eyeballs for
/// us), supports TCP + UDP, optional TLS, optional "send this line
/// then read back" for poor-man's protocol pokes.
///
/// Replaces the older `BSDProbe` helper — NWConnection gives us DNS,
/// IPv6, TLS, and — most importantly — respects `NEProxySettings` so
/// VPN-on probes exercise the tunnel path the same way real
/// application traffic does. Naming borrowed from `netcat(1)`; the
/// subset we implement is "client side, no listener, no stdin loop".
public enum NetConnect {

    public enum Transport: String, Sendable, Codable {
        case tcp
        case udp
    }

    public enum TLSMode: Sendable {
        /// Plain TCP / UDP.
        case off
        /// Default TLS configuration with SNI = host.
        case on
    }

    public enum Family: String, Sendable, Codable {
        case v4
        case v6
        case auto
    }

    public struct Result: Sendable, Codable {
        public let host: String
        public let port: UInt16
        public let transport: Transport
        public let tls: Bool
        public let family: Family
        public let resolved: String?
        public let connectMs: Double?
        public let firstByteMs: Double?
        public let bytesReceived: Int
        public let preview: String?       // up to `maxPreviewBytes` of the response
        public let sent: Int              // how many bytes of the user-supplied sendLine landed
        public let error: String?

        public init(
            host: String,
            port: UInt16,
            transport: Transport,
            tls: Bool,
            family: Family,
            resolved: String?,
            connectMs: Double?,
            firstByteMs: Double?,
            bytesReceived: Int,
            preview: String?,
            sent: Int,
            error: String?
        ) {
            self.host = host; self.port = port; self.transport = transport
            self.tls = tls; self.family = family; self.resolved = resolved
            self.connectMs = connectMs; self.firstByteMs = firstByteMs
            self.bytesReceived = bytesReceived; self.preview = preview
            self.sent = sent; self.error = error
        }
    }

    /// Open a connection to `host:port`, optionally send a single
    /// line, optionally read back data until close / timeout.
    ///
    /// `sendLine` — if non-nil, the string is sent (with `\r\n`
    /// appended) right after the connection reaches `.ready`.
    /// `readTimeoutSec` — max time to wait for bytes (0 = don't read).
    /// `maxBytes` — cap on preview buffer (keeps memory bounded
    /// against a chatty server).
    public static func probe(
        host: String,
        port: UInt16,
        transport: Transport = .tcp,
        tls: TLSMode = .off,
        family: Family = .auto,
        sendLine: String? = nil,
        connectTimeoutSec: Double = 6.0,
        readTimeoutSec: Double = 4.0,
        maxBytes: Int = 4096
    ) async -> Result {
        let params = makeParams(transport: transport, tls: tls, family: family, sni: host)
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(host),
            port: NWEndpoint.Port(rawValue: port) ?? .http
        )
        let connection = NWConnection(to: endpoint, using: params)
        defer { connection.cancel() }

        let startedAt = Date()
        let once = CompleteOnce()

        return await withTaskGroup(of: Result.self, returning: Result.self) { group in
            group.addTask {
                await runProbe(
                    connection: connection,
                    host: host, port: port,
                    transport: transport, tlsOn: (tls == .on), family: family,
                    sendLine: sendLine,
                    startedAt: startedAt,
                    readTimeoutSec: readTimeoutSec,
                    maxBytes: maxBytes,
                    once: once
                )
            }
            group.addTask {
                try? await Task.sleep(nanoseconds: UInt64(connectTimeoutSec * 1_000_000_000))
                if once.take() {
                    return Self.failure(host: host, port: port, transport: transport, tls: tls == .on, family: family, error: "connect timeout (\(connectTimeoutSec)s)")
                }
                // Never surfaced if the real task already won.
                return Self.failure(host: host, port: port, transport: transport, tls: tls == .on, family: family, error: "unreachable")
            }
            let first = await group.next()!
            group.cancelAll()
            return first
        }
    }

    // MARK: - Implementation

    private static func makeParams(transport: Transport, tls: TLSMode, family: Family, sni: String) -> NWParameters {
        let params: NWParameters
        switch (transport, tls) {
        case (.tcp, .off): params = NWParameters.tcp
        case (.tcp, .on):
            let tlsOpts = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(tlsOpts.securityProtocolOptions, sni)
            params = NWParameters(tls: tlsOpts, tcp: NWProtocolTCP.Options())
        case (.udp, .off): params = NWParameters.udp
        case (.udp, .on):
            // DTLS over UDP — rare as a diagnostic; still useful for
            // QUIC stand-ins. NWProtocolTLS.Options with UDP switches
            // to DTLS automatically inside a DTLS-capable NWParameters.
            let tlsOpts = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(tlsOpts.securityProtocolOptions, sni)
            params = NWParameters(dtls: tlsOpts, udp: NWProtocolUDP.Options())
        }

        switch family {
        case .v4:
            params.requiredInterfaceType = .other // no-op; fallthrough
            let ipOpt = params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options
            ipOpt?.version = .v4
        case .v6:
            let ipOpt = params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options
            ipOpt?.version = .v6
        case .auto:
            break
        }
        return params
    }

    private static func runProbe(
        connection: NWConnection,
        host: String,
        port: UInt16,
        transport: Transport,
        tlsOn: Bool,
        family: Family,
        sendLine: String?,
        startedAt: Date,
        readTimeoutSec: Double,
        maxBytes: Int,
        once: CompleteOnce
    ) async -> Result {
        await withCheckedContinuation { (cont: CheckedContinuation<Result, Never>) in
            let buffer = ByteBuffer(max: maxBytes)
            let timing = NetConnectTiming()

            func emit(error: String?) {
                guard once.take() else { return }
                let preview = buffer.snapshot()
                let previewStr = decodePreview(preview)
                let snap = timing.snapshot()
                cont.resume(returning: Result(
                    host: host, port: port, transport: transport,
                    tls: tlsOn, family: family,
                    resolved: describeRemote(connection: connection),
                    connectMs: snap.connectAt.map { $0.timeIntervalSince(startedAt) * 1000 },
                    firstByteMs: snap.firstByteAt.map { $0.timeIntervalSince(startedAt) * 1000 },
                    bytesReceived: preview.count,
                    preview: previewStr,
                    sent: snap.sentBytes,
                    error: error
                ))
            }

            func scheduleReceive() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: maxBytes) { data, _, isComplete, err in
                    if let data, !data.isEmpty {
                        timing.recordFirstByteIfUnset()
                        buffer.append(data)
                    }
                    if let err {
                        emit(error: "recv: \(err)")
                        return
                    }
                    if isComplete || buffer.isFull() {
                        emit(error: nil)
                        return
                    }
                    scheduleReceive()
                }
            }

            connection.stateUpdateHandler = { newState in
                switch newState {
                case .ready:
                    timing.recordConnect()
                    if let line = sendLine {
                        let payload = (line + "\r\n").data(using: .utf8) ?? Data()
                        timing.setSent(payload.count)
                        connection.send(content: payload, completion: .contentProcessed { err in
                            if let err { emit(error: "send: \(err)"); return }
                            if readTimeoutSec > 0 {
                                scheduleReceive()
                            } else {
                                emit(error: nil)
                            }
                        })
                    } else if readTimeoutSec > 0 {
                        scheduleReceive()
                    } else {
                        // Connect-only probe — no send, no receive.
                        emit(error: nil)
                    }
                case .failed(let err):
                    emit(error: "\(err)")
                case .cancelled:
                    emit(error: "cancelled")
                default:
                    break
                }
            }

            // Read deadline — independent of connectTimeout so a
            // slow-to-respond server doesn't swallow the whole budget.
            if readTimeoutSec > 0 {
                DispatchQueue.global().asyncAfter(deadline: .now() + readTimeoutSec + 0.1) {
                    emit(error: nil) // no-op if a successful receive already fired
                }
            }

            connection.start(queue: .global(qos: .userInitiated))
        }
    }

    private static func describeRemote(connection: NWConnection) -> String? {
        guard let path = connection.currentPath,
              let remote = path.remoteEndpoint else { return nil }
        switch remote {
        case .hostPort(let host, _): return "\(host)"
        default: return "\(remote)"
        }
    }

    private static func decodePreview(_ bytes: Data) -> String? {
        guard !bytes.isEmpty else { return nil }
        if let s = String(data: bytes, encoding: .utf8) {
            return sanitize(s)
        }
        // Binary preview — hex pairs, first 64 bytes.
        let trimmed = bytes.prefix(64).map { String(format: "%02x", $0) }.joined(separator: " ")
        return trimmed
    }

    private static func sanitize(_ s: String) -> String {
        // Replace non-printable with · so line-based terminals don't
        // lose their cursor.
        var out = ""
        for ch in s {
            if ch.isASCII {
                let v = ch.asciiValue!
                if v == 0x09 || v == 0x0A || v == 0x0D || (v >= 0x20 && v < 0x7F) {
                    out.append(ch)
                } else {
                    out.append("·")
                }
            } else {
                out.append(ch)
            }
        }
        return out
    }

    public static func failure(
        host: String,
        port: UInt16,
        transport: Transport,
        tls: Bool,
        family: Family,
        error: String
    ) -> Result {
        Result(
            host: host, port: port, transport: transport, tls: tls, family: family,
            resolved: nil, connectMs: nil, firstByteMs: nil,
            bytesReceived: 0, preview: nil, sent: 0, error: error
        )
    }
}

// MARK: - Small helpers (module-internal)

final class ByteBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private let cap: Int
    init(max: Int) { self.cap = max }
    func append(_ new: Data) {
        lock.lock(); defer { lock.unlock() }
        let room = cap - data.count
        guard room > 0 else { return }
        data.append(new.prefix(room))
    }
    func snapshot() -> Data {
        lock.lock(); defer { lock.unlock() }
        return data
    }
    func isFull() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return data.count >= cap
    }
}

final class CompleteOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var taken = false
    func take() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !taken else { return false }
        taken = true
        return true
    }
}

/// Mutable connection-lifetime stats. Accessed from the NWConnection
/// queue + the receive completion — single-writer in practice, but
/// we lock anyway to satisfy Swift 6 Sendable inference without
/// cluttering the caller with @unchecked closures.
final class NetConnectTiming: @unchecked Sendable {
    private let lock = NSLock()
    private var _connectAt: Date?
    private var _firstByteAt: Date?
    private var _sentBytes: Int = 0

    struct Snapshot { let connectAt: Date?; let firstByteAt: Date?; let sentBytes: Int }

    func recordConnect() {
        lock.lock(); defer { lock.unlock() }
        if _connectAt == nil { _connectAt = Date() }
    }

    func recordFirstByteIfUnset() {
        lock.lock(); defer { lock.unlock() }
        if _firstByteAt == nil { _firstByteAt = Date() }
    }

    func setSent(_ n: Int) {
        lock.lock(); defer { lock.unlock() }
        _sentBytes = n
    }

    func snapshot() -> Snapshot {
        lock.lock(); defer { lock.unlock() }
        return Snapshot(connectAt: _connectAt, firstByteAt: _firstByteAt, sentBytes: _sentBytes)
    }
}

#endif // canImport(Network)
