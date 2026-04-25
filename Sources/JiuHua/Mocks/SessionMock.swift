import Foundation

/// Synthesizes a fake call session as a sequence of `MockEvent`s
/// matching the wire format of real session events. The output is
/// schema-identical to what Everest's `SessionRegistry` emits, so
/// every chat command that already reads `session.open` /
/// `session.tick` / `session.close` will read these too.
public enum SessionMock {

    public struct Spec: Sendable {
        public let scenarioName: String   // "teams" / "zoom" / "web" / ...
        public let target: String         // "teams.microsoft.com"
        public let pattern: MockPattern
        public let durationSec: Int
        public let sessionID: String
        public let startedAt: Date
        public let remoteIP: String
        public let remotePort: UInt16
        public let localIP: String
        public let localPort: UInt16
        public let transport: String      // "tcp"
        public let family: String         // "ipv4" | "ipv6"
        public let decision: String       // "direct" | "proxy"

        public init(
            scenarioName: String,
            target: String,
            pattern: MockPattern,
            durationSec: Int = 240,
            sessionID: String? = nil,
            startedAt: Date = Date(),
            remoteIP: String? = nil,
            remotePort: UInt16 = 443,
            localIP: String = "192.168.1.42",
            localPort: UInt16? = nil,
            transport: String = "tcp",
            family: String = "ipv4",
            decision: String = "direct"
        ) {
            self.scenarioName = scenarioName
            self.target = target
            self.pattern = pattern
            self.durationSec = durationSec
            self.sessionID = sessionID ?? "mock-\(scenarioName)-\(pattern.rawValue)-\(Int(startedAt.timeIntervalSince1970))"
            self.startedAt = startedAt
            self.remoteIP = remoteIP ?? Self.deterministicRemoteIP(for: target)
            self.remotePort = remotePort
            self.localIP = localIP
            self.localPort = localPort ?? UInt16.random(in: 49152...65535)
            self.transport = transport
            self.family = family
            self.decision = decision
        }

        private static func deterministicRemoteIP(for host: String) -> String {
            // Hash → 4 octets in 13.0.0.0/8 (RFC 6890 reserves none of
            // 13/8 for documentation, but it's a Microsoft-ish range
            // so it reads plausibly in demos for teams/skype/etc).
            var hasher = Hasher()
            hasher.combine(host)
            let h = UInt32(truncatingIfNeeded: hasher.finalize())
            let a: UInt8 = 13
            let b = UInt8((h >> 16) & 0xFF)
            let c = UInt8((h >> 8) & 0xFF)
            let d = UInt8(h & 0xFF)
            return "\(a).\(b).\(c).\(d)"
        }
    }

    /// Build the full event sequence for one mock session: open + N
    /// ticks + close. N == `spec.durationSec` so the JSONL has one
    /// `session.tick` per second of synthetic call time.
    public static func generate(_ spec: Spec) -> [MockEvent] {
        var events: [MockEvent] = []
        events.reserveCapacity(spec.durationSec + 2)

        var seq: UInt64 = 0
        let startedISO = isoString(spec.startedAt)
        var totalUp: UInt64 = 0
        var totalDown: UInt64 = 0

        // session.open
        seq += 1
        events.append(MockEvent(
            sequence: seq,
            ts: startedISO,
            vpnSessionStartedAt: startedISO,
            event: "session.open",
            sessionID: spec.sessionID,
            metadata: openMetadata(spec: spec)
        ))

        // session.tick × durationSec
        for tickIndex in 0..<spec.durationSec {
            let tick = spec.pattern.tick(at: tickIndex, durationSec: spec.durationSec)
            totalUp = totalUp &+ tick.upBytesDelta
            totalDown = totalDown &+ tick.downBytesDelta
            let tickAt = spec.startedAt.addingTimeInterval(Double(tickIndex + 1))

            seq += 1
            events.append(MockEvent(
                sequence: seq,
                ts: isoString(tickAt),
                vpnSessionStartedAt: startedISO,
                event: "session.tick",
                sessionID: spec.sessionID,
                metadata: tickMetadata(spec: spec, tick: tick, totalUp: totalUp, totalDown: totalDown,
                                       elapsedSec: Double(tickIndex + 1))
            ))
        }

        // session.close
        let closedAt = spec.startedAt.addingTimeInterval(Double(spec.durationSec))
        seq += 1
        events.append(MockEvent(
            sequence: seq,
            ts: isoString(closedAt),
            vpnSessionStartedAt: startedISO,
            event: "session.close",
            sessionID: spec.sessionID,
            metadata: closeMetadata(spec: spec, totalUp: totalUp, totalDown: totalDown,
                                    durationSec: Double(spec.durationSec))
        ))

        return events
    }

    private static func openMetadata(spec: Spec) -> [String: String] {
        [
            "domains": spec.target,
            "remote_ip": spec.remoteIP,
            "remote_port": String(spec.remotePort),
            "local_ip": spec.localIP,
            "local_port": String(spec.localPort),
            "transport": spec.transport,
            "family": spec.family,
            "decision": spec.decision,
            "tls_handshake_ms": String(format: "%.0f", spec.pattern.tlsHandshakeMs),
            "first_byte_ms": String(format: "%.0f", spec.pattern.firstByteMs),
            "mock": "true",
            "mock_pattern": spec.pattern.rawValue,
            "mock_scenario": spec.scenarioName,
            "component": "everest"
        ]
    }

    private static func tickMetadata(
        spec: Spec, tick: MockTick,
        totalUp: UInt64, totalDown: UInt64, elapsedSec: Double
    ) -> [String: String] {
        [
            "domains": spec.target,
            "remote_ip": spec.remoteIP,
            "remote_port": String(spec.remotePort),
            "transport": spec.transport,
            "family": spec.family,
            "decision": spec.decision,
            "total_up_bytes": String(totalUp),
            "total_down_bytes": String(totalDown),
            "up_bps": String(tick.upBytesDelta * 8),
            "down_bps": String(tick.downBytesDelta * 8),
            "loss_pct": String(format: "%.4f", tick.lossPct),
            "rtt_ms": String(format: "%.1f", tick.rttMs),
            "jitter_ms": String(format: "%.1f", tick.jitterMs),
            "duration_seconds": String(format: "%.3f", elapsedSec),
            "mock": "true",
            "component": "everest"
        ]
    }

    private static func closeMetadata(
        spec: Spec, totalUp: UInt64, totalDown: UInt64, durationSec: Double
    ) -> [String: String] {
        [
            "domains": spec.target,
            "remote_ip": spec.remoteIP,
            "remote_port": String(spec.remotePort),
            "transport": spec.transport,
            "family": spec.family,
            "decision": spec.decision,
            "total_up_bytes": String(totalUp),
            "total_down_bytes": String(totalDown),
            "duration_seconds": String(format: "%.3f", durationSec),
            "reason": "mock_complete",
            "mock": "true",
            "component": "everest"
        ]
    }

    private static func isoString(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: date)
    }
}
