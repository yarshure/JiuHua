#if canImport(Network)
import Darwin
import Foundation

/// TTL sweep built on `ICMPProbe.Session`. Mirrors SimpleTracer's
/// control flow — send N probes per TTL, collect Time Exceeded (v4
/// type 11 / v6 type 3) or Echo Reply (v4 type 0 / v6 type 129),
/// early-exit on reaching the target — but in pure Swift, with strict
/// type classification (SimpleTracer's "anything that isn't my reply
/// is a hop" can mislabel unrelated ICMP).
public enum Traceroute {

    public struct Probe: Sendable, Codable {
        public let src: String?
        public let rttMs: Double?

        public init(src: String?, rttMs: Double?) {
            self.src = src
            self.rttMs = rttMs
        }
    }

    public struct Hop: Sendable, Codable {
        public let ttl: Int
        public let probes: [Probe]

        public init(ttl: Int, probes: [Probe]) {
            self.ttl = ttl
            self.probes = probes
        }
    }

    public struct TraceSummary: Sendable, Codable {
        public let host: String
        public let resolved: String?
        public let family: String
        public let hops: [Hop]
        public let reachedTarget: Bool
        public let error: String?

        public init(
            host: String,
            resolved: String?,
            family: String,
            hops: [Hop],
            reachedTarget: Bool,
            error: String?
        ) {
            self.host = host
            self.resolved = resolved
            self.family = family
            self.hops = hops
            self.reachedTarget = reachedTarget
            self.error = error
        }
    }

    /// Probe `host` with TTLs 1...maxTTL, `probesPerTTL` per hop,
    /// `timeoutSec` collection deadline per hop. Streams each hop
    /// through `onHop` as it's built; returns the full summary.
    public static func run(
        host: String,
        family: ICMPProbe.Family = .auto,
        maxTTL: Int = 30,
        probesPerTTL: Int = 3,
        timeoutSec: Double = 2.0,
        onHop: @escaping @Sendable (Hop) -> Void = { _ in }
    ) async -> TraceSummary {
        let target: ICMPProbe.Target
        do {
            target = try ICMPProbe.resolve(host: host, family: family)
        } catch let ICMPProbe.ProbeError.resolveFailed(msg) {
            return .failure(host: host, error: "resolve failed: \(msg)")
        } catch {
            return .failure(host: host, error: "\(error)")
        }

        let session: ICMPProbe.Session
        do {
            session = try ICMPProbe.Session.open(target: target, timeoutSec: timeoutSec)
        } catch let ICMPProbe.ProbeError.socketFailed(e) {
            return .failure(host: host, error: "socket() errno=\(e) \(String(cString: strerror(e)))")
        } catch {
            return .failure(host: host, error: "\(error)")
        }
        defer { session.close() }

        var hops: [Hop] = []
        var reached = false
        var seqBase: UInt16 = 0

        for ttl in 1 ... maxTTL {
            let hop = await probeHop(
                session: session,
                ttl: ttl,
                probesPerTTL: probesPerTTL,
                seqBase: seqBase,
                timeoutSec: timeoutSec
            )
            hops.append(hop.hop)
            onHop(hop.hop)
            if hop.reachedTarget {
                reached = true
                break
            }
            seqBase = seqBase &+ UInt16(probesPerTTL)
        }

        return TraceSummary(
            host: host,
            resolved: target.display,
            family: target.family == .v4 ? "v4" : "v6",
            hops: hops,
            reachedTarget: reached,
            error: nil
        )
    }

    private struct HopResult {
        let hop: Hop
        let reachedTarget: Bool
    }

    /// Send N probes with the given TTL, then collect replies until
    /// every probe has matched or the per-hop deadline elapses.
    private static func probeHop(
        session: ICMPProbe.Session,
        ttl: Int,
        probesPerTTL: Int,
        seqBase: UInt16,
        timeoutSec: Double
    ) async -> HopResult {
        session.setHopLimit(Int32(ttl))

        // Send all probes as close together as we can — tight spacing
        // lets us attribute out-of-order replies reliably via seq.
        var sendTimes: [UInt16: Date] = [:]
        for offset in 0 ..< probesPerTTL {
            let seq = seqBase &+ UInt16(offset)
            if let sent = try? session.send(seq: seq, ttl: nil, payloadBytes: 56) {
                sendTimes[seq] = sent
            }
        }

        var probes = Array(repeating: Probe(src: nil, rttMs: nil), count: probesPerTTL)
        var reached = false

        // Use the earliest send as the deadline anchor. Worst case a
        // hop answers last, ~timeoutSec after the first send.
        let startDeadline = (sendTimes.values.min() ?? Date()).addingTimeInterval(timeoutSec)

        while Date() < startDeadline {
            let remaining = startDeadline.timeIntervalSinceNow
            guard remaining > 0 else { break }
            guard let raw = session.readOnce(timeoutSec: remaining) else { break }

            // Classify against each outstanding send — most replies
            // will match one.
            for (seq, sentAt) in sendTimes {
                guard let reply = session.classify(rawReply: raw, sentAt: sentAt) else { continue }
                guard reply.seq == seq else { continue }
                let offset = Int(seq &- seqBase)
                guard offset >= 0, offset < probes.count else { continue }
                probes[offset] = Probe(src: reply.hop, rttMs: reply.rttMs)
                if reply.kind == .echoReply { reached = true }
                sendTimes.removeValue(forKey: seq)
                break
            }

            if sendTimes.isEmpty { break }
        }

        return HopResult(
            hop: Hop(ttl: ttl, probes: probes),
            reachedTarget: reached
        )
    }
}

// MARK: - Summary helpers

extension Traceroute.TraceSummary {
    public static func failure(host: String, error: String) -> Traceroute.TraceSummary {
        Traceroute.TraceSummary(
            host: host,
            resolved: nil,
            family: "unknown",
            hops: [],
            reachedTarget: false,
            error: error
        )
    }
}

#endif // canImport(Network)
