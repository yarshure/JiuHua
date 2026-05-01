#if canImport(Network)
import Darwin
import Foundation

/// Pure-Swift ICMP echo engine (Apple SimplePing reimagined without
/// CFSocket / CFRunLoop / ObjC). Drives both Explorer's `ping` chat
/// command and the TTL sweep in `Traceroute`. Lives in JiuHua so the
/// iOS app target, the PacketTunnel extension, a future macOS CLI,
/// and unit tests all share one implementation.
///
/// Socket model: `SOCK_DGRAM + IPPROTO_ICMP` (v4) / `IPPROTO_ICMPV6`
/// (v6). These are the unprivileged "ICMP echo" sockets Darwin has
/// supported since iOS 4.3 — no `SOCK_RAW`, no extra entitlement on
/// top of what a plain iOS app already carries.
///
/// Darwin quirk worth writing down: DGRAM-ICMP on v4 delivers the
/// **entire IP packet** (outer IP header + ICMP body) to userspace;
/// on v6 it strips everything before the ICMPv6 header. The parser
/// here handles both.
public enum ICMPProbe {

    public enum Family: String, Sendable {
        case v4
        case v6
        case auto
    }

    public enum ReplyKind: Equatable, Sendable {
        case echoReply
        case timeExceeded
        case destinationUnreachable(code: UInt8)
        case other(type: UInt8, code: UInt8)
    }

    /// A single classified datagram off the socket.
    public struct Reply: Sendable {
        public let seq: UInt16
        public let hop: String
        public let rttMs: Double
        public let kind: ReplyKind

        public init(seq: UInt16, hop: String, rttMs: Double, kind: ReplyKind) {
            self.seq = seq
            self.hop = hop
            self.rttMs = rttMs
            self.kind = kind
        }
    }

    public struct PingSummary: Sendable, Codable {
        public let host: String
        public let resolved: String?
        public let family: String
        public let sent: Int
        public let received: Int
        public let lossPct: Double
        public let minMs: Double?
        public let avgMs: Double?
        public let maxMs: Double?
        public let error: String?

        public init(
            host: String,
            resolved: String?,
            family: String,
            sent: Int,
            received: Int,
            lossPct: Double,
            minMs: Double?,
            avgMs: Double?,
            maxMs: Double?,
            error: String?
        ) {
            self.host = host
            self.resolved = resolved
            self.family = family
            self.sent = sent
            self.received = received
            self.lossPct = lossPct
            self.minMs = minMs
            self.avgMs = avgMs
            self.maxMs = maxMs
            self.error = error
        }
    }

    public enum ProbeError: Error {
        case resolveFailed(String)
        case socketFailed(Int32)
        case sendFailed(Int32)
        case invalidHost
    }

    // MARK: - Ping entry point

    /// Fire `count` echo requests; stream each reply through
    /// `onReply`; return an aggregate summary.
    public static func ping(
        host: String,
        family: Family = .auto,
        count: Int = 4,
        intervalSec: Double = 1.0,
        timeoutSec: Double = 2.0,
        payloadBytes: Int = 56,
        onReply: @escaping @Sendable (Reply) -> Void = { _ in }
    ) async -> PingSummary {
        do {
            let target = try Self.resolve(host: host, family: family)
            let session = try Session.open(target: target, timeoutSec: timeoutSec)
            defer { session.close() }

            var rtts: [Double] = []
            rtts.reserveCapacity(count)

            for i in 0 ..< count {
                let seq = UInt16(i & 0xFFFF)
                let sendTime: Date
                do {
                    sendTime = try session.send(seq: seq, ttl: nil, payloadBytes: payloadBytes)
                } catch {
                    continue
                }

                // Wait up to timeoutSec for a reply matching this seq.
                // Ignore (but deliver) Time Exceeded / Unreachable —
                // they're not a success for ping but still worth
                // surfacing.
                let deadline = sendTime.addingTimeInterval(timeoutSec)
                while Date() < deadline {
                    let remaining = deadline.timeIntervalSinceNow
                    guard remaining > 0 else { break }
                    guard let raw = session.readOnce(timeoutSec: remaining) else { break }
                    guard let reply = session.classify(rawReply: raw, sentAt: sendTime) else { continue }
                    onReply(reply)
                    if reply.kind == .echoReply, reply.seq == seq {
                        rtts.append(reply.rttMs)
                        break
                    }
                    // Time Exceeded / Unreachable referencing our seq
                    // also ends this probe (the request is never
                    // coming back).
                    if reply.seq == seq { break }
                }

                if i < count - 1 {
                    let gap = UInt64(intervalSec * 1_000_000_000)
                    try? await Task.sleep(nanoseconds: gap)
                }
            }

            let received = rtts.count
            let loss = count == 0 ? 0 : Double(count - received) / Double(count) * 100.0
            return PingSummary(
                host: host,
                resolved: target.display,
                family: target.family == .v4 ? "v4" : "v6",
                sent: count,
                received: received,
                lossPct: loss,
                minMs: rtts.min(),
                avgMs: rtts.isEmpty ? nil : rtts.reduce(0, +) / Double(rtts.count),
                maxMs: rtts.max(),
                error: nil
            )
        } catch let ProbeError.resolveFailed(msg) {
            return .failure(host: host, error: "resolve failed: \(msg)", count: count)
        } catch let ProbeError.socketFailed(e) {
            return .failure(host: host, error: "socket() errno=\(e) \(String(cString: strerror(e)))", count: count)
        } catch {
            return .failure(host: host, error: "\(error)", count: count)
        }
    }

    // MARK: - DNS

    struct Target: Sendable {
        enum Fam: Sendable { case v4, v6 }
        let family: Fam
        let storage: sockaddr_storage
        let length: socklen_t
        let display: String
    }

    static func resolve(host: String, family: Family) throws -> Target {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_DGRAM
        switch family {
        case .v4: hints.ai_family = AF_INET
        case .v6: hints.ai_family = AF_INET6
        case .auto: hints.ai_family = AF_UNSPEC
        }

        var res: UnsafeMutablePointer<addrinfo>? = nil
        let rc = getaddrinfo(host, nil, &hints, &res)
        guard rc == 0, let first = res else {
            let msg = String(cString: gai_strerror(rc))
            throw ProbeError.resolveFailed(msg)
        }
        defer { freeaddrinfo(res) }

        // Prefer the requested family; with .auto take the first.
        // getaddrinfo already orders by platform preference.
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let node = cursor {
            let fam = node.pointee.ai_family
            if fam == AF_INET || fam == AF_INET6 {
                var storage = sockaddr_storage()
                let len = node.pointee.ai_addrlen
                _ = withUnsafeMutableBytes(of: &storage) { buf in
                    memcpy(buf.baseAddress, node.pointee.ai_addr, Int(len))
                }
                let display = Self.describe(storage: storage, length: len) ?? host
                return Target(
                    family: fam == AF_INET ? .v4 : .v6,
                    storage: storage,
                    length: len,
                    display: display
                )
            }
            cursor = node.pointee.ai_next
        }
        throw ProbeError.resolveFailed("no usable address")
    }

    static func describe(storage: sockaddr_storage, length: socklen_t) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        var s = storage
        let rc = withUnsafePointer(to: &s) { p -> Int32 in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getnameinfo(sa, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
            }
        }
        guard rc == 0 else { return nil }
        return String(cString: host)
    }

    // MARK: - Session (used by both ping and traceroute — module-internal)

    /// Owns one ICMP socket + in-flight bookkeeping. Callers drive
    /// the send/recv loop directly — no background dispatch, because
    /// traceroute needs tight control over TTL-per-send and matching.
    final class Session {
        let target: Target
        let fd: Int32
        /// 16-bit "magic" we embed in the first two payload bytes;
        /// lets us reject unrelated ICMP traffic that happens to hit
        /// this socket. (Kernel-filter usually does this for us, but
        /// stale entries occasionally slip through on Darwin.)
        let cookie: UInt16

        private init(target: Target, fd: Int32, cookie: UInt16) {
            self.target = target
            self.fd = fd
            self.cookie = cookie
        }

        static func open(target: Target, timeoutSec: Double) throws -> Session {
            let proto: Int32 = target.family == .v4 ? IPPROTO_ICMP : IPPROTO_ICMPV6
            let fam: Int32 = target.family == .v4 ? AF_INET : AF_INET6
            let fd = socket(fam, SOCK_DGRAM, proto)
            guard fd >= 0 else { throw ProbeError.socketFailed(errno) }

            // Receive timeout — acts as a ceiling for readOnce even
            // if the caller passes a larger value.
            let sec = Int(timeoutSec.rounded(.down))
            let usec = Int32((timeoutSec - Double(sec)) * 1_000_000)
            var tv = timeval(tv_sec: sec, tv_usec: usec)
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            let cookie = UInt16.random(in: 1 ... .max)
            return Session(target: target, fd: fd, cookie: cookie)
        }

        func close() { _ = Darwin.close(fd) }

        /// Set outgoing TTL / Hop Limit. Used by traceroute; ping
        /// passes nil.
        func setHopLimit(_ ttl: Int32) {
            var v = ttl
            if target.family == .v4 {
                _ = setsockopt(fd, IPPROTO_IP, IP_TTL, &v, socklen_t(MemoryLayout<Int32>.size))
            } else {
                _ = setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &v, socklen_t(MemoryLayout<Int32>.size))
            }
        }

        /// Build + send one echo request. Returns the send timestamp
        /// the caller uses to compute RTT.
        @discardableResult
        func send(seq: UInt16, ttl: Int32?, payloadBytes: Int) throws -> Date {
            if let ttl { setHopLimit(ttl) }

            let pkt = buildEchoRequest(seq: seq, payloadBytes: payloadBytes)
            var storage = target.storage
            let len = target.length
            let sentAt = Date()

            let rc: Int = pkt.withUnsafeBytes { raw -> Int in
                withUnsafePointer(to: &storage) { sp -> Int in
                    sp.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa -> Int in
                        Darwin.sendto(fd, raw.baseAddress, raw.count, 0, sa, len)
                    }
                }
            }
            if rc < 0 { throw ProbeError.sendFailed(errno) }
            return sentAt
        }

        /// Block up to `timeoutSec` waiting for one datagram.
        /// Returns the raw bytes + the peer sockaddr (IPv6 needs the
        /// peer address because DGRAM-ICMPv6 strips the outer v6
        /// header).
        func readOnce(timeoutSec: Double) -> RawReply? {
            // Use select() for the outer deadline — SO_RCVTIMEO
            // already applies but select lets the caller shave the
            // wait under `timeoutSec`.
            let sec = Int(timeoutSec.rounded(.down))
            let usec = Int32((timeoutSec - Double(sec)) * 1_000_000)
            var tv = timeval(tv_sec: sec, tv_usec: max(0, usec))

            var rset = fd_set()
            Self.fdSet(fd, set: &rset)
            let sel = select(fd + 1, &rset, nil, nil, &tv)
            guard sel > 0 else { return nil }

            var buffer = [UInt8](repeating: 0, count: 2048)
            var peer = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)

            let n = buffer.withUnsafeMutableBufferPointer { buf -> Int in
                withUnsafeMutablePointer(to: &peer) { pp -> Int in
                    pp.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa -> Int in
                        recvfrom(fd, buf.baseAddress, buf.count, 0, sa, &peerLen)
                    }
                }
            }
            guard n > 0 else { return nil }
            return RawReply(
                bytes: Array(buffer.prefix(n)),
                peer: peer,
                peerLen: peerLen,
                receivedAt: Date()
            )
        }

        /// Parse + classify a raw datagram. Returns nil if it doesn't
        /// look like one of ours (wrong cookie, wrong identifier).
        func classify(rawReply raw: RawReply, sentAt: Date) -> Reply? {
            let rtt = raw.receivedAt.timeIntervalSince(sentAt) * 1000.0
            if target.family == .v4 {
                return ICMPParser.classifyV4(bytes: raw.bytes, rttMs: rtt, cookie: cookie)
            } else {
                let src = ICMPProbe.describe(storage: raw.peer, length: raw.peerLen) ?? "?"
                return ICMPParser.classifyV6(bytes: raw.bytes, src: src, rttMs: rtt, cookie: cookie)
            }
        }

        func buildEchoRequest(seq: UInt16, payloadBytes: Int) -> [UInt8] {
            ICMPParser.buildEchoRequest(
                family: target.family == .v4 ? .v4 : .v6,
                seq: seq,
                cookie: cookie,
                payloadBytes: payloadBytes
            )
        }

        // MARK: fd_set bit twiddling

        private static func fdSet(_ fd: Int32, set: inout fd_set) {
            let intSize = MemoryLayout<Int32>.size * 8
            let index = Int(fd) / intSize
            let bit: Int32 = 1 << (Int(fd) % intSize)
            withUnsafeMutablePointer(to: &set) { ptr in
                ptr.withMemoryRebound(to: Int32.self, capacity: 32) { p in
                    p[index] |= bit
                }
            }
        }
    }

    struct RawReply: Sendable {
        let bytes: [UInt8]
        let peer: sockaddr_storage
        let peerLen: socklen_t
        let receivedAt: Date
    }
}

// MARK: - ICMPParser
//
// Pure-byte-array packet parsing + checksum + builder. Lifted out of
// the Session class so the unit test target can exercise it without
// opening a socket.

enum ICMPParser {
    enum Fam { case v4, v6 }

    static func classifyV4(bytes: [UInt8], rttMs: Double, cookie: UInt16) -> ICMPProbe.Reply? {
        // Darwin delivers the full IP packet. Outer IP header
        // length is (vhl & 0x0F) * 4 — don't assume 20.
        guard bytes.count >= 20 else { return nil }
        let vhl = bytes[0]
        let ihl = Int(vhl & 0x0F) * 4
        guard bytes.count >= ihl + 8 else { return nil }
        let icmpType = bytes[ihl]
        let icmpCode = bytes[ihl + 1]

        let src = "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"

        switch icmpType {
        case 0: // Echo Reply
            guard let seq = readSeq(payload: Array(bytes[ihl...]), expectingCookie: true, cookie: cookie) else {
                return nil
            }
            return ICMPProbe.Reply(seq: seq, hop: src, rttMs: rttMs, kind: .echoReply)
        case 11: // Time Exceeded — embedded original at offset ihl+8
            guard let seq = readEmbeddedSeqV4(bytes: bytes, outerIhl: ihl, cookie: cookie) else {
                return nil
            }
            return ICMPProbe.Reply(seq: seq, hop: src, rttMs: rttMs, kind: .timeExceeded)
        case 3: // Destination Unreachable
            guard let seq = readEmbeddedSeqV4(bytes: bytes, outerIhl: ihl, cookie: cookie) else {
                return nil
            }
            return ICMPProbe.Reply(seq: seq, hop: src, rttMs: rttMs, kind: .destinationUnreachable(code: icmpCode))
        default:
            return nil
        }
    }

    static func readEmbeddedSeqV4(bytes: [UInt8], outerIhl: Int, cookie: UInt16) -> UInt16? {
        // [outer IP][outer ICMP 8B][original IP][original ICMP 8B]
        let originalIPStart = outerIhl + 8
        guard bytes.count >= originalIPStart + 20 else { return nil }
        let vhl = bytes[originalIPStart]
        let innerIhl = Int(vhl & 0x0F) * 4
        let icmpStart = originalIPStart + innerIhl
        guard bytes.count >= icmpStart + 8 else { return nil }
        let payload = Array(bytes[icmpStart ..< min(bytes.count, icmpStart + 64)])
        return readSeq(payload: payload, expectingCookie: true, cookie: cookie)
    }

    static func classifyV6(bytes: [UInt8], src: String, rttMs: Double, cookie: UInt16) -> ICMPProbe.Reply? {
        // DGRAM-ICMPv6 on Darwin hands us the ICMPv6 packet directly
        // (no outer IPv6 header). Peer address comes from recvfrom.
        guard bytes.count >= 8 else { return nil }
        let icmpType = bytes[0]
        let icmpCode = bytes[1]

        switch icmpType {
        case 129: // Echo Reply
            guard let seq = readSeq(payload: bytes, expectingCookie: true, cookie: cookie) else { return nil }
            return ICMPProbe.Reply(seq: seq, hop: src, rttMs: rttMs, kind: .echoReply)
        case 3: // Time Exceeded — embedded original IPv6+ICMPv6
            guard let seq = readEmbeddedSeqV6(bytes: bytes, cookie: cookie) else { return nil }
            return ICMPProbe.Reply(seq: seq, hop: src, rttMs: rttMs, kind: .timeExceeded)
        case 1: // Destination Unreachable
            guard let seq = readEmbeddedSeqV6(bytes: bytes, cookie: cookie) else { return nil }
            return ICMPProbe.Reply(seq: seq, hop: src, rttMs: rttMs, kind: .destinationUnreachable(code: icmpCode))
        default:
            return nil
        }
    }

    static func readEmbeddedSeqV6(bytes: [UInt8], cookie: UInt16) -> UInt16? {
        // [outer ICMPv6 8B][original IPv6 40B][original ICMPv6 8B+]
        let icmpStart = 8 + 40
        guard bytes.count >= icmpStart + 8 else { return nil }
        let payload = Array(bytes[icmpStart ..< min(bytes.count, icmpStart + 64)])
        return readSeq(payload: payload, expectingCookie: true, cookie: cookie)
    }

    /// Given bytes starting at an ICMP header (type/code/cksum/id/seq/
    /// payload), return the sequence number if our cookie is the
    /// first two payload bytes (or don't check when cookie tracking
    /// is off — that mode is used by tests).
    static func readSeq(payload: [UInt8], expectingCookie: Bool, cookie: UInt16) -> UInt16? {
        guard payload.count >= 8 else { return nil }
        let seq = UInt16(payload[6]) << 8 | UInt16(payload[7])
        if expectingCookie {
            guard payload.count >= 10 else { return nil }
            let got = UInt16(payload[8]) << 8 | UInt16(payload[9])
            guard got == cookie else { return nil }
        }
        return seq
    }

    static func buildEchoRequest(family: Fam, seq: UInt16, cookie: UInt16, payloadBytes: Int) -> [UInt8] {
        let type: UInt8 = family == .v4 ? 8 : 128
        let code: UInt8 = 0
        // Header (8B) + payload. First 2 payload bytes = cookie; the
        // remainder is deterministic-but-distinct per seq so we can
        // eyeball packets in Wireshark without squinting.
        let payloadLen = max(payloadBytes, 2)
        var packet = [UInt8](repeating: 0, count: 8 + payloadLen)
        packet[0] = type
        packet[1] = code
        // checksum (2) — fill later
        packet[4] = UInt8(0xAB)
        packet[5] = UInt8(0xCD)
        packet[6] = UInt8(seq >> 8)
        packet[7] = UInt8(seq & 0xFF)
        packet[8] = UInt8(cookie >> 8)
        packet[9] = UInt8(cookie & 0xFF)
        for i in 10 ..< packet.count {
            packet[i] = UInt8(i & 0xFF)
        }
        if family == .v4 {
            // v6 checksum is filled by the kernel.
            let cs = inCksum(packet)
            packet[2] = UInt8((cs >> 8) & 0xFF)
            packet[3] = UInt8(cs & 0xFF)
        }
        return packet
    }

    /// Internet checksum (RFC 1071). Sum 16-bit words (big-endian),
    /// fold carries, one's-complement. Result is host-order; caller
    /// writes the two bytes out big-endian.
    static func inCksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        let n = bytes.count
        while i + 1 < n {
            let word = UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            sum &+= word
            i += 2
        }
        if i < n {
            sum &+= UInt32(bytes[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        let folded = UInt16(truncatingIfNeeded: sum)
        return ~folded
    }
}

// MARK: - Summary helpers

extension ICMPProbe.PingSummary {
    public static func failure(host: String, error: String, count: Int) -> ICMPProbe.PingSummary {
        ICMPProbe.PingSummary(
            host: host,
            resolved: nil,
            family: "unknown",
            sent: 0,
            received: 0,
            lossPct: 100.0,
            minMs: nil,
            avgMs: nil,
            maxMs: nil,
            error: error
        )
    }
}

#endif // canImport(Network)
