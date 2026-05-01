#if canImport(Network)
import Darwin
import Foundation
import Network

/// DNS lookup engine — two paths:
///
/// 1. **System resolver** (`getaddrinfo`) — what `ping` / `tls` / `nc`
///    use under the hood. On iOS in CN this is the device's primary
///    DNS, frequently poisoned for blocked domains. No TTL info; the
///    OS doesn't surface it.
/// 2. **Explicit resolver** (raw UDP DNS query) — talk to a chosen
///    server (`1.1.1.1`, `8.8.8.8`, etc) and parse the wire format
///    ourselves. This is the comparison reference: same domain, two
///    answers, one is the truth, the other is what your network /
///    ISP / OS resolver returned.
///
/// The product value is the diff. `nslook google.com` and
/// `nslook google.com -s 1.1.1.1` returning different IPs is
/// "explain" evidence that goes straight into the Lite verdict.
public enum DNSLookup {

    public enum QueryType: String, Sendable, Codable {
        case a = "A"
        case aaaa = "AAAA"
        /// Issue both A and AAAA in parallel.
        case any = "ANY"
    }

    public struct Record: Sendable, Codable, Equatable {
        public let type: String
        public let value: String
        public let ttl: UInt32?

        public init(type: String, value: String, ttl: UInt32?) {
            self.type = type
            self.value = value
            self.ttl = ttl
        }
    }

    public struct Result: Sendable, Codable {
        public let host: String
        /// nil = system resolver; otherwise IPv4 / IPv6 of the
        /// explicit server we sent the UDP query to.
        public let server: String?
        public let queryType: String
        public let records: [Record]
        public let elapsedMs: Double
        public let rcode: String?     // "NOERROR" / "NXDOMAIN" / etc — only on explicit path
        public let error: String?

        public init(host: String, server: String?, queryType: String, records: [Record], elapsedMs: Double, rcode: String?, error: String?) {
            self.host = host
            self.server = server
            self.queryType = queryType
            self.records = records
            self.elapsedMs = elapsedMs
            self.rcode = rcode
            self.error = error
        }
    }

    // MARK: - System resolver

    public static func systemResolve(host: String, type: QueryType = .any, timeoutSec: Double = 5.0) async -> Result {
        let start = Date()
        var hints = addrinfo()
        hints.ai_socktype = SOCK_DGRAM
        switch type {
        case .a: hints.ai_family = AF_INET
        case .aaaa: hints.ai_family = AF_INET6
        case .any: hints.ai_family = AF_UNSPEC
        }

        var res: UnsafeMutablePointer<addrinfo>? = nil
        let rc = getaddrinfo(host, nil, &hints, &res)
        defer { if let res = res { freeaddrinfo(res) } }

        let elapsed = Date().timeIntervalSince(start) * 1000

        if rc != 0 {
            return Result(
                host: host, server: nil, queryType: type.rawValue,
                records: [], elapsedMs: elapsed, rcode: nil,
                error: String(cString: gai_strerror(rc))
            )
        }

        var records: [Record] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = res
        while let node = cursor {
            let fam = node.pointee.ai_family
            if fam == AF_INET || fam == AF_INET6 {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let nrc = getnameinfo(
                    node.pointee.ai_addr,
                    node.pointee.ai_addrlen,
                    &host, socklen_t(host.count),
                    nil, 0,
                    NI_NUMERICHOST
                )
                if nrc == 0 {
                    let ip = String(cString: host)
                    records.append(Record(
                        type: fam == AF_INET ? "A" : "AAAA",
                        value: ip,
                        ttl: nil   // getaddrinfo doesn't surface TTL
                    ))
                }
            }
            cursor = node.pointee.ai_next
        }

        return Result(
            host: host, server: nil, queryType: type.rawValue,
            records: records, elapsedMs: elapsed, rcode: nil,
            error: records.isEmpty ? "no usable address" : nil
        )
    }

    // MARK: - Explicit resolver

    public static func resolveVia(
        host: String,
        server: String,
        type: QueryType = .a,
        timeoutSec: Double = 5.0
    ) async -> Result {
        // ANY means both A and AAAA in parallel.
        if type == .any {
            async let a = resolveVia(host: host, server: server, type: .a, timeoutSec: timeoutSec)
            async let aaaa = resolveVia(host: host, server: server, type: .aaaa, timeoutSec: timeoutSec)
            let (ra, raaaa) = await (a, aaaa)
            return Result(
                host: host, server: server, queryType: "ANY",
                records: ra.records + raaaa.records,
                elapsedMs: max(ra.elapsedMs, raaaa.elapsedMs),
                rcode: ra.rcode ?? raaaa.rcode,
                error: ra.records.isEmpty && raaaa.records.isEmpty
                    ? (ra.error ?? raaaa.error)
                    : nil
            )
        }

        let start = Date()
        let qtype: UInt16 = type == .a ? 1 : 28

        let id = UInt16.random(in: 1 ... .max)
        let queryBytes = encodeQuery(name: host, type: qtype, id: id)
        guard let queryData = queryBytes else {
            return Result(
                host: host, server: server, queryType: type.rawValue,
                records: [], elapsedMs: 0, rcode: nil,
                error: "invalid hostname"
            )
        }

        let result = await sendUDP(
            payload: queryData,
            server: server,
            timeoutSec: timeoutSec
        )
        let elapsed = Date().timeIntervalSince(start) * 1000

        switch result {
        case .failure(let err):
            return Result(
                host: host, server: server, queryType: type.rawValue,
                records: [], elapsedMs: elapsed, rcode: nil,
                error: err
            )
        case .success(let resp):
            let parsed = parseResponse(bytes: resp, expectedID: id)
            return Result(
                host: host, server: server, queryType: type.rawValue,
                records: parsed.records, elapsedMs: elapsed,
                rcode: parsed.rcode,
                error: parsed.records.isEmpty ? parsed.error : nil
            )
        }
    }

    // MARK: - UDP transport

    private enum SendResult {
        case success([UInt8])
        case failure(String)
    }

    private static func sendUDP(payload: Data, server: String, timeoutSec: Double) async -> SendResult {
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(server),
            port: NWEndpoint.Port(rawValue: 53) ?? .any
        )
        let connection = NWConnection(to: endpoint, using: .udp)
        defer { connection.cancel() }

        let once = DNSCompletionLatch()
        return await withTaskGroup(of: SendResult.self, returning: SendResult.self) { group in
            group.addTask {
                await runQuery(connection: connection, payload: payload, latch: once)
            }
            group.addTask {
                try? await Task.sleep(nanoseconds: UInt64(timeoutSec * 1_000_000_000))
                if once.take() {
                    return .failure("timeout (\(timeoutSec)s)")
                }
                return .failure("dummy")
            }
            let r = await group.next()!
            group.cancelAll()
            return r
        }
    }

    private static func runQuery(
        connection: NWConnection,
        payload: Data,
        latch: DNSCompletionLatch
    ) async -> SendResult {
        await withCheckedContinuation { (cont: CheckedContinuation<SendResult, Never>) in
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: payload, completion: .contentProcessed { err in
                        if let err {
                            if latch.take() { cont.resume(returning: .failure("send: \(err)")) }
                            return
                        }
                        connection.receiveMessage { data, _, _, recvErr in
                            if let recvErr {
                                if latch.take() { cont.resume(returning: .failure("recv: \(recvErr)")) }
                                return
                            }
                            if let data {
                                if latch.take() { cont.resume(returning: .success([UInt8](data))) }
                            } else {
                                if latch.take() { cont.resume(returning: .failure("empty response")) }
                            }
                        }
                    })
                case .failed(let err):
                    if latch.take() { cont.resume(returning: .failure("\(err)")) }
                case .cancelled:
                    if latch.take() { cont.resume(returning: .failure("cancelled")) }
                default: break
                }
            }
            connection.start(queue: .global(qos: .userInitiated))
        }
    }

    // MARK: - Wire format (RFC 1035)

    /// Encode a single-question DNS query for `name`, type `qtype`,
    /// class IN (1). Returns nil if `name` has any label > 63 octets
    /// or total > 255 octets.
    static func encodeQuery(name: String, type qtype: UInt16, id: UInt16) -> Data? {
        var packet = Data()
        // Header
        packet.append(UInt8(id >> 8)); packet.append(UInt8(id & 0xFF))
        // flags: standard query, RD=1
        packet.append(0x01); packet.append(0x00)
        // QDCOUNT=1, ANCOUNT=NSCOUNT=ARCOUNT=0
        packet.append(0); packet.append(1)
        packet.append(0); packet.append(0)
        packet.append(0); packet.append(0)
        packet.append(0); packet.append(0)

        // QNAME: each label length-prefixed, terminated by 0
        let labels = name.split(separator: ".", omittingEmptySubsequences: true)
        var nameLen = 1 // trailing 0
        for label in labels {
            let bytes = Array(label.utf8)
            if bytes.count > 63 { return nil }
            nameLen += 1 + bytes.count
            if nameLen > 255 { return nil }
            packet.append(UInt8(bytes.count))
            packet.append(contentsOf: bytes)
        }
        packet.append(0)

        // QTYPE, QCLASS=IN(1)
        packet.append(UInt8(qtype >> 8)); packet.append(UInt8(qtype & 0xFF))
        packet.append(0); packet.append(1)
        return packet
    }

    /// Parse a DNS response. Returns the answer-section A/AAAA
    /// records plus rcode. Tolerant: malformed sections short-
    /// circuit to whatever was parsed before, with `error` set.
    static func parseResponse(bytes: [UInt8], expectedID: UInt16) -> (records: [Record], rcode: String?, error: String?) {
        guard bytes.count >= 12 else {
            return ([], nil, "response too short")
        }
        let id = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
        let flags = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        let qd = UInt16(bytes[4]) << 8 | UInt16(bytes[5])
        let an = UInt16(bytes[6]) << 8 | UInt16(bytes[7])
        let rcode = decodeRCode(flags & 0x000F)

        guard id == expectedID else {
            return ([], rcode, "id mismatch")
        }
        if flags & 0x8000 == 0 {
            return ([], rcode, "not a response")
        }

        var cursor = 12
        // Skip QD section (we know our own format)
        for _ in 0 ..< qd {
            guard let after = skipName(bytes: bytes, at: cursor) else {
                return ([], rcode, "truncated question")
            }
            cursor = after + 4 // QTYPE + QCLASS
            if cursor > bytes.count {
                return ([], rcode, "truncated question tail")
            }
        }

        var records: [Record] = []
        for _ in 0 ..< an {
            guard let after = skipName(bytes: bytes, at: cursor) else {
                return (records, rcode, "truncated answer name")
            }
            cursor = after
            guard cursor + 10 <= bytes.count else {
                return (records, rcode, "truncated answer header")
            }
            let rtype = UInt16(bytes[cursor]) << 8 | UInt16(bytes[cursor + 1])
            // skip class (2 bytes)
            let ttl = UInt32(bytes[cursor + 4]) << 24 | UInt32(bytes[cursor + 5]) << 16
                   | UInt32(bytes[cursor + 6]) << 8  | UInt32(bytes[cursor + 7])
            let rdlen = Int(UInt16(bytes[cursor + 8]) << 8 | UInt16(bytes[cursor + 9]))
            cursor += 10
            guard cursor + rdlen <= bytes.count else {
                return (records, rcode, "truncated rdata")
            }
            let rdata = Array(bytes[cursor ..< cursor + rdlen])
            cursor += rdlen

            if rtype == 1, rdata.count == 4 {
                let ip = "\(rdata[0]).\(rdata[1]).\(rdata[2]).\(rdata[3])"
                records.append(Record(type: "A", value: ip, ttl: ttl))
            } else if rtype == 28, rdata.count == 16 {
                let ip = formatIPv6(rdata)
                records.append(Record(type: "AAAA", value: ip, ttl: ttl))
            }
            // Other types (CNAME, SOA, TXT, …) are ignored for v1 —
            // not what `nslook` is asking about.
        }

        return (records, rcode, records.isEmpty ? "no A/AAAA records" : nil)
    }

    /// Walk a (possibly compressed) DNS name starting at `at`.
    /// Returns the offset just past the end of the name on success.
    static func skipName(bytes: [UInt8], at start: Int) -> Int? {
        var cursor = start
        var hops = 0
        while cursor < bytes.count {
            let len = bytes[cursor]
            if len == 0 {
                return cursor + 1
            }
            if len & 0xC0 == 0xC0 {
                // Pointer — 2-byte field, advances cursor past the
                // pointer in the *original* stream and we're done.
                return cursor + 2
            }
            cursor += 1 + Int(len)
            hops += 1
            if hops > 128 { return nil } // pathological loop guard
        }
        return nil
    }

    private static func decodeRCode(_ raw: UInt16) -> String {
        switch raw {
        case 0: return "NOERROR"
        case 1: return "FORMERR"
        case 2: return "SERVFAIL"
        case 3: return "NXDOMAIN"
        case 4: return "NOTIMP"
        case 5: return "REFUSED"
        default: return "RCODE_\(raw)"
        }
    }

    private static func formatIPv6(_ rdata: [UInt8]) -> String {
        // Build "x:x:x:x:x:x:x:x" then collapse the longest zero
        // run via inet_ntop for canonicalization.
        var addr = in6_addr()
        _ = withUnsafeMutableBytes(of: &addr) { buf in
            memcpy(buf.baseAddress, rdata, min(buf.count, rdata.count))
        }
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_ntop(AF_INET6, &addr, &out, socklen_t(INET6_ADDRSTRLEN)) != nil {
            return String(cString: out)
        }
        return rdata.map { String(format: "%02x", $0) }.joined(separator: ":")
    }
}

private final class DNSCompletionLatch: @unchecked Sendable {
    private let lock = NSLock()
    private var taken = false
    func take() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !taken else { return false }
        taken = true
        return true
    }
}

#endif // canImport(Network)
