import XCTest
@testable import JiuHua

final class ICMPParserTests: XCTestCase {

    // MARK: - Checksum

    /// RFC 1071 worked example:
    ///   input  = 00 01 f2 03 f4 f5 f6 f7
    ///   sum    = 0x0001 + 0xf203 + 0xf4f5 + 0xf6f7
    ///          = 0x2DCE0 → fold → 0x0DCE1 → fold → 0xDCE2
    ///   ~0xDCE2 = 0x221D
    func testChecksumMatchesRFCWorkedExample() {
        let bytes: [UInt8] = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]
        XCTAssertEqual(ICMPParser.inCksum(bytes), 0x220D)
    }

    /// When you checksum a packet with the checksum field zeroed and
    /// then set those bytes to the result, recomputing over the whole
    /// packet must yield 0.
    func testChecksumSelfVerifies() {
        var packet = ICMPParser.buildEchoRequest(
            family: .v4,
            seq: 42,
            cookie: 0xBEEF,
            payloadBytes: 56
        )
        // buildEchoRequest already wrote the checksum. A second pass
        // (checksum bytes now non-zero) should fold to 0.
        let verify = ICMPParser.inCksum(packet)
        XCTAssertEqual(verify, 0, "received packet's checksum must verify to 0")

        // Belt & braces — zero it, recompute, and compare.
        let cs = (UInt16(packet[2]) << 8) | UInt16(packet[3])
        packet[2] = 0
        packet[3] = 0
        XCTAssertEqual(ICMPParser.inCksum(packet), cs)
    }

    // MARK: - Echo Request builder

    func testBuildEchoRequestV4ShapesHeader() {
        let pkt = ICMPParser.buildEchoRequest(
            family: .v4,
            seq: 0x1234,
            cookie: 0xABCD,
            payloadBytes: 56
        )
        XCTAssertEqual(pkt.count, 8 + 56)
        XCTAssertEqual(pkt[0], 8, "ICMPv4 Echo Request type")
        XCTAssertEqual(pkt[1], 0, "code=0")
        XCTAssertEqual(pkt[6], 0x12, "seq hi")
        XCTAssertEqual(pkt[7], 0x34, "seq lo")
        XCTAssertEqual(pkt[8], 0xAB, "cookie hi")
        XCTAssertEqual(pkt[9], 0xCD, "cookie lo")
        XCTAssertFalse(pkt[2] == 0 && pkt[3] == 0, "checksum should be non-zero")
    }

    func testBuildEchoRequestV6LeavesChecksumZero() {
        // ICMPv6 kernels fill the checksum themselves — we must leave
        // bytes [2][3] at zero or the kernel-computed value will be
        // wrong.
        let pkt = ICMPParser.buildEchoRequest(
            family: .v6,
            seq: 1,
            cookie: 0xCAFE,
            payloadBytes: 32
        )
        XCTAssertEqual(pkt[0], 128, "ICMPv6 Echo Request type")
        XCTAssertEqual(pkt[2], 0)
        XCTAssertEqual(pkt[3], 0)
    }

    // MARK: - IPv4 classification

    /// Canned IPv4 Echo Reply (type 0, IHL=5, our cookie, seq=7). Parser
    /// should classify and extract seq=7, hop=1.2.3.4.
    func testClassifyV4EchoReply() {
        let cookie: UInt16 = 0xAABB
        var pkt: [UInt8] = []

        // IPv4 header (20 bytes, IHL=5)
        pkt += [0x45, 0x00]                 // v=4, ihl=5, tos=0
        pkt += [0x00, 0x24]                 // total length = 36
        pkt += [0x00, 0x00, 0x00, 0x00]     // id, flags, frag
        pkt += [0x40, 0x01]                 // ttl=64, proto=ICMP
        pkt += [0x00, 0x00]                 // header checksum (ignored)
        pkt += [1, 2, 3, 4]                 // src = 1.2.3.4
        pkt += [5, 6, 7, 8]                 // dst

        // ICMP header (8B) + payload
        pkt += [0x00, 0x00]                 // type=0 (Echo Reply), code=0
        pkt += [0x00, 0x00]                 // cksum (not verified here)
        pkt += [0xAB, 0xCD]                 // identifier (not matched)
        pkt += [0x00, 0x07]                 // seq = 7
        // Payload: cookie + filler
        pkt += [UInt8(cookie >> 8), UInt8(cookie & 0xFF)]
        pkt += [0xFF, 0xFF, 0xFF, 0xFF]

        let reply = ICMPParser.classifyV4(bytes: pkt, rttMs: 12.3, cookie: cookie)
        XCTAssertNotNil(reply)
        XCTAssertEqual(reply?.seq, 7)
        XCTAssertEqual(reply?.hop, "1.2.3.4")
        XCTAssertEqual(reply?.kind, .echoReply)
        XCTAssertEqual(reply?.rttMs, 12.3)
    }

    /// An Echo Reply with a different cookie must be rejected — it's
    /// someone else's traffic that happened to hit our socket.
    func testClassifyV4RejectsForeignCookie() {
        var pkt: [UInt8] = []
        pkt += [0x45, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00,
                0x40, 0x01, 0x00, 0x00, 9, 9, 9, 9, 5, 6, 7, 8]
        pkt += [0x00, 0x00, 0x00, 0x00, 0xAB, 0xCD, 0x00, 0x01]
        pkt += [0xDE, 0xAD, 0, 0, 0, 0]

        let reply = ICMPParser.classifyV4(bytes: pkt, rttMs: 1.0, cookie: 0xBEEF)
        XCTAssertNil(reply)
    }

    /// Time-Exceeded carries the original IP+ICMP header as payload.
    /// Parser must reach into that to pull the sequence number.
    func testClassifyV4TimeExceededReadsInnerSeq() {
        let cookie: UInt16 = 0xFEED
        var pkt: [UInt8] = []
        // Outer IP (20B)
        pkt += [0x45, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00, 0x00,
                0x40, 0x01, 0x00, 0x00, 10, 20, 30, 40, 5, 6, 7, 8]
        // Outer ICMP Time Exceeded (8B)
        pkt += [11, 0, 0, 0, 0, 0, 0, 0]
        // Inner IP (20B, IHL=5)
        pkt += [0x45, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00,
                0x01, 0x01, 0x00, 0x00, 9, 9, 9, 9, 5, 6, 7, 8]
        // Inner ICMP Echo Request (first 8 bytes) + cookie
        pkt += [8, 0, 0, 0, 0xAB, 0xCD, 0x00, 0x2A,
                UInt8(cookie >> 8), UInt8(cookie & 0xFF)]

        let reply = ICMPParser.classifyV4(bytes: pkt, rttMs: 5.0, cookie: cookie)
        XCTAssertNotNil(reply)
        XCTAssertEqual(reply?.seq, 0x2A)
        XCTAssertEqual(reply?.hop, "10.20.30.40")
        XCTAssertEqual(reply?.kind, .timeExceeded)
    }

    func testClassifyV4UnreachableCarriesCode() {
        let cookie: UInt16 = 0x1234
        var pkt: [UInt8] = []
        pkt += [0x45, 0x00, 0x00, 0x38, 0, 0, 0, 0,
                0x40, 0x01, 0, 0, 50, 60, 70, 80, 5, 6, 7, 8]
        pkt += [3, 3, 0, 0, 0, 0, 0, 0]         // type=3, code=3 (port unreachable)
        pkt += [0x45, 0x00, 0x00, 0x24, 0, 0, 0, 0,
                0x01, 0x01, 0, 0, 1, 1, 1, 1, 5, 6, 7, 8]
        pkt += [8, 0, 0, 0, 0xAB, 0xCD, 0x00, 0x09,
                UInt8(cookie >> 8), UInt8(cookie & 0xFF)]

        let reply = ICMPParser.classifyV4(bytes: pkt, rttMs: 3.0, cookie: cookie)
        XCTAssertEqual(reply?.seq, 9)
        XCTAssertEqual(reply?.hop, "50.60.70.80")
        XCTAssertEqual(reply?.kind, .destinationUnreachable(code: 3))
    }

    /// IPv4 packets with IHL > 5 (extra options) used to silently
    /// mislabel — parser must pick up the variable IP header length.
    func testClassifyV4HandlesIHLGreaterThan5() {
        let cookie: UInt16 = 0x5555
        var pkt: [UInt8] = []
        // IHL=6 → 24-byte IP header (extra 4 bytes of options)
        pkt += [0x46, 0x00, 0x00, 0x28, 0, 0, 0, 0,
                0x40, 0x01, 0, 0, 100, 101, 102, 103, 5, 6, 7, 8,
                0x00, 0x00, 0x00, 0x00]             // IP option bytes
        pkt += [0, 0, 0, 0, 0xAB, 0xCD, 0x00, 0x15,
                UInt8(cookie >> 8), UInt8(cookie & 0xFF)]

        let reply = ICMPParser.classifyV4(bytes: pkt, rttMs: 7.0, cookie: cookie)
        XCTAssertEqual(reply?.seq, 0x15)
        XCTAssertEqual(reply?.hop, "100.101.102.103")
        XCTAssertEqual(reply?.kind, .echoReply)
    }

    // MARK: - IPv6 classification

    func testClassifyV6EchoReply() {
        let cookie: UInt16 = 0x7777
        var pkt: [UInt8] = []
        pkt += [129, 0, 0, 0]                   // type=129 (Echo Reply), code=0, cksum
        pkt += [0xAB, 0xCD, 0x01, 0x23]         // identifier, seq=0x0123
        pkt += [UInt8(cookie >> 8), UInt8(cookie & 0xFF)]
        pkt += [0, 0, 0, 0]

        let reply = ICMPParser.classifyV6(bytes: pkt, src: "fe80::1", rttMs: 2.5, cookie: cookie)
        XCTAssertEqual(reply?.seq, 0x0123)
        XCTAssertEqual(reply?.hop, "fe80::1")
        XCTAssertEqual(reply?.kind, .echoReply)
    }

    func testClassifyV6TimeExceededReadsInnerSeq() {
        let cookie: UInt16 = 0x9999
        var pkt: [UInt8] = []
        // Outer ICMPv6 Time Exceeded (type=3) — 8 bytes
        pkt += [3, 0, 0, 0, 0, 0, 0, 0]
        // Inner IPv6 header — 40 bytes (all zero except version nibble)
        pkt += [0x60, 0, 0, 0]                  // version=6
        pkt += Array(repeating: UInt8(0), count: 36)
        // Inner ICMPv6 (first 8B) + cookie
        pkt += [128, 0, 0, 0, 0xAB, 0xCD, 0x00, 0x33,
                UInt8(cookie >> 8), UInt8(cookie & 0xFF)]

        let reply = ICMPParser.classifyV6(bytes: pkt, src: "2001:db8::1", rttMs: 4.0, cookie: cookie)
        XCTAssertEqual(reply?.seq, 0x33)
        XCTAssertEqual(reply?.hop, "2001:db8::1")
        XCTAssertEqual(reply?.kind, .timeExceeded)
    }

    // MARK: - Failure helpers

    func testPingSummaryFailureShape() {
        let s = ICMPProbe.PingSummary.failure(host: "x", error: "resolve failed", count: 4)
        XCTAssertEqual(s.host, "x")
        XCTAssertEqual(s.sent, 0)
        XCTAssertEqual(s.received, 0)
        XCTAssertEqual(s.lossPct, 100.0)
        XCTAssertEqual(s.error, "resolve failed")
    }

    func testTraceSummaryFailureShape() {
        let s = Traceroute.TraceSummary.failure(host: "y", error: "no route")
        XCTAssertEqual(s.host, "y")
        XCTAssertTrue(s.hops.isEmpty)
        XCTAssertFalse(s.reachedTarget)
        XCTAssertEqual(s.error, "no route")
    }
}
