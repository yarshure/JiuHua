import XCTest
@testable import JiuHua

#if canImport(Network)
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
#endif // canImport(Network) — ICMPParserTests references ICMPProbe (Apple-only)

// MARK: - Scenario engine

final class ScenarioTests: XCTestCase {

    // Built-ins must keep their structural promises — the rule
    // explainer and history viewer key off these.
    func testBuiltinScenariosShape() {
        for s in BuiltinScenarios.all {
            XCTAssertFalse(s.name.isEmpty, "name must be non-empty")
            XCTAssertFalse(s.target.isEmpty, "\(s.name): target must be non-empty")
            XCTAssertGreaterThanOrEqual(s.steps.count, 3, "\(s.name): need at least 3 steps")
            // Step ids should be unique within a scenario.
            let ids = s.steps.map(\.id)
            XCTAssertEqual(ids.count, Set(ids).count, "\(s.name): step ids must be unique")
        }
    }

    func testBuiltinLookupCaseInsensitive() {
        XCTAssertNotNil(BuiltinScenarios.lookup("teams"))
        XCTAssertNotNil(BuiltinScenarios.lookup("TEAMS"))
        XCTAssertNotNil(BuiltinScenarios.lookup("Zoom"))
        XCTAssertNil(BuiltinScenarios.lookup("nonsense"))
    }

    func testCustomScenarioWiresHost() {
        let s = BuiltinScenarios.custom(host: "api.example.com")
        XCTAssertEqual(s.target, "api.example.com")
        XCTAssertTrue(s.steps.allSatisfy { $0.command.contains("api.example.com") })
    }

    // Round-trip Codable so persisted runs survive struct evolution
    // (we add fields with default values; existing runs decode fine).
    func testScenarioRunRoundTrip() throws {
        let scenario = BuiltinScenarios.web
        let now = Date(timeIntervalSince1970: 1_730_000_000)
        let result = StepResult(
            stepID: "ping", label: "Reachability", command: "ping x 4",
            header: "ping x · 4/4 · avg 10ms · direct",
            sections: [.init(title: "Summary", lines: ["sent 4", "received 4"])],
            isError: false, durationMs: 1234.5
        )
        let original = ScenarioRun(
            scenario: scenario,
            startedAt: now,
            finishedAt: now.addingTimeInterval(12),
            totalDurationMs: 12000,
            results: [result],
            timedOut: false
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(original)

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode(ScenarioRun.self, from: data)

        XCTAssertEqual(decoded.scenario.name, original.scenario.name)
        XCTAssertEqual(decoded.results.count, 1)
        XCTAssertEqual(decoded.results[0].stepID, "ping")
        XCTAssertEqual(decoded.results[0].sections.count, 1)
        XCTAssertEqual(decoded.results[0].sections[0].lines, ["sent 4", "received 4"])
        XCTAssertEqual(decoded.totalDurationMs, 12000)
        XCTAssertEqual(decoded.startedAt.timeIntervalSinceReferenceDate,
                       original.startedAt.timeIntervalSinceReferenceDate,
                       accuracy: 0.001)
    }

    // The runner should drive every step through engine.execute and
    // produce a StepResult for each. Use the `help` command since
    // it always succeeds without I/O.
    func testRunnerDispatchesAllSteps() async {
        let scenario = Scenario(
            name: "smoke",
            displayName: "smoke",
            target: "localhost",
            steps: [
                .init(id: "a", label: "Help A", command: "help"),
                .init(id: "b", label: "Help B", command: "help")
            ]
        )
        let engine = ExplorerEngine(host: NullExplorerHost())
        let run = await ScenarioRunner.run(scenario, engine: engine)
        XCTAssertEqual(run.results.count, 2)
        XCTAssertFalse(run.timedOut)
        XCTAssertTrue(run.allOK)
        XCTAssertEqual(run.results[0].stepID, "a")
        XCTAssertEqual(run.results[1].stepID, "b")
    }

    // A non-optional step that errors should abort the rest of the
    // scenario. Optional steps don't.
    func testRunnerAbortsOnNonOptionalFailure() async {
        let scenario = Scenario(
            name: "abort",
            displayName: "abort",
            target: "x",
            steps: [
                .init(id: "first", label: "First", command: "no-such-command-here"),
                .init(id: "second", label: "Second", command: "help")
            ]
        )
        let engine = ExplorerEngine(host: NullExplorerHost())
        let run = await ScenarioRunner.run(scenario, engine: engine)
        // First step's `engine.execute` returns nil → StepResult marked
        // isError. Second step never runs because the first wasn't
        // optional.
        XCTAssertEqual(run.results.count, 1)
        XCTAssertTrue(run.results[0].isError)
        XCTAssertFalse(run.allOK)
    }

    // Storage round-trip: append two runs, read them back newest-first.
    func testStorageAppendAndRecent() throws {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("jiuhua-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let s = BuiltinScenarios.web
        let earlier = ScenarioRun(
            scenario: s,
            startedAt: Date(timeIntervalSince1970: 1_730_000_000),
            finishedAt: Date(timeIntervalSince1970: 1_730_000_010),
            totalDurationMs: 10_000, results: [], timedOut: false
        )
        let later = ScenarioRun(
            scenario: s,
            startedAt: Date(timeIntervalSince1970: 1_730_000_100),
            finishedAt: Date(timeIntervalSince1970: 1_730_000_115),
            totalDurationMs: 15_000, results: [], timedOut: false
        )
        try ScenarioStorage.append(earlier, to: tmp)
        try ScenarioStorage.append(later, to: tmp)

        let recent = ScenarioStorage.recent(in: tmp, limit: 10)
        XCTAssertEqual(recent.count, 2)
        // Newest first.
        XCTAssertEqual(recent[0].totalDurationMs, 15_000)
        XCTAssertEqual(recent[1].totalDurationMs, 10_000)
    }

    func testStorageRecentEmpty() {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("jiuhua-tests-empty-\(UUID().uuidString)", isDirectory: true)
        let runs = ScenarioStorage.recent(in: tmp, limit: 10)
        XCTAssertTrue(runs.isEmpty)
    }
}

// MARK: - DNSLookup wire format

#if canImport(Network)
final class DNSLookupTests: XCTestCase {

    /// A query for "example.com" type A id=0x1234 should produce the
    /// canonical RFC 1035 wire format. Verifies length and key bytes.
    func testEncodeAQuery() throws {
        let data = try XCTUnwrap(DNSLookup.encodeQuery(name: "example.com", type: 1, id: 0x1234))
        let bytes = Array(data)
        // Header: id, flags, qdcount, ancount, nscount, arcount
        XCTAssertEqual(bytes[0], 0x12)
        XCTAssertEqual(bytes[1], 0x34)
        XCTAssertEqual(bytes[2], 0x01)   // RD=1
        XCTAssertEqual(bytes[3], 0x00)
        XCTAssertEqual(bytes[4..<6], [0, 1])     // QDCOUNT=1
        XCTAssertEqual(bytes[6..<8], [0, 0])
        XCTAssertEqual(bytes[8..<10], [0, 0])
        XCTAssertEqual(bytes[10..<12], [0, 0])
        // QNAME: "example.com" → [7]example[3]com[0]
        XCTAssertEqual(bytes[12], 7)
        XCTAssertEqual(Array(bytes[13..<20]), Array("example".utf8))
        XCTAssertEqual(bytes[20], 3)
        XCTAssertEqual(Array(bytes[21..<24]), Array("com".utf8))
        XCTAssertEqual(bytes[24], 0)
        // QTYPE=1 (A), QCLASS=1 (IN)
        XCTAssertEqual(bytes[25..<27], [0, 1])
        XCTAssertEqual(bytes[27..<29], [0, 1])
    }

    func testEncodeRejectsOversizedLabel() {
        let huge = String(repeating: "a", count: 64)
        XCTAssertNil(DNSLookup.encodeQuery(name: huge, type: 1, id: 1))
    }

    /// Canned response: id=0x1234, RD=1 RA=1, qd=1 an=1.
    /// Question: example.com A IN
    /// Answer: pointer to offset 12, type A, class IN, TTL=300, RDLEN=4, RDATA=93.184.216.34
    func testParseSingleAResponse() {
        var p: [UInt8] = []
        p += [0x12, 0x34]                 // id
        p += [0x81, 0x80]                 // flags: response, RD, RA, NOERROR
        p += [0, 1, 0, 1, 0, 0, 0, 0]     // qd=1 an=1 ns=0 ar=0
        // Question
        p += [7] + Array("example".utf8)
        p += [3] + Array("com".utf8)
        p += [0]
        p += [0, 1, 0, 1]                 // QTYPE=A, QCLASS=IN
        // Answer — name pointer to offset 12 (start of QNAME)
        p += [0xC0, 0x0C]
        p += [0, 1]                       // type A
        p += [0, 1]                       // class IN
        p += [0, 0, 0x01, 0x2C]           // TTL=300
        p += [0, 4]                       // RDLENGTH=4
        p += [93, 184, 216, 34]           // RDATA

        let parsed = DNSLookup.parseResponse(bytes: p, expectedID: 0x1234)
        XCTAssertNil(parsed.error)
        XCTAssertEqual(parsed.rcode, "NOERROR")
        XCTAssertEqual(parsed.records.count, 1)
        XCTAssertEqual(parsed.records[0].type, "A")
        XCTAssertEqual(parsed.records[0].value, "93.184.216.34")
        XCTAssertEqual(parsed.records[0].ttl, 300)
    }

    func testParseMultipleARecords() {
        var p: [UInt8] = []
        p += [0xAB, 0xCD, 0x81, 0x80]
        p += [0, 1, 0, 2, 0, 0, 0, 0]
        // QName: "x.io"
        p += [1] + Array("x".utf8) + [2] + Array("io".utf8) + [0]
        p += [0, 1, 0, 1]
        // Two A answers, both pointer-to-12
        for ip in [[1, 2, 3, 4], [5, 6, 7, 8]] {
            p += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]
            p += ip.map { UInt8($0) }
        }
        let parsed = DNSLookup.parseResponse(bytes: p, expectedID: 0xABCD)
        XCTAssertNil(parsed.error)
        XCTAssertEqual(parsed.records.map(\.value), ["1.2.3.4", "5.6.7.8"])
    }

    func testParseRejectsIDMismatch() {
        var p: [UInt8] = [0xFF, 0xFF, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]
        p += [0]
        let parsed = DNSLookup.parseResponse(bytes: p, expectedID: 0x1234)
        XCTAssertEqual(parsed.error, "id mismatch")
        XCTAssertTrue(parsed.records.isEmpty)
    }

    func testParseNXDomain() {
        // NXDOMAIN: rcode=3, no answers
        let p: [UInt8] = [
            0x00, 0x01, 0x81, 0x83,      // flags 0x8183 = response + RD + RA + NXDOMAIN
            0, 1, 0, 0, 0, 0, 0, 0,
            // QName "nope"
            4, UInt8(ascii: "n"), UInt8(ascii: "o"), UInt8(ascii: "p"), UInt8(ascii: "e"),
            0, 0, 1, 0, 1
        ]
        let parsed = DNSLookup.parseResponse(bytes: p, expectedID: 1)
        XCTAssertEqual(parsed.rcode, "NXDOMAIN")
        XCTAssertTrue(parsed.records.isEmpty)
    }

    func testSkipNameHandlesPointer() {
        // 0xC0 0x0C in a buffer should skip past the 2-byte pointer.
        let p: [UInt8] = [0, 0, 0, 0, 0xC0, 0x0C, 0xFF]
        let after = DNSLookup.skipName(bytes: p, at: 4)
        XCTAssertEqual(after, 6)
    }
}
#endif // canImport(Network)

// MARK: - X509Mini

final class X509MiniTests: XCTestCase {

    // Known-correct UTCTime: "250415120000Z" → 2025-04-15 12:00:00 UTC.
    // (YY >= 50 would be 19YY per RFC 5280; here YY=25 → 2025.)
    func testUTCTimePost2000() {
        let d = X509Mini.parseUTCTime("250415120000Z")
        XCTAssertNotNil(d)
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        XCTAssertEqual(f.string(from: d!), "2025-04-15T12:00:00Z")
    }

    // YY >= 50 → 19YY per RFC 5280.
    func testUTCTimePre2000() {
        let d = X509Mini.parseUTCTime("991231235959Z")
        XCTAssertNotNil(d)
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        XCTAssertEqual(f.string(from: d!), "1999-12-31T23:59:59Z")
    }

    // GeneralizedTime: 4-digit year, used for dates >= 2050.
    func testGeneralizedTime() {
        let d = X509Mini.parseGeneralizedTime("20500101000000Z")
        XCTAssertNotNil(d)
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        XCTAssertEqual(f.string(from: d!), "2050-01-01T00:00:00Z")
    }

    func testGeneralizedTimeWithFractionalSeconds() {
        let d = X509Mini.parseGeneralizedTime("20260315094712.345Z")
        XCTAssertNotNil(d)
        // Integer seconds only; fractional ignored.
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        XCTAssertEqual(f.string(from: d!), "2026-03-15T09:47:12Z")
    }

    // Parse a canned SAN OCTET STRING contents.
    // DER: SEQUENCE { [2] "latch.test" (10 chars), [2] "*.latch.test.app" (16 chars) }
    //   30 1e                       SEQUENCE, 12 + 18 = 30 bytes total
    //     82 0a  6c 61 74 63 68 2e 74 65 73 74                          [2] "latch.test"
    //     82 10  2a 2e 6c 61 74 63 68 2e 74 65 73 74 2e 61 70 70        [2] "*.latch.test.app"
    func testSANParseTwoDNSNames() {
        let bytes: [UInt8] = [
            0x30, 0x1e,
            0x82, 0x0a, 0x6c, 0x61, 0x74, 0x63, 0x68, 0x2e, 0x74, 0x65, 0x73, 0x74,
            0x82, 0x10, 0x2a, 0x2e, 0x6c, 0x61, 0x74, 0x63, 0x68, 0x2e, 0x74, 0x65, 0x73, 0x74,
            0x2e, 0x61, 0x70, 0x70
        ]
        let sans = X509Mini.parseSANDNS(der: bytes)
        XCTAssertEqual(sans.count, 2)
        XCTAssertEqual(sans[0], "latch.test")
        XCTAssertEqual(sans[1], "*.latch.test.app")
    }

    // Non-DNS SAN entries (tag != 0x82) must be skipped, not included.
    // DER: SEQUENCE { [1] "me@example.com" (rfc822Name), [2] "api.example.com" }
    func testSANParseIgnoresNonDNS() {
        let bytes: [UInt8] = [
            0x30, 0x22,
            0x81, 0x0e, 0x6d, 0x65, 0x40, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
            0x82, 0x0f, 0x61, 0x70, 0x69, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d
        ]
        let sans = X509Mini.parseSANDNS(der: bytes)
        XCTAssertEqual(sans, ["api.example.com"])
    }

    // DERReader OID decoding — 2.5.29.17 (subjectAltName) is the ID
    // we must recognize inside Extension SEQUENCEs.
    // OID encoding of 2.5.29.17: [06 03 55 1d 11]
    //   55 = 40*2 + 5; 1d = 29; 11 = 17 (all < 0x80 so single-byte).
    func testOIDReaderSubjectAltName() throws {
        let bytes: [UInt8] = [0x06, 0x03, 0x55, 0x1d, 0x11]
        var r = DERReader(bytes: bytes)
        let oid = try r.readOID()
        XCTAssertEqual(oid, "2.5.29.17")
    }

    // Multi-byte OID component: 2.16.840.1.101.3.4.2.1 (SHA-256)
    //   06 09  60 86 48 01 65 03 04 02 01
    //   60 = 40*2 + 16 → "2.16"
    //   86 48 → high-bit-chained: ((0x06)<<7) | 0x48 = 0x348 = 840
    //   01 → "1"; 65 → "101"; 03 → "3"; 04 → "4"; 02 → "2"; 01 → "1"
    func testOIDReaderMultiByteComponent() throws {
        let bytes: [UInt8] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        var r = DERReader(bytes: bytes)
        let oid = try r.readOID()
        XCTAssertEqual(oid, "2.16.840.1.101.3.4.2.1")
    }

    func testDERLengthLongForm() throws {
        // 0x82 0x01 0x00  → length 256 (long-form, 2-byte length)
        let bytes: [UInt8] = [0x82, 0x01, 0x00]
        var r = DERReader(bytes: bytes)
        let len = try r.readLength()
        XCTAssertEqual(len, 256)
    }
}

