import XCTest
@testable import JiuHua

final class MockTests: XCTestCase {

    // MARK: - SessionMock.generate

    func testGenerateProducesOpenTicksClose() {
        let spec = SessionMock.Spec(
            scenarioName: "teams",
            target: "teams.microsoft.com",
            pattern: .clean,
            durationSec: 5
        )
        let events = SessionMock.generate(spec)

        // 1 open + N ticks + 1 close
        XCTAssertEqual(events.count, 7)
        XCTAssertEqual(events.first?.event, "session.open")
        XCTAssertEqual(events.last?.event, "session.close")
        XCTAssertEqual(events.dropFirst().dropLast().filter { $0.event == "session.tick" }.count, 5)
    }

    func testSequenceIsMonotonicAndDense() {
        let spec = SessionMock.Spec(
            scenarioName: "web",
            target: "www.google.com",
            pattern: .clean,
            durationSec: 10
        )
        let seqs = SessionMock.generate(spec).map(\.sequence)
        XCTAssertEqual(seqs, Array(1...UInt64(seqs.count)))
    }

    func testCumulativeBytesAreMonotonic() {
        let spec = SessionMock.Spec(
            scenarioName: "zoom",
            target: "zoom.us",
            pattern: .clean,
            durationSec: 60
        )
        let ticks = SessionMock.generate(spec).filter { $0.event == "session.tick" }
        var lastUp: UInt64 = 0
        var lastDown: UInt64 = 0
        for tick in ticks {
            let up = UInt64(tick.metadata["total_up_bytes"] ?? "0") ?? 0
            let down = UInt64(tick.metadata["total_down_bytes"] ?? "0") ?? 0
            XCTAssertGreaterThanOrEqual(up, lastUp, "total_up_bytes regressed at seq \(tick.sequence)")
            XCTAssertGreaterThanOrEqual(down, lastDown, "total_down_bytes regressed at seq \(tick.sequence)")
            lastUp = up
            lastDown = down
        }
        XCTAssertGreaterThan(lastUp, 0, "clean call should ship some upstream bytes")
        XCTAssertGreaterThan(lastDown, lastUp, "down should outpace up for a video call")
    }

    func testSessionIDStaysStableAcrossEvents() {
        let spec = SessionMock.Spec(
            scenarioName: "teams",
            target: "teams.microsoft.com",
            pattern: .lossyLastMile,
            durationSec: 8
        )
        let ids = Set(SessionMock.generate(spec).compactMap(\.sessionID))
        XCTAssertEqual(ids.count, 1, "all events should share one sessionID")
        XCTAssertEqual(ids.first, spec.sessionID)
    }

    func testJSONLRoundTrip() throws {
        let spec = SessionMock.Spec(
            scenarioName: "web",
            target: "www.google.com",
            pattern: .ispCongested,
            durationSec: 12
        )
        let events = SessionMock.generate(spec)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let decoder = JSONDecoder()

        for event in events {
            let line = try encoder.encode(event)
            let decoded = try decoder.decode(MockEvent.self, from: line)
            XCTAssertEqual(decoded.event, event.event)
            XCTAssertEqual(decoded.sequence, event.sequence)
            XCTAssertEqual(decoded.metadata, event.metadata)
        }
    }

    // MARK: - MockPattern shape

    func testCleanPatternHasNoLoss() {
        for i in stride(from: 0, to: 240, by: 12) {
            XCTAssertEqual(MockPattern.clean.tick(at: i, durationSec: 240).lossPct, 0.0)
        }
    }

    func testLossyLastMileIsCleanThenDegrades() {
        // The plan describes a clean first 4:30 (270 ticks), then loss
        // climbs to ~2.5%. Test the corners + the degraded mid.
        let pattern = MockPattern.lossyLastMile
        XCTAssertEqual(pattern.tick(at: 200, durationSec: 300).lossPct, 0.0)
        XCTAssertGreaterThan(pattern.tick(at: 285, durationSec: 300).lossPct, 0.0)
        let final = pattern.tick(at: 299, durationSec: 300).lossPct
        XCTAssertGreaterThan(final, 0.020)
        XCTAssertLessThan(final, 0.030)
    }

    func testIspCongestedJitterClimbs() {
        let pattern = MockPattern.ispCongested
        let early = pattern.tick(at: 5, durationSec: 240).jitterMs
        let late = pattern.tick(at: 230, durationSec: 240).jitterMs
        XCTAssertGreaterThan(late, early + 100, "ISP-congested should grow jitter through the call")
    }

    func testSlowOriginPenalizesHandshake() {
        XCTAssertEqual(MockPattern.slowOrigin.tlsHandshakeMs, 820)
        XCTAssertEqual(MockPattern.clean.tlsHandshakeMs, 180)
        XCTAssertGreaterThan(MockPattern.slowOrigin.firstByteMs, 1000)
    }

    // MARK: - MockEventWriter

    func testWriterProducesValidJSONL() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("MockTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let spec = SessionMock.Spec(
            scenarioName: "teams",
            target: "teams.microsoft.com",
            pattern: .clean,
            durationSec: 4
        )
        let events = SessionMock.generate(spec)
        let fileURL = try MockEventWriter.write(events: events, to: tmp)

        let raw = try String(contentsOf: fileURL, encoding: .utf8)
        let lines = raw.split(separator: "\n", omittingEmptySubsequences: true)
        XCTAssertEqual(lines.count, events.count)

        let decoder = JSONDecoder()
        for line in lines {
            _ = try decoder.decode(MockEvent.self, from: Data(line.utf8))
        }
    }
}
