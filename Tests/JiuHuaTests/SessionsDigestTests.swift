import XCTest
@testable import JiuHua

final class SessionsDigestTests: XCTestCase {

    func test_emptyInput_returnsEmptyString() {
        let out = SessionsDigest.build(active: [], history: [])
        XCTAssertEqual(out, "")
    }

    func test_activeOnly_includesActiveTableHeaderAndRow() {
        var s = SessionSummary(sessionID: "S1")
        s.domain = "example.com"
        s.proxy = "Proxy"
        s.transport = "tcp"
        s.bytesUp = 1024
        s.bytesDown = 2048
        let out = SessionsDigest.build(active: [s], history: [])
        XCTAssertTrue(out.contains("## Active sessions"), "missing active header: \(out)")
        XCTAssertTrue(out.contains("example.com"))
        XCTAssertTrue(out.contains("| Proxy |"))
        XCTAssertFalse(out.contains("## Recently-closed sessions"),
                       "history section should be absent")
    }

    func test_historyOnly_includesHistoryTableAndDuration() {
        var s = SessionSummary(sessionID: "S1")
        s.domain = "closed.example"
        s.proxy = "DIRECT"
        s.transport = "tcp"
        s.durationSeconds = 12.5
        s.closedReason = "completed"
        s.bytesUp = 100
        s.bytesDown = 200
        let out = SessionsDigest.build(active: [], history: [s])
        XCTAssertTrue(out.contains("## Recently-closed sessions"))
        XCTAssertTrue(out.contains("closed.example"))
        XCTAssertTrue(out.contains("| completed |"))
    }

    func test_topDestinations_groupsByDomain() {
        let s1 = makeSummary(domain: "a.com")
        let s2 = makeSummary(domain: "a.com")
        let s3 = makeSummary(domain: "b.com")
        let out = SessionsDigest.build(active: [s1, s2], history: [s3])
        XCTAssertTrue(out.contains("## Top destinations"))
        // a.com appears 2x; should be ranked first.
        let aIdx = out.range(of: "2× a.com")!.lowerBound
        let bIdx = out.range(of: "1× b.com")!.lowerBound
        XCTAssertLessThan(aIdx, bIdx, "a.com (2 sessions) should rank before b.com (1)")
    }

    func test_perProcessBlock_appearsForRanked() {
        var s1 = makeSummary(domain: "a.com")
        s1.processName = "chrome"
        s1.bytesUp = 5_000
        s1.bytesDown = 50_000
        var s2 = makeSummary(domain: "b.com")
        s2.processName = "chrome"
        s2.bytesUp = 100
        s2.bytesDown = 200
        let out = SessionsDigest.build(active: [s1], history: [s2])
        XCTAssertTrue(out.contains("## Per-process activity"), "missing per-process: \(out)")
        XCTAssertTrue(out.contains("### chrome"))
        XCTAssertTrue(out.contains("destinations:"))
    }

    func test_perProcessBlock_omittedWhenNoProcessName() {
        let s1 = makeSummary(domain: "a.com")  // processName nil
        let out = SessionsDigest.build(active: [s1], history: [])
        XCTAssertFalse(out.contains("## Per-process activity"))
    }

    func test_reconnectCadence_detectsTightSpacing() {
        // Three sessions, exactly 30 seconds apart.
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var sessions: [SessionSummary] = []
        for i in 0..<5 {
            var s = makeSummary(domain: "poll.example")
            s.startedAt = now.addingTimeInterval(Double(i) * 30)
            sessions.append(s)
        }
        let cadence = SessionsDigest.reconnectCadence(sessions: sessions)
        XCTAssertNotNil(cadence)
        XCTAssertTrue(cadence?.contains("~30s") == true, "got: \(String(describing: cadence))")
    }

    func test_reconnectCadence_irregularSpacingReturnsNil() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var sessions: [SessionSummary] = []
        let gaps: [Double] = [5, 60, 12, 240]   // wildly irregular
        var t = now
        for gap in gaps {
            var s = makeSummary(domain: "x.com")
            s.startedAt = t
            sessions.append(s)
            t = t.addingTimeInterval(gap)
        }
        XCTAssertNil(SessionsDigest.reconnectCadence(sessions: sessions))
    }

    func test_reconnectCadence_tooLongAvgReturnsNil() {
        // Even with low CV, an avg of >300s is user-driven, not a cadence.
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var sessions: [SessionSummary] = []
        for i in 0..<4 {
            var s = makeSummary(domain: "x.com")
            s.startedAt = now.addingTimeInterval(Double(i) * 600)  // 10 min apart
            sessions.append(s)
        }
        XCTAssertNil(SessionsDigest.reconnectCadence(sessions: sessions))
    }

    func test_reconnectCadence_fewerThanThreeReturnsNil() {
        var s1 = makeSummary(domain: "x.com")
        s1.startedAt = Date()
        var s2 = makeSummary(domain: "x.com")
        s2.startedAt = Date().addingTimeInterval(30)
        XCTAssertNil(SessionsDigest.reconnectCadence(sessions: [s1, s2]))
    }

    func test_limitsRespected() {
        // Count rows in each table by looking at the "|"-separated body
        // rows that fall between the section header and its trailing
        // blank line. This is robust to dest-section name collisions.
        let active = (0..<20).map { _ in makeSummary(domain: "x.com") }
        let history = (0..<30).map { _ -> SessionSummary in
            var s = makeSummary(domain: "y.com")
            s.durationSeconds = 1
            s.closedReason = "completed"
            return s
        }
        let limits = SessionsDigest.Limits(activeRows: 3, historyRows: 4)
        let out = SessionsDigest.build(active: active, history: history, limits: limits)

        XCTAssertEqual(rowCount(in: out, after: "## Active sessions"), 3,
                       "active table should have exactly 3 rows")
        XCTAssertEqual(rowCount(in: out, after: "## Recently-closed sessions"), 4,
                       "history table should have exactly 4 rows")
    }

    /// Counts pipe-delimited body rows in the section starting with
    /// `header`, stopping at the next blank line. Skips the column-
    /// header row.
    private func rowCount(in text: String, after header: String) -> Int {
        let lines = text.components(separatedBy: "\n")
        guard let start = lines.firstIndex(where: { $0.hasPrefix(header) }) else {
            return 0
        }
        // start+1 is the column-header line ("dom | route | …"); body
        // rows begin at start+2 and end at the next blank line.
        var count = 0
        for i in (start + 2)..<lines.count {
            let line = lines[i]
            if line.isEmpty { break }
            if line.contains(" | ") { count += 1 }
        }
        return count
    }

    // MARK: - helpers

    private func makeSummary(domain: String) -> SessionSummary {
        var s = SessionSummary(sessionID: UUID().uuidString)
        s.domain = domain
        s.proxy = "Proxy"
        s.transport = "tcp"
        return s
    }
}
