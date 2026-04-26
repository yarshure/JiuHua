import XCTest
@testable import JiuHua

/// One-shot diagnostic against the live Mac event.log. Skipped in CI;
/// run with `swift test --filter SessionAggregatorRealLogTest` when
/// the Sessions table looks empty even though events are flowing — it
/// answers "is the bug in the aggregator or in the UI plumbing".
final class SessionAggregatorRealLogTest: XCTestCase {

    func testRealEventLog() throws {
        let path = "/Users/apple/Library/Group Containers/group.change.latch/eventlog/2026-04-26T10-00-23.756Z/event.log"
        let url = URL(fileURLWithPath: path)
        guard FileManager.default.fileExists(atPath: path) else {
            throw XCTSkip("no live event.log on this machine")
        }
        let data = try Data(contentsOf: url)
        let entries = EventLogParser.decodeEntries(from: data)
        print("entries: \(entries.count)")
        let bySource = Dictionary(grouping: entries, by: { $0.source })
        for (src, list) in bySource {
            print("  source=\(src) count=\(list.count)")
        }
        let firstOpen = entries.first { $0.event == "session.open" }
        if let o = firstOpen {
            print("first session.open: sessionID=\(o.sessionID ?? "nil") meta_session_id=\(o.metadata["session_id"] ?? "nil") domains=\(o.metadata["domains"] ?? "?")")
        }

        let sessions = SessionAggregator.aggregate(entries: entries)
        print("aggregated sessions: \(sessions.count)")
        for s in sessions.values.prefix(5) {
            print("  \(s.sessionID) domain=\(s.domain ?? "?") proxy=\(s.proxy ?? "?") up=\(s.bytesUp) down=\(s.bytesDown) dur=\(s.durationSeconds ?? -1)")
        }
        XCTAssertGreaterThan(sessions.count, 0, "aggregator dropped all sessions")
    }
}
