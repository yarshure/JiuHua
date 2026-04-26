import XCTest
@testable import JiuHua

final class EventLogParserTests: XCTestCase {

    func testDecodeJSONLSkipsMalformedLines() {
        let line1 = #"{"sequence":1,"ts":"2026-04-26T12:00:00.000Z","source":"nobel","event":"session.open","sessionID":"s1","metadata":{"remote_ip":"1.2.3.4","remote_port":"443"}}"#
        let line2 = #"not-json"#
        let line3 = #"{"sequence":2,"ts":"2026-04-26T12:00:01.000Z","source":"nobel","event":"session.close","sessionID":"s1","metadata":{"reason":"eof"}}"#
        let blob = (line1 + "\n" + line2 + "\n" + line3 + "\n").data(using: .utf8)!

        let entries = EventLogParser.decodeEntries(from: blob)

        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries[0].sequence, 1)
        XCTAssertEqual(entries[0].event, "session.open")
        XCTAssertEqual(entries[0].metadata["remote_ip"], "1.2.3.4")
        XCTAssertEqual(entries[1].sequence, 2)
        XCTAssertEqual(entries[1].metadata["reason"], "eof")
    }

    func testFallbackVPNSessionStartedAtFillsBlanks() {
        let line = #"{"sequence":1,"ts":"2026-04-26T12:00:00.000Z","source":"nobel","event":"session.open","sessionID":"s1","metadata":{}}"#
        let entries = EventLogParser.decodeEntries(
            from: line.data(using: .utf8)!,
            fallbackVPNSessionStartedAt: "2026-04-26T11:55:00.000Z"
        )
        XCTAssertEqual(entries.first?.vpnSessionStartedAt, "2026-04-26T11:55:00.000Z")
    }

    func testFallbackDoesNotOverrideExplicitVPNSession() {
        let line = #"{"sequence":1,"ts":"2026-04-26T12:00:00.000Z","source":"everest","event":"session.tick","sessionID":"s1","vpnSessionStartedAt":"2026-04-26T10:00:00.000Z","metadata":{}}"#
        let entries = EventLogParser.decodeEntries(
            from: line.data(using: .utf8)!,
            fallbackVPNSessionStartedAt: "2026-04-26T11:55:00.000Z"
        )
        XCTAssertEqual(entries.first?.vpnSessionStartedAt, "2026-04-26T10:00:00.000Z")
    }

    func testDecodeNormalizesCRLF() {
        let line1 = #"{"sequence":1,"ts":"2026-04-26T12:00:00.000Z","source":"nobel","event":"session.open","sessionID":"s1","metadata":{}}"#
        let line2 = #"{"sequence":2,"ts":"2026-04-26T12:00:01.000Z","source":"nobel","event":"session.close","sessionID":"s1","metadata":{}}"#
        let blob = (line1 + "\r\n" + line2 + "\r\n").data(using: .utf8)!

        let entries = EventLogParser.decodeEntries(from: blob)
        XCTAssertEqual(entries.count, 2)
    }
}

final class EventLogStreamTests: XCTestCase {

    func testSnapshotReadsExistingEntries() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("jiuhua-eventlog-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let file = dir.appendingPathComponent("event.log")
        let line = #"{"sequence":1,"ts":"2026-04-26T12:00:00.000Z","source":"nobel","event":"session.open","sessionID":"s1","metadata":{}}"# + "\n"
        try line.data(using: .utf8)!.write(to: file)

        let stream = EventLogStream(eventFile: file)
        let snap = await stream.snapshot()

        XCTAssertEqual(snap.count, 1)
        XCTAssertEqual(snap.first?.event, "session.open")
    }

    func testLocateLatestEventFilePicksNewestSession() throws {
        let groupContainer = FileManager.default.temporaryDirectory
            .appendingPathComponent("jiuhua-group-\(UUID().uuidString)")
        let eventlog = groupContainer.appendingPathComponent("eventlog", isDirectory: true)
        try FileManager.default.createDirectory(at: eventlog, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: groupContainer) }

        let oldDir = eventlog.appendingPathComponent("2026-04-26T11-00-00.000Z", isDirectory: true)
        let newDir = eventlog.appendingPathComponent("2026-04-26T12-00-00.000Z", isDirectory: true)
        try FileManager.default.createDirectory(at: oldDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: newDir, withIntermediateDirectories: true)
        try Data().write(to: oldDir.appendingPathComponent("event.log"))
        try Data().write(to: newDir.appendingPathComponent("event.log"))

        // Backdate the old dir's mtime so newest-by-mtime picks the new one
        // even on filesystems where create-order doesn't imply mtime-order.
        let pastDate = Date(timeIntervalSinceNow: -3600)
        try FileManager.default.setAttributes([.modificationDate: pastDate], ofItemAtPath: oldDir.path)

        let located = EventLogStream.locateLatestEventFile(underGroupContainer: groupContainer)
        XCTAssertEqual(
            located?.deletingLastPathComponent().resolvingSymlinksInPath(),
            newDir.resolvingSymlinksInPath()
        )
    }
}
