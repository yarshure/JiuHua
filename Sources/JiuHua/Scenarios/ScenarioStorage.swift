import Foundation

/// Persistence for `ScenarioRun` history — append-only JSONL files
/// under `<group>/scenarios/<YYYY-MM-DD>.jsonl`. Format chosen so
/// (a) tail-recent operations are O(1) appends, (b) ls-sorted file
/// order matches chronological order, (c) the explainer's history
/// pass can stream-decode line by line without loading the full
/// archive.
public enum ScenarioStorage {

    public static let directoryName = "scenarios"

    /// Append one `ScenarioRun` to the day-bucket file.
    public static func append(_ run: ScenarioRun, to groupContainer: URL) throws {
        let dir = groupContainer.appendingPathComponent(directoryName, isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true
        )

        let url = dir.appendingPathComponent(filename(for: run.startedAt))

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var line = try encoder.encode(run)
        line.append(0x0A) // newline

        if FileManager.default.fileExists(atPath: url.path) {
            let handle = try FileHandle(forWritingTo: url)
            try handle.seekToEnd()
            try handle.write(contentsOf: line)
            try handle.close()
        } else {
            try line.write(to: url, options: .atomic)
        }
    }

    /// Read up to `limit` most-recent runs, newest first. Walks each
    /// day-file in reverse-date order; within a file, walks lines
    /// in reverse-insertion order.
    public static func recent(in groupContainer: URL, limit: Int = 20) -> [ScenarioRun] {
        let dir = groupContainer.appendingPathComponent(directoryName, isDirectory: true)
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        // YYYY-MM-DD.jsonl sorts lexicographically same as
        // chronologically, so reverse-sort gets newest first.
        let sortedFiles = files
            .filter { $0.pathExtension == "jsonl" }
            .sorted { $0.lastPathComponent > $1.lastPathComponent }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var collected: [ScenarioRun] = []
        for file in sortedFiles {
            if collected.count >= limit { break }
            guard let data = try? Data(contentsOf: file) else { continue }
            // Split on LF, ignore empty trailing line.
            var lines: [Data] = []
            var start = data.startIndex
            for idx in data.indices where data[idx] == 0x0A {
                if idx > start { lines.append(data[start..<idx]) }
                start = data.index(after: idx)
            }
            if start < data.endIndex { lines.append(data[start..<data.endIndex]) }

            for line in lines.reversed() {
                if collected.count >= limit { break }
                if let run = try? decoder.decode(ScenarioRun.self, from: Data(line)) {
                    collected.append(run)
                }
            }
        }
        return collected
    }

    /// `YYYY-MM-DD.jsonl` for the run's start date in UTC.
    static func filename(for date: Date) -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "yyyy-MM-dd"
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        return fmt.string(from: date) + ".jsonl"
    }
}
