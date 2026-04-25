import Foundation

/// `mock <scenario> <pattern> [duration]` — synthesize a fake call
/// session under `<group>/eventlog/mock-…/event.log`. Schema-identical
/// to real Everest sessions, so the existing `session` / `bw` /
/// `top domains` chat readers light up immediately.
///
/// Subcommands:
///   mock                       — usage hint
///   mock list                  — scenarios + patterns + counts
///   mock teams clean           — generate (default 240s)
///   mock zoom isp_congested 60 — explicit duration
///   mock clear                 — delete every mock session dir
struct MockCommand: ExplorerCommand {
    let names: [String] = ["mock"]
    let help: String = "synthesize a fake call session — mock <scenario> <pattern> [duration]"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let trimmed = args.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()

        if lower.isEmpty || lower == "list" || lower == "ls" || lower == "help" {
            return await listAvailable(host: host)
        }
        if lower == "clear" || lower == "rm" {
            return await clear(host: host)
        }

        // Parse `<scenario> <pattern> [duration]`
        let tokens = trimmed.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        guard tokens.count >= 2 else {
            return CommandResult.error("mock · usage: mock <scenario> <pattern> [duration]\n  scenarios: teams|zoom|web|slack|github\n  patterns:  clean|lossy_last_mile|isp_congested|slow_origin")
        }

        let scenarioToken = tokens[0].lowercased()
        let patternToken = tokens[1].lowercased()

        guard let scenario = BuiltinScenarios.lookup(scenarioToken) else {
            return CommandResult.error("mock · unknown scenario '\(scenarioToken)' — try teams|zoom|web|slack|github")
        }
        guard let pattern = MockPattern(rawValue: patternToken) else {
            return CommandResult.error("mock · unknown pattern '\(patternToken)' — try clean|lossy_last_mile|isp_congested|slow_origin")
        }

        let duration: Int = {
            if tokens.count >= 3, let n = Int(tokens[2]), n > 0, n <= 3600 { return n }
            return 240
        }()

        guard let groupURL = await host.groupContainerURL else {
            return CommandResult(
                header: "mock · ✗ no group container",
                sections: [.init(title: "Status", lines: [
                    "This host doesn't expose an App Group container, so there's nowhere to write the synthetic session."
                ])]
            )
        }

        let startedAt = Date()
        let spec = SessionMock.Spec(
            scenarioName: scenario.name,
            target: scenario.target,
            pattern: pattern,
            durationSec: duration,
            startedAt: startedAt
        )
        let events = SessionMock.generate(spec)

        let dirName = "mock-\(scenario.name)-\(pattern.rawValue)-\(Self.compactTimestamp(startedAt))"
        let sessionDir = groupURL
            .appendingPathComponent("eventlog", isDirectory: true)
            .appendingPathComponent(dirName, isDirectory: true)

        do {
            let fileURL = try MockEventWriter.write(events: events, to: sessionDir)
            let totalUp = events.last?.metadata["total_up_bytes"] ?? "—"
            let totalDown = events.last?.metadata["total_down_bytes"] ?? "—"
            return CommandResult(
                header: "mock \(scenario.name) \(pattern.rawValue) · \(events.count) events · \(duration)s",
                sections: [
                    .init(title: "Wrote", lines: [
                        "session_id     \(spec.sessionID)",
                        "directory      \(sessionDir.lastPathComponent)",
                        "file           \(fileURL.lastPathComponent)",
                        "events         \(events.count) (1 open + \(events.count - 2) ticks + 1 close)",
                        "total_up       \(totalUp) B",
                        "total_down     \(totalDown) B"
                    ]),
                    .init(title: "Pattern", lines: [
                        "\(pattern.displayName) — \(pattern.summary)"
                    ]),
                    .init(title: "Next", lines: [
                        "session \(spec.sessionID)   — replay timeline",
                        "bw                          — last 5s throughput slice",
                        "top domains                 — domain rollup",
                        "mock clear                  — drop all mock sessions"
                    ])
                ]
            )
        } catch {
            return CommandResult.error("mock · ✗ write failed: \(error)")
        }
    }

    // MARK: - Subcommands

    private func listAvailable(host: ExplorerHost) async -> CommandResult {
        let scenarioRows = BuiltinScenarios.all.map { s -> String in
            let name = s.name.padding(toLength: 10, withPad: " ", startingAt: 0)
            return "\(name)  \(s.target)"
        }
        let patternRows = MockPattern.allCases.map { p -> String in
            let name = p.rawValue.padding(toLength: 18, withPad: " ", startingAt: 0)
            return "\(name)  \(p.summary)"
        }

        var sections: [CommandSection] = [
            .init(title: "Scenarios", lines: scenarioRows),
            .init(title: "Patterns", lines: patternRows),
            .init(title: "Usage", lines: [
                "mock teams clean              — 240s synthetic Teams call, baseline",
                "mock zoom isp_congested 90    — 90s Zoom, ISP egress congested",
                "mock web slow_origin          — slow-TLS origin demo",
                "mock clear                    — delete every mock-* session dir"
            ])
        ]

        if let groupURL = await host.groupContainerURL {
            let existing = Self.existingMockSessionDirs(at: groupURL)
            if !existing.isEmpty {
                sections.insert(.init(title: "Existing", lines: existing.map(\.lastPathComponent)), at: 0)
            }
        }

        return CommandResult(
            header: "mock · \(BuiltinScenarios.all.count) scenarios × \(MockPattern.allCases.count) patterns",
            sections: sections
        )
    }

    private func clear(host: ExplorerHost) async -> CommandResult {
        guard let groupURL = await host.groupContainerURL else {
            return CommandResult(
                header: "mock clear · ✗ no group container",
                sections: []
            )
        }
        let dirs = Self.existingMockSessionDirs(at: groupURL)
        if dirs.isEmpty {
            return CommandResult(
                header: "mock clear · nothing to remove",
                sections: [.init(title: "Status", lines: ["No directories matching `mock-*` under <group>/eventlog/."])]
            )
        }
        let fm = FileManager.default
        var removed: [String] = []
        var failed: [String] = []
        for dir in dirs {
            do {
                try fm.removeItem(at: dir)
                removed.append(dir.lastPathComponent)
            } catch {
                failed.append("\(dir.lastPathComponent) — \(error.localizedDescription)")
            }
        }
        var sections: [CommandSection] = [
            .init(title: "Removed", lines: removed.isEmpty ? ["(none)"] : removed)
        ]
        if !failed.isEmpty {
            sections.append(.init(title: "Failed", lines: failed))
        }
        return CommandResult(
            header: "mock clear · -\(removed.count)",
            sections: sections
        )
    }

    // MARK: - Helpers

    private static func existingMockSessionDirs(at groupURL: URL) -> [URL] {
        let eventlog = groupURL.appendingPathComponent("eventlog", isDirectory: true)
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: eventlog,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else { return [] }
        return entries
            .filter { $0.lastPathComponent.hasPrefix("mock-") }
            .filter { (try? $0.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    private static func compactTimestamp(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
            .replacingOccurrences(of: ":", with: "-")
            .replacingOccurrences(of: "Z", with: "")
    }
}
