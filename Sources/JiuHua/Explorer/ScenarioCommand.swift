import Foundation

/// `scenario [list|history|<preset>|<host>]` — top-level entry point
/// for running a scenario from the chat / shell. Subcommands:
///
///   scenario               list built-ins + usage hint
///   scenario list          alias
///   scenario history       last 20 runs from disk
///   scenario teams|...     run a built-in
///   scenario <host>        run a custom scenario for that host
struct ScenarioCommand: ExplorerCommand {
    let names: [String] = ["scenario", "scn"]
    let help: String = "run a scenario — scenario teams|zoom|web|slack|github|<host>"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let trimmed = args.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()

        if lower.isEmpty || lower == "list" || lower == "ls" {
            return listBuiltins()
        }
        if lower == "history" || lower == "log" {
            return await listHistory(host: host)
        }

        let scenario: Scenario
        if let preset = BuiltinScenarios.lookup(lower) {
            scenario = preset
        } else {
            // First whitespace-token of args is the host.
            let target = trimmed.split(separator: " ", omittingEmptySubsequences: true).first.map(String.init) ?? trimmed
            guard !target.isEmpty else {
                return CommandResult.error("scenario · usage: scenario <preset|host>")
            }
            scenario = BuiltinScenarios.custom(host: target)
        }

        // Inner engine: same host, but commands minus `scenario` to
        // prevent recursion.
        let innerEngine = ExplorerEngine(host: host, commands: BuiltinCommands.allWithoutScenario)
        let runRecord = await ScenarioRunner.run(scenario, engine: innerEngine)

        // Best-effort persistence — failure logs to no one but does
        // not break the chat reply.
        if let groupURL = await host.groupContainerURL {
            try? ScenarioStorage.append(runRecord, to: groupURL)
        }

        return formatRun(runRecord)
    }

    // MARK: - Render

    private func listBuiltins() -> CommandResult {
        let rows = BuiltinScenarios.all.map { s -> String in
            let name = s.name.padding(toLength: 10, withPad: " ", startingAt: 0)
            let display = s.displayName.padding(toLength: 26, withPad: " ", startingAt: 0)
            return "\(name)  \(display)  \(s.target)"
        }
        return CommandResult(
            header: "Built-in scenarios (\(BuiltinScenarios.all.count))",
            sections: [
                .init(title: "Presets", lines: rows),
                .init(title: "Usage", lines: [
                    "scenario teams              run preset",
                    "scenario <host>             ad-hoc (ping/trace/tls/nc skeleton)",
                    "scenario history            recent runs from disk"
                ])
            ]
        )
    }

    private func listHistory(host: ExplorerHost) async -> CommandResult {
        guard let groupURL = await host.groupContainerURL else {
            return CommandResult(
                header: "scenario history · ✗ no group container",
                sections: [.init(title: "Status", lines: ["Host doesn't expose a group container — nothing to read."])]
            )
        }
        let runs = ScenarioStorage.recent(in: groupURL, limit: 20)
        if runs.isEmpty {
            return CommandResult(
                header: "scenario history · empty",
                sections: [.init(title: "Tip", lines: ["Run `scenario teams` (or any preset) to populate history."])]
            )
        }
        let fmt = DateFormatter()
        fmt.dateFormat = "MM-dd HH:mm:ss"
        fmt.timeZone = TimeZone.current
        let rows = runs.map { run -> String in
            let ts = fmt.string(from: run.startedAt)
            let name = run.scenario.name.padding(toLength: 14, withPad: " ", startingAt: 0)
            let steps = "\(run.results.count)/\(run.scenario.steps.count)"
            let dur = String(format: "%5.1fs", run.totalDurationMs / 1000)
            let badge = run.allOK ? "✓" : (run.timedOut ? "⏱" : "⚠")
            return "\(ts)  \(name) \(steps)  \(dur)  \(badge)"
        }
        return CommandResult(
            header: "scenario history · \(runs.count) recent",
            sections: [.init(title: "Runs", lines: rows)]
        )
    }

    private func formatRun(_ run: ScenarioRun) -> CommandResult {
        let stepsRun = run.results.count
        let stepsTotal = run.scenario.steps.count
        let totalDur = String(format: "%.1fs", run.totalDurationMs / 1000)
        let badge: String
        if run.timedOut { badge = "⏱ deadline" }
        else if run.allOK { badge = "✓" }
        else { badge = "⚠ partial" }

        let header = "scenario \(run.scenario.name) · \(stepsRun)/\(stepsTotal) · \(totalDur) · \(badge)"

        let stepRows = run.results.map { step -> String in
            let mark = step.isError ? "✗" : "✓"
            let label = step.label.padding(toLength: 16, withPad: " ", startingAt: 0)
            let dur = String(format: "%5.1fs", step.durationMs / 1000)
            return "\(mark) \(label) \(dur)  \(step.header)"
        }

        var sections: [CommandSection] = [
            .init(title: "Steps", lines: stepRows.isEmpty ? ["(no steps ran)"] : stepRows)
        ]

        // Skipped steps (deadline / abort) — show what was queued but
        // never reached, so users know what's missing from the picture.
        if stepsRun < stepsTotal {
            let missed = run.scenario.steps.suffix(stepsTotal - stepsRun).map { step in
                "— \(step.label.padding(toLength: 16, withPad: " ", startingAt: 0))         \(step.command)"
            }
            sections.append(.init(title: "Skipped", lines: missed))
        }

        if let verdict = run.verdict {
            sections.append(.init(title: "Verdict", lines: verdictLines(verdict)))
        }

        sections.append(.init(title: "Saved", lines: [
            "<group>/scenarios/. Replay via `scenario history`."
        ]))

        return CommandResult(header: header, sections: sections)
    }

    /// Render a `Verdict` as the rendered Verdict section content. We
    /// keep the layout tight (per "Explain, not display" — one-line
    /// summary, ≤ 3 evidence rows, one recommendation, score on the
    /// rim) so the chat bubble stays scannable.
    private func verdictLines(_ verdict: Verdict) -> [String] {
        var lines: [String] = []
        let scoreBadge: String
        if verdict.qualityScore >= 80 { scoreBadge = "✓" }
        else if verdict.qualityScore >= 50 { scoreBadge = "⚠" }
        else { scoreBadge = "✗" }
        lines.append("\(scoreBadge) score \(verdict.qualityScore)/100  ·  root: \(verdict.rootCause)")
        lines.append(verdict.summary)

        if !verdict.evidence.isEmpty {
            lines.append("Evidence:")
            for e in verdict.evidence {
                lines.append("  \(e.severity.glyph) \(e.detail)")
            }
        }

        lines.append("→ \(verdict.recommendation)")
        return lines
    }
}
