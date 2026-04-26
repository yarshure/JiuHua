import Foundation

/// One step in a scenario — a single Explorer command line that
/// gets fed to `ExplorerEngine.execute`. The whole "scenario" is just
/// a named bundle of these steps plus metadata.
public struct ScenarioStep: Codable, Sendable {
    /// Stable id within the scenario; survives renames of `command`
    /// when a preset gets tweaked. Used by the explainer to look up
    /// step results by role rather than by full command text.
    public let id: String

    /// Human-readable label for the step (e.g., "Reachability").
    /// Rendered in the step list of a `ScenarioRun`'s output.
    public let label: String

    /// The exact command string fed to `ExplorerEngine.execute`.
    /// E.g., `"ping teams.microsoft.com 8"`.
    public let command: String

    /// If true, a step failure (engine returned nil or `isError`) is
    /// not fatal to the scenario — the runner records the error and
    /// moves on. False is the default; one critical failure aborts.
    public let optional: Bool

    public init(id: String, label: String, command: String, optional: Bool = false) {
        self.id = id
        self.label = label
        self.command = command
        self.optional = optional
    }
}

/// A named bundle of probe steps targeting a service. Built-in
/// scenarios (teams / zoom / web / slack / github) come from
/// `BuiltinScenarios`; users can also build a custom one for any
/// host via `BuiltinScenarios.custom(host:)`.
public struct Scenario: Codable, Sendable {
    /// Lowercase token the chat / CLI matches against. Built-ins use
    /// short names ("teams"); custom scenarios prefix with "custom-"
    /// (e.g., "custom-api.example.com") so they don't collide.
    public let name: String

    public let displayName: String

    /// The primary host the scenario is "about" — used in the run
    /// header and as the default seed for explainer prompts.
    public let target: String

    public let steps: [ScenarioStep]

    public let createdAt: Date

    public init(name: String, displayName: String, target: String, steps: [ScenarioStep], createdAt: Date = Date()) {
        self.name = name
        self.displayName = displayName
        self.target = target
        self.steps = steps
        self.createdAt = createdAt
    }
}

/// One step's outcome. Mirrors `CommandResult` (header + sections +
/// isError) but flat-Codable (no enums) so historical runs survive
/// command-side schema evolution.
public struct StepResult: Codable, Sendable {
    public let stepID: String
    public let label: String
    public let command: String

    /// Mirrors `CommandResult.header` — one-line summary.
    public let header: String

    /// Mirrors `CommandResult.sections`.
    public let sections: [SectionDTO]

    public let isError: Bool

    /// Wall-clock time spent in this step alone.
    public let durationMs: Double

    public struct SectionDTO: Codable, Sendable {
        public let title: String
        public let lines: [String]

        public init(title: String, lines: [String]) {
            self.title = title
            self.lines = lines
        }
    }

    public init(stepID: String, label: String, command: String, header: String, sections: [SectionDTO], isError: Bool, durationMs: Double) {
        self.stepID = stepID
        self.label = label
        self.command = command
        self.header = header
        self.sections = sections
        self.isError = isError
        self.durationMs = durationMs
    }
}

/// One execution of a scenario. Codable (JSONL on disk) so the
/// explainer can ingest historical runs to detect regressions, and
/// the iOS Path Intelligence view can list "recent runs" without
/// re-probing.
public struct ScenarioRun: Codable, Sendable {
    /// Snapshot of the scenario at execution time. We snapshot
    /// instead of just storing the name so historical runs stay
    /// interpretable even after a preset's steps change.
    public let scenario: Scenario

    public let startedAt: Date
    public let finishedAt: Date

    /// Total wall-clock duration, including time spent waiting between
    /// steps. Useful for spotting "scenario itself is slow" vs. a
    /// single bad step.
    public let totalDurationMs: Double

    public let results: [StepResult]

    /// True if the runner aborted at the 60s deadline before all
    /// steps completed. Partial results are still returned.
    public let timedOut: Bool

    /// Verdict produced by an `Explainer` over this run's results.
    /// Optional so historical JSONL written before the explainer
    /// landed (D4-6) still decodes — the field defaults to `nil`
    /// when missing. Modern runs always populate it via
    /// `ScenarioRunner.run(_:engine:explainer:)`.
    public let verdict: Verdict?

    public init(scenario: Scenario, startedAt: Date, finishedAt: Date, totalDurationMs: Double, results: [StepResult], timedOut: Bool, verdict: Verdict? = nil) {
        self.scenario = scenario
        self.startedAt = startedAt
        self.finishedAt = finishedAt
        self.totalDurationMs = totalDurationMs
        self.results = results
        self.timedOut = timedOut
        self.verdict = verdict
    }

    /// Convenience: did every step succeed?
    public var allOK: Bool {
        !timedOut && results.count == scenario.steps.count && results.allSatisfy { !$0.isError }
    }
}
