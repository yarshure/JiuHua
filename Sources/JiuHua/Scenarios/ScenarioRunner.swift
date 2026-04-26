import Foundation

/// Executes a `Scenario` against an `ExplorerEngine`, gathering each
/// step's `CommandResult` into a `ScenarioRun`. Honors a top-level
/// deadline; per-step timeouts are whatever the underlying command
/// already enforces (ping/traceroute/tls/nc each have their own).
public enum ScenarioRunner {

    /// Run every step in `scenario`. Returns a `ScenarioRun` that
    /// describes what happened — including a partial result if the
    /// `deadlineSec` envelope cancelled mid-flight.
    ///
    /// The `explainer` runs after every step has executed (or the
    /// deadline has fired), and its `Verdict` rides along on the
    /// returned `ScenarioRun`. Default is the rule-based explainer
    /// — pure-Swift, no network, no LLM key — so callers don't have
    /// to wire one explicitly. Pass `nil` to skip explanation
    /// (e.g. acceptance harness asserts on raw step outcomes).
    public static func run(
        _ scenario: Scenario,
        engine: ExplorerEngine,
        deadlineSec: Double = 60.0,
        explainer: (any Explainer)? = RuleExplainer()
    ) async -> ScenarioRun {
        let startedAt = Date()

        // Cooperative cancellation: a sleep task pokes the runner
        // task at deadlineSec; the runner checks `Task.isCancelled`
        // between steps. A step in flight at the moment of
        // cancellation finishes naturally (it has its own timeout),
        // but no further steps are dispatched.
        let runnerTask = Task<([StepResult], Bool), Never> {
            var collected: [StepResult] = []
            for step in scenario.steps {
                if Task.isCancelled { return (collected, true) }
                let stepStart = Date()
                let cmdResult = await engine.execute(step.command)
                let durMs = Date().timeIntervalSince(stepStart) * 1000

                let stepResult: StepResult
                if let r = cmdResult {
                    stepResult = StepResult(
                        stepID: step.id,
                        label: step.label,
                        command: step.command,
                        header: r.header,
                        sections: r.sections.map { .init(title: $0.title, lines: $0.lines) },
                        isError: r.isError,
                        durationMs: durMs
                    )
                } else {
                    stepResult = StepResult(
                        stepID: step.id,
                        label: step.label,
                        command: step.command,
                        header: "(no result — engine returned nil for \(step.command))",
                        sections: [],
                        isError: true,
                        durationMs: durMs
                    )
                }
                collected.append(stepResult)

                // If a non-optional step failed, abort the rest of the
                // scenario — the explainer can still surface partial
                // evidence, but spending another 8s on a traceroute
                // we know is going to fail is wasteful.
                if stepResult.isError, !step.optional {
                    return (collected, false)
                }
            }
            return (collected, false)
        }

        let timeoutTask = Task<Void, Never> {
            try? await Task.sleep(nanoseconds: UInt64(deadlineSec * 1_000_000_000))
            runnerTask.cancel()
        }

        let (results, timedOut) = await runnerTask.value
        timeoutTask.cancel()

        let finishedAt = Date()
        // Build the run without a verdict so the explainer sees the
        // same shape it'll be presented with later. Then immutably
        // graft the verdict on.
        let pre = ScenarioRun(
            scenario: scenario,
            startedAt: startedAt,
            finishedAt: finishedAt,
            totalDurationMs: finishedAt.timeIntervalSince(startedAt) * 1000,
            results: results,
            timedOut: timedOut
        )
        guard let explainer else { return pre }
        let verdict = await explainer.explain(pre)
        return ScenarioRun(
            scenario: scenario,
            startedAt: startedAt,
            finishedAt: finishedAt,
            totalDurationMs: pre.totalDurationMs,
            results: results,
            timedOut: timedOut,
            verdict: verdict
        )
    }
}
