import Foundation

/// One human-language verdict over a `ScenarioRun`. The product
/// promise — *"explain, not display"* — means this struct is the
/// product, not the chart underneath it. Three knobs the UI surfaces:
/// `summary` (one-line root cause), `evidence` (≤ 3 bullet rows), and
/// `recommendation` (next action).
///
/// Codable so the explainer's outputs can ride alongside `ScenarioRun`
/// in the JSONL on disk; future regression tooling reads stored
/// verdicts to spot quality drift over a fleet.
public struct Verdict: Codable, Sendable, Equatable {

    /// One-sentence summary used as the headline. Resist the urge to
    /// turn this into a paragraph — the demo tagline is "one line + 3
    /// evidence + 1 recommendation".
    public let summary: String

    /// 0–100. 100 = perfect. Calculated as `100 − Σ severity weight`,
    /// clamped. Tuned by the explainer, not the producer.
    public let qualityScore: Int

    /// Stable label string; one of the rule labels (e.g.
    /// `last_mile_loss`, `tls_handshake_slow`) or `"healthy"` when
    /// nothing fired. UI groups card colors by this.
    public let rootCause: String

    /// Up to a handful of structured evidence rows that fed the
    /// verdict. The UI typically renders the top 3.
    public let evidence: [Evidence]

    /// One-line, action-shaped suggestion (e.g. "Switch to 4G or
    /// contact your ISP about peering with Microsoft"). Drives the
    /// recommendation pill in the UI.
    public let recommendation: String

    /// 0.0–1.0 confidence that the verdict is correct. Rule-based
    /// explainers default to 0.7; LLM-backed ones may go higher when
    /// they cross-cite multiple signals.
    public let confidence: Double

    public init(
        summary: String,
        qualityScore: Int,
        rootCause: String,
        evidence: [Evidence],
        recommendation: String,
        confidence: Double
    ) {
        self.summary = summary
        self.qualityScore = max(0, min(100, qualityScore))
        self.rootCause = rootCause
        self.evidence = evidence
        self.recommendation = recommendation
        self.confidence = max(0.0, min(1.0, confidence))
    }

    public struct Evidence: Codable, Sendable, Equatable {
        /// Rule id (e.g. `last_mile_loss`). Stable across releases —
        /// dashboards and acceptance harness key off this.
        public let label: String

        /// Severity grade, drives the quality-score subtraction.
        public let severity: Severity

        /// One-line human-readable description with the actual numbers
        /// that triggered the rule (e.g. "rtt avg 245ms · loss 2.3%").
        public let detail: String

        public init(label: String, severity: Severity, detail: String) {
            self.label = label
            self.severity = severity
            self.detail = detail
        }
    }

    public enum Severity: String, Codable, Sendable, CaseIterable, Comparable {
        case low, medium, high

        /// Quality-score subtraction per finding. Tuned to match the
        /// plan doc: high → -30, medium → -10, low → -3.
        public var weight: Int {
            switch self {
            case .high: return 30
            case .medium: return 10
            case .low: return 3
            }
        }

        public var glyph: String {
            switch self {
            case .high: return "⚠"
            case .medium: return "•"
            case .low: return "·"
            }
        }

        public static func < (lhs: Severity, rhs: Severity) -> Bool {
            lhs.weight < rhs.weight
        }
    }

    /// "Healthy" verdict for clean ScenarioRuns. Used when no rule
    /// fires — the UI still has something to render.
    public static let healthy = Verdict(
        summary: "All probes clean — no path issues detected.",
        qualityScore: 100,
        rootCause: "healthy",
        evidence: [],
        recommendation: "Nothing to do.",
        confidence: 0.7
    )
}
