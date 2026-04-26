import Foundation

/// Anything that can turn a `ScenarioRun` into a `Verdict`.
///
/// Two implementations land in JiuHua:
///
/// - `RuleExplainer` — threshold-based, no dependencies. The product
///   floor: works without a network, without an LLM key, runs in CI
///   against synthesized `mock` fixtures. Always available.
/// - `LLMExplainer` (D9-10) — wraps a BYO-key LLM provider, sends
///   the run as JSON, returns the same `Verdict` shape. Higher-touch
///   prose, sometimes catches things the rules miss, falls back to
///   the rule version on error.
///
/// Both versions speak the same `Verdict` shape so the UI doesn't
/// branch on which produced it.
public protocol Explainer: Sendable {
    /// Compute a verdict for `run`. Implementations should be
    /// deterministic on the same input where possible — repeatable
    /// demos are part of the product.
    func explain(_ run: ScenarioRun) async -> Verdict
}
