import Foundation

/// Wraps a `VerdictLLMProvider` to produce LLM-shaped Verdicts.
/// Always falls back to a rule-based explainer when the provider
/// errors, returns malformed text, or omits required fields — the
/// product floor stays the rule explainer; LLM is the ceiling.
///
/// Wire shape: the system prompt explains the schema, the user prompt
/// is the JSON-encoded `ScenarioRun`, the model is asked for a JSON
/// `Verdict` only. Anything else (markdown, prose preamble, hallucinated
/// fields) is stripped or rejected by the parser.
public struct LLMExplainer: Explainer {

    public enum FailureReason: Sendable, Equatable {
        case providerError(String)
        case decodeFailed(String)
    }

    public let provider: any VerdictLLMProvider
    public let fallback: any Explainer
    /// Called when the provider returns but the response can't be
    /// turned into a Verdict. Useful for telemetry. Optional.
    public var onFallback: (@Sendable (FailureReason) -> Void)?

    public init(
        provider: any VerdictLLMProvider,
        fallback: any Explainer = RuleExplainer(),
        onFallback: (@Sendable (FailureReason) -> Void)? = nil
    ) {
        self.provider = provider
        self.fallback = fallback
        self.onFallback = onFallback
    }

    public func explain(_ run: ScenarioRun) async -> Verdict {
        let promptUser: String
        do {
            promptUser = try Self.encodeRun(run)
        } catch {
            // Encoding our own run shouldn't fail; if it does, the
            // run shape is broken and the LLM can't help anyway.
            onFallback?(.decodeFailed("scenario encode failed: \(error)"))
            return await fallback.explain(run)
        }

        let raw: String
        do {
            raw = try await provider.complete(
                system: Self.systemPrompt,
                user: promptUser
            )
        } catch {
            onFallback?(.providerError(String(describing: error)))
            return await fallback.explain(run)
        }

        guard let verdict = Self.parseVerdict(raw) else {
            onFallback?(.decodeFailed("could not parse verdict from: \(raw.prefix(120))"))
            return await fallback.explain(run)
        }
        return verdict
    }

    // MARK: - Prompt + parser

    /// System prompt locks the schema and the response constraint
    /// (JSON only, no preamble, no markdown). Keep this stable —
    /// changes here ripple through every gateway shell that ships a
    /// provider.
    public static let systemPrompt: String = """
    You are a network path explainer. You receive a ScenarioRun JSON \
    object describing one diagnostic run (ping / traceroute / TLS / nc / \
    DNS steps with their CommandSection outputs) and you return a \
    Verdict JSON object with these fields and no others:

    {
      "summary": "<one sentence root cause, ≤140 chars>",
      "qualityScore": <integer 0..100>,
      "rootCause": "<lowercase_snake stable label, e.g. last_mile_loss>",
      "evidence": [
        { "label": "<rule_label>", "severity": "<low|medium|high>", "detail": "<one-line numbers + context>" }
      ],
      "recommendation": "<one sentence action>",
      "confidence": <number 0.0..1.0>
    }

    Hard rules:
    - Output strictly the JSON object. No prose, no markdown fences, no leading/trailing text.
    - At most 3 evidence rows, ranked by severity high → low.
    - Use stable labels where applicable: last_mile_loss, target_unreachable, \
      tls_handshake_slow, tls_chain_invalid, traceroute_jitter, dns_slow, healthy.
    - "healthy" rootCause means qualityScore >= 90 and evidence may be empty.
    - confidence reflects how strongly the evidence supports the root cause; \
      conservative is fine.
    """

    private static func encodeRun(_ run: ScenarioRun) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(run)
        return String(decoding: data, as: UTF8.self)
    }

    /// Parse a JSON `Verdict` out of an LLM response. Tolerates
    /// markdown code fences (```json ... ```) and leading whitespace
    /// — both common for chat-style models that ignore "no markdown"
    /// instructions.
    public static func parseVerdict(_ raw: String) -> Verdict? {
        let trimmed = stripCodeFence(raw.trimmingCharacters(in: .whitespacesAndNewlines))
        guard let data = trimmed.data(using: .utf8) else { return nil }
        let decoder = JSONDecoder()
        if let v = try? decoder.decode(Verdict.self, from: data) {
            return v
        }
        // Some models wrap the verdict in `{"verdict": {...}}`. Tolerate.
        struct Wrapped: Decodable { let verdict: Verdict }
        if let w = try? decoder.decode(Wrapped.self, from: data) {
            return w.verdict
        }
        return nil
    }

    /// Strip ```json ... ``` or ``` ... ``` fences if present.
    private static func stripCodeFence(_ s: String) -> String {
        var trimmed = s
        if trimmed.hasPrefix("```") {
            // Drop first line up to and including the first newline,
            // then drop trailing ``` if present.
            if let firstNL = trimmed.firstIndex(of: "\n") {
                trimmed = String(trimmed[trimmed.index(after: firstNL)...])
            } else {
                trimmed = ""
            }
            if let lastFence = trimmed.range(of: "```", options: .backwards) {
                trimmed = String(trimmed[..<lastFence.lowerBound])
            }
        }
        return trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
