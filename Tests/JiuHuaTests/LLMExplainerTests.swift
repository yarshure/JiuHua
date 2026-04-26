import XCTest
@testable import JiuHua

final class LLMExplainerTests: XCTestCase {

    // MARK: - Stubs

    /// Stub provider returning a canned response (or throwing). Used
    /// to drive the explainer without a real LLM.
    struct StubProvider: VerdictLLMProvider {
        let response: Result<String, Error>

        func complete(system: String, user: String) async throws -> String {
            switch response {
            case .success(let text): return text
            case .failure(let err): throw err
            }
        }
    }

    private func minimalRun() -> ScenarioRun {
        ScenarioRun(
            scenario: BuiltinScenarios.teams,
            startedAt: Date(timeIntervalSince1970: 1_700_000_000),
            finishedAt: Date(timeIntervalSince1970: 1_700_000_002),
            totalDurationMs: 2_000,
            results: [],
            timedOut: false
        )
    }

    // MARK: - Happy path

    func testParsesJSONVerdict() async {
        let canned = """
        {
          "summary": "Teams reachable, but ISP egress is queueing.",
          "qualityScore": 62,
          "rootCause": "traceroute_jitter",
          "evidence": [
            {"label":"traceroute_jitter","severity":"high","detail":"hop 7 RTT 80→340ms"}
          ],
          "recommendation": "Switch to 4G or escalate to ISP.",
          "confidence": 0.74
        }
        """
        let llm = LLMExplainer(provider: StubProvider(response: .success(canned)))
        let v = await llm.explain(minimalRun())
        XCTAssertEqual(v.rootCause, "traceroute_jitter")
        XCTAssertEqual(v.qualityScore, 62)
        XCTAssertEqual(v.evidence.first?.severity, .high)
        XCTAssertEqual(v.confidence, 0.74, accuracy: 0.001)
    }

    func testStripsMarkdownCodeFence() async {
        let canned = """
        ```json
        {
          "summary": "All probes clean.",
          "qualityScore": 100,
          "rootCause": "healthy",
          "evidence": [],
          "recommendation": "Nothing to do.",
          "confidence": 0.85
        }
        ```
        """
        let llm = LLMExplainer(provider: StubProvider(response: .success(canned)))
        let v = await llm.explain(minimalRun())
        XCTAssertEqual(v.rootCause, "healthy")
        XCTAssertEqual(v.qualityScore, 100)
    }

    func testTolatesWrappedVerdictKey() async {
        let canned = #"""
        {"verdict": {"summary":"x","qualityScore":80,"rootCause":"tls_handshake_slow",
        "evidence":[],"recommendation":"y","confidence":0.5}}
        """#
        let llm = LLMExplainer(provider: StubProvider(response: .success(canned)))
        let v = await llm.explain(minimalRun())
        XCTAssertEqual(v.rootCause, "tls_handshake_slow")
    }

    // MARK: - Fallback paths

    func testFallsBackOnProviderError() async {
        struct Boom: Error {}
        var fellBack = false
        var reason: LLMExplainer.FailureReason?
        let llm = LLMExplainer(
            provider: StubProvider(response: .failure(Boom())),
            fallback: RuleExplainer(),
            onFallback: { r in fellBack = true; reason = r }
        )
        let v = await llm.explain(minimalRun())
        XCTAssertTrue(fellBack)
        XCTAssertEqual(v.rootCause, "healthy")    // empty results → rule says healthy
        if case .providerError = reason { /* ok */ } else { XCTFail("expected providerError, got \(String(describing: reason))") }
    }

    func testFallsBackOnUnparseableResponse() async {
        var reason: LLMExplainer.FailureReason?
        let llm = LLMExplainer(
            provider: StubProvider(response: .success("hello, I am the LLM and I refuse to JSON")),
            onFallback: { r in reason = r }
        )
        let v = await llm.explain(minimalRun())
        XCTAssertEqual(v.rootCause, "healthy")
        if case .decodeFailed = reason { /* ok */ } else { XCTFail("expected decodeFailed, got \(String(describing: reason))") }
    }

    func testFallsBackOnPartialJSON() async {
        // Looks like JSON but missing required Verdict fields.
        let canned = #"{"summary":"only summary, missing qualityScore"}"#
        let llm = LLMExplainer(provider: StubProvider(response: .success(canned)))
        let v = await llm.explain(minimalRun())
        XCTAssertEqual(v.rootCause, "healthy")
    }

    // MARK: - Prompt invariants

    func testSystemPromptMentionsCanonicalLabels() {
        let prompt = LLMExplainer.systemPrompt
        for label in ["last_mile_loss", "target_unreachable", "tls_handshake_slow",
                      "tls_chain_invalid", "traceroute_jitter", "dns_slow", "healthy"] {
            XCTAssertTrue(prompt.contains(label), "system prompt missing canonical label \(label)")
        }
    }
}
