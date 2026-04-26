import XCTest
@testable import JiuHua

final class RuleExplainerTests: XCTestCase {

    // MARK: - Helpers — synthesize a ScenarioRun shape the explainer reads

    private func teamsScenario() -> Scenario {
        BuiltinScenarios.teams
    }

    private func step(
        id: String,
        label: String,
        command: String,
        sections: [(String, [String])],
        isError: Bool = false
    ) -> StepResult {
        StepResult(
            stepID: id,
            label: label,
            command: command,
            header: "\(id) header",
            sections: sections.map { .init(title: $0.0, lines: $0.1) },
            isError: isError,
            durationMs: 12
        )
    }

    private func run(scenario: Scenario, results: [StepResult]) -> ScenarioRun {
        ScenarioRun(
            scenario: scenario,
            startedAt: Date(timeIntervalSince1970: 1_700_000_000),
            finishedAt: Date(timeIntervalSince1970: 1_700_000_002),
            totalDurationMs: 2_000,
            results: results,
            timedOut: false
        )
    }

    // MARK: - Per-rule firing

    func testHealthyVerdictWhenNoRulesFire() async {
        let r = run(scenario: teamsScenario(), results: [
            step(id: "ping", label: "Reachability", command: "ping teams.microsoft.com 4",
                 sections: [
                     ("Summary", [
                        "sent       4",
                        "received   4",
                        "loss       0%",
                        "rtt min    20.10 ms",
                        "rtt avg    22.30 ms",
                        "rtt max    25.40 ms"
                     ])
                 ]),
            step(id: "tls", label: "TLS handshake", command: "tls teams.microsoft.com 443",
                 sections: [
                     ("Handshake", [
                        "sni           teams.microsoft.com",
                        "tls handshake 180.0 ms"
                     ]),
                     ("Trust", [
                        "system trust  ✓ OK",
                        "reason        —"
                     ])
                 ])
        ])

        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "healthy")
        XCTAssertEqual(v.qualityScore, 100)
        XCTAssertTrue(v.evidence.isEmpty)
    }

    func testTargetUnreachableFiresOnZeroReplies() async {
        let r = run(scenario: teamsScenario(), results: [
            step(id: "ping", label: "Reachability", command: "ping teams.microsoft.com 8",
                 sections: [
                     ("Summary", [
                        "sent       8",
                        "received   0",
                        "loss       100%",
                        "rtt min    —",
                        "rtt avg    —",
                        "rtt max    —"
                     ])
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "target_unreachable")
        XCTAssertEqual(v.qualityScore, 70)            // -30 for high
        XCTAssertEqual(v.evidence.first?.severity, .high)
        XCTAssertTrue(v.summary.contains("unreachable"))
    }

    func testLastMileLossFiresWhenLossAndHighRTT() async {
        let r = run(scenario: teamsScenario(), results: [
            step(id: "ping", label: "Reachability", command: "ping teams.microsoft.com 8",
                 sections: [
                     ("Summary", [
                        "sent       8",
                        "received   7",
                        "loss       12%",
                        "rtt avg    245.30 ms"
                     ])
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "last_mile_loss")
        XCTAssertEqual(v.evidence.first?.severity, .high)
        XCTAssertEqual(v.qualityScore, 70)
    }

    func testLastMileLossDegradesToMediumWhenRTTHealthy() async {
        let r = run(scenario: teamsScenario(), results: [
            step(id: "ping", label: "Reachability", command: "ping teams.microsoft.com 8",
                 sections: [
                     ("Summary", [
                        "sent       8",
                        "received   7",
                        "loss       12%",
                        "rtt avg    25.0 ms"
                     ])
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "last_mile_loss")
        XCTAssertEqual(v.evidence.first?.severity, .medium)
        XCTAssertEqual(v.qualityScore, 90)            // -10
    }

    func testTLSHandshakeSlowFires() async {
        let r = run(scenario: teamsScenario(), results: [
            step(id: "tls", label: "TLS handshake", command: "tls teams.microsoft.com 443",
                 sections: [
                     ("Handshake", [
                        "sni           teams.microsoft.com",
                        "tls handshake 1240.0 ms"
                     ]),
                     ("Trust", [
                        "system trust  ✓ OK",
                        "reason        —"
                     ])
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "tls_handshake_slow")
        XCTAssertEqual(v.evidence.first?.severity, .medium)
    }

    func testTLSChainInvalidFiresOnRejectedTrust() async {
        let r = run(scenario: teamsScenario(), results: [
            step(id: "tls", label: "TLS handshake", command: "tls teams.microsoft.com 443",
                 sections: [
                     ("Handshake", [
                        "tls handshake 220.0 ms"
                     ]),
                     ("Trust", [
                        "system trust  ✗ rejected",
                        "reason        cert chain not trusted"
                     ])
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "tls_chain_invalid")
        XCTAssertEqual(v.evidence.first?.severity, .high)
        XCTAssertTrue(v.evidence.first?.detail.contains("not trusted") == true)
    }

    func testTracerouteJitterFiresOnBigHopGap() async {
        let r = run(scenario: teamsScenario(), results: [
            step(id: "trace", label: "Path", command: "traceroute teams.microsoft.com 15",
                 sections: [
                     ("Hops", [
                        " 1  192.168.1.1                 1.2 / 1.5 / 1.3 ms",
                        " 7  10.20.30.40                 80.0 / 340.5 / 90.2 ms",
                        " 8  1.2.3.4                     85.1 / 90.2 / 87.0 ms"
                     ])
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "traceroute_jitter")
        XCTAssertEqual(v.evidence.first?.severity, .high)
        XCTAssertTrue(v.evidence.first?.detail.contains("hop 7") == true)
    }

    func testTracerouteJitterIgnoresFastHopVariance() async {
        // Tiny absolute spread (1.2ms → 6ms) — ratio is 5× but the
        // gap is only ~5ms which is normal first-hop noise. Must NOT
        // fire.
        let r = run(scenario: teamsScenario(), results: [
            step(id: "trace", label: "Path", command: "traceroute teams.microsoft.com 15",
                 sections: [
                     ("Hops", [
                        " 1  192.168.1.1                 1.2 / 6.0 / 4.0 ms"
                     ])
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "healthy")
    }

    // MARK: - Score arithmetic + headline ordering

    func testHighSeverityHeadlinesEvenWhenMediumFiresFirst() async {
        // Both rules fire; the high one should be headline.
        let r = run(scenario: teamsScenario(), results: [
            step(id: "tls", label: "TLS handshake", command: "tls x:443",
                 sections: [
                     ("Handshake", ["tls handshake 1500.0 ms"]),  // medium
                     ("Trust", ["system trust  ✗ rejected", "reason  bad"])  // high
                 ])
        ])
        let v = await RuleExplainer().explain(r)
        XCTAssertEqual(v.rootCause, "tls_chain_invalid")
        XCTAssertEqual(v.qualityScore, 100 - 30 - 10)
    }

    // MARK: - Codable round trip

    func testVerdictCodableRoundTrip() throws {
        let original = Verdict(
            summary: "Teams 卡，根因在 ISP→Microsoft 边界",
            qualityScore: 62,
            rootCause: "traceroute_jitter",
            evidence: [
                .init(label: "traceroute_jitter", severity: .high, detail: "hop 7 RTT 80→340ms"),
                .init(label: "tls_handshake_slow", severity: .medium, detail: "TLS handshake 820ms")
            ],
            recommendation: "Switch to 4G or contact your ISP about peering with Microsoft.",
            confidence: 0.7
        )
        let encoded = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(Verdict.self, from: encoded)
        XCTAssertEqual(decoded, original)
    }

    func testScenarioRunWithVerdictRoundTrip() throws {
        let v = Verdict(
            summary: "test", qualityScore: 80, rootCause: "tls_handshake_slow",
            evidence: [.init(label: "tls_handshake_slow", severity: .medium, detail: "1200ms")],
            recommendation: "—", confidence: 0.7
        )
        let r = run(scenario: teamsScenario(), results: [
            step(id: "tls", label: "TLS", command: "tls x:443",
                 sections: [("Handshake", ["tls handshake 1200.0 ms"])])
        ])
        let withVerdict = ScenarioRun(
            scenario: r.scenario, startedAt: r.startedAt, finishedAt: r.finishedAt,
            totalDurationMs: r.totalDurationMs, results: r.results, timedOut: r.timedOut,
            verdict: v
        )
        let data = try JSONEncoder().encode(withVerdict)
        let decoded = try JSONDecoder().decode(ScenarioRun.self, from: data)
        XCTAssertEqual(decoded.verdict, v)
    }

    func testScenarioRunWithoutVerdictDecodesAsNil() throws {
        // Old-format JSONL written before the verdict field landed —
        // backwards compatibility is the contract this test pins.
        let json = #"{"scenario":{"name":"teams","displayName":"x","target":"x","steps":[],"createdAt":-978307200},"startedAt":0,"finishedAt":1,"totalDurationMs":1000,"results":[],"timedOut":false}"#
        let decoded = try JSONDecoder().decode(ScenarioRun.self, from: Data(json.utf8))
        XCTAssertNil(decoded.verdict)
    }
}
