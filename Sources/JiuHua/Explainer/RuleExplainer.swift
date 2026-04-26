import Foundation

/// Threshold-rule explainer. Works without a network, without an LLM
/// key, repeatable in CI. Reads the rendered `CommandSection` lines
/// each diagnostic command emits (Summary / Hops / Handshake / Trust)
/// and matches against a small set of patterns.
///
/// The five rules below cover ~80% of "why is the network bad" cases
/// per the plan doc:
///   1. last_mile_loss          ping loss > 1% AND rtt avg > 200ms
///   2. target_unreachable      ping received == 0 (100% loss)
///   3. tls_handshake_slow      tls handshake > 800ms
///   4. tls_chain_invalid       tls system trust rejected
///   5. traceroute_jitter       any single traceroute hop's max RTT
///                              exceeds 3× its min RTT (>=80ms gap)
public struct RuleExplainer: Explainer {

    public init() {}

    public func explain(_ run: ScenarioRun) async -> Verdict {
        var evidence: [Verdict.Evidence] = []

        // Walk the steps once. Stable step ids (`ping`, `trace`, `tls`,
        // `nc`, `media`) come from `BuiltinScenarios` so we can route
        // sections to the right rule without parsing command text.
        for step in run.results where !step.isError {
            switch step.stepID {
            case "ping":
                evidence.append(contentsOf: pingRules(step))
            case "trace":
                evidence.append(contentsOf: traceRules(step))
            case "tls", "media":
                evidence.append(contentsOf: tlsRules(step))
            default:
                break
            }
        }

        guard !evidence.isEmpty else {
            // Healthy — but use the scenario target in the summary so
            // the UI doesn't always say a generic "all clean".
            return Verdict(
                summary: "\(run.scenario.displayName): all probes clean.",
                qualityScore: 100,
                rootCause: "healthy",
                evidence: [],
                recommendation: "Nothing to do.",
                confidence: 0.7
            )
        }

        // Headline = highest-severity finding; quality = 100 − Σ.
        evidence.sort { $0.severity > $1.severity }
        let headline = evidence[0]
        let score = 100 - evidence.map(\.severity.weight).reduce(0, +)
        return Verdict(
            summary: summary(for: headline, run: run),
            qualityScore: score,
            rootCause: headline.label,
            evidence: Array(evidence.prefix(3)),
            recommendation: recommendation(for: headline.label),
            confidence: 0.7
        )
    }

    // MARK: - Per-step rule blocks

    private func pingRules(_ step: StepResult) -> [Verdict.Evidence] {
        guard let summary = section(named: "Summary", in: step) else { return [] }

        let received = parseInt(in: summary, prefix: "received") ?? -1
        let sent = parseInt(in: summary, prefix: "sent") ?? -1
        let lossPct = parsePercent(in: summary, prefix: "loss") ?? 0
        let rttAvg = parseMs(in: summary, prefix: "rtt avg") ?? -1

        var fired: [Verdict.Evidence] = []

        if sent > 0 && received == 0 {
            fired.append(.init(
                label: "target_unreachable",
                severity: .high,
                detail: "ping returned 0/\(sent) replies — target dropped every probe"
            ))
            return fired   // no point flagging more ping rules when nothing got through
        }

        if lossPct > 1.0 && rttAvg > 200.0 {
            fired.append(.init(
                label: "last_mile_loss",
                severity: .high,
                detail: String(format: "rtt avg %.0fms · loss %.1f%% — last-mile congestion", rttAvg, lossPct)
            ))
        } else if lossPct > 1.0 {
            fired.append(.init(
                label: "last_mile_loss",
                severity: .medium,
                detail: String(format: "loss %.1f%% but RTT healthy — intermittent drops", lossPct)
            ))
        }

        return fired
    }

    private func traceRules(_ step: StepResult) -> [Verdict.Evidence] {
        guard let hops = section(named: "Hops", in: step) else { return [] }

        // Each row looks like " 7  192.0.2.1                  120.4 / 240.1 / 90.3 ms"
        var worst: (ttl: Int, minMs: Double, maxMs: Double)? = nil
        for line in hops {
            guard let probes = parseHopProbes(line) else { continue }
            let valid = probes.compactMap { $0 }
            guard valid.count >= 2 else { continue }
            let lo = valid.min() ?? 0
            let hi = valid.max() ?? 0
            // 3× ratio + ≥80ms gap — protects against false positives
            // on a fast hop where 2ms vs 6ms is meaningless variance.
            if hi >= lo * 3 && (hi - lo) >= 80 {
                if (worst?.maxMs ?? 0) < hi {
                    let ttl = parseHopTTL(line) ?? 0
                    worst = (ttl, lo, hi)
                }
            }
        }

        guard let w = worst else { return [] }
        return [.init(
            label: "traceroute_jitter",
            severity: .high,
            detail: String(format: "hop %d RTT %.0f→%.0fms — intermediate-path queueing", w.ttl, w.minMs, w.maxMs)
        )]
    }

    private func tlsRules(_ step: StepResult) -> [Verdict.Evidence] {
        var fired: [Verdict.Evidence] = []

        if let handshake = section(named: "Handshake", in: step),
           let ms = parseMs(in: handshake, prefix: "tls handshake") {
            if ms > 800 {
                fired.append(.init(
                    label: "tls_handshake_slow",
                    severity: .medium,
                    detail: String(format: "TLS handshake %.0fms — origin or path latency", ms)
                ))
            }
        }

        if let trust = section(named: "Trust", in: step) {
            let rejected = trust.contains { $0.contains("rejected") || $0.contains("✗") }
            if rejected {
                let reasonLine = trust.first { $0.lowercased().contains("reason") } ?? ""
                let reason = reasonLine.split(separator: " ", maxSplits: 1).last.map(String.init) ?? ""
                fired.append(.init(
                    label: "tls_chain_invalid",
                    severity: .high,
                    detail: reason.isEmpty ? "TLS chain not trusted" : "TLS chain not trusted — \(reason)"
                ))
            }
        }

        return fired
    }

    // MARK: - Section helpers

    private func section(named title: String, in step: StepResult) -> [String]? {
        step.sections.first(where: { $0.title == title })?.lines
    }

    /// Parse "<prefix> <whitespace> <int>" from any matching line.
    /// `prefix` matches as a substring at the start of the line
    /// (after trimming) — tolerates the variable-width column layout
    /// the renderers use.
    private func parseInt(in lines: [String], prefix: String) -> Int? {
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.lowercased().hasPrefix(prefix.lowercased()) else { continue }
            // Take the last whitespace-delimited token.
            let parts = trimmed.split(separator: " ", omittingEmptySubsequences: true)
            for token in parts.reversed() {
                if let n = Int(token) { return n }
            }
        }
        return nil
    }

    /// Parse "<prefix> <X.XX %>" or "<prefix> <X%>".
    private func parsePercent(in lines: [String], prefix: String) -> Double? {
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.lowercased().hasPrefix(prefix.lowercased()) else { continue }
            // Strip "%" if present, take the first numeric token.
            let cleaned = trimmed.replacingOccurrences(of: "%", with: " ")
            let parts = cleaned.split(separator: " ", omittingEmptySubsequences: true)
            for token in parts.reversed() {
                if let v = Double(token) { return v }
            }
        }
        return nil
    }

    /// Parse "<prefix> <X.XX> ms" — handles the renderer's
    /// "rtt avg    245.123 ms" / "tls handshake 820.0 ms" shapes.
    private func parseMs(in lines: [String], prefix: String) -> Double? {
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces).lowercased()
            guard trimmed.hasPrefix(prefix.lowercased()) else { continue }
            let cleaned = trimmed.replacingOccurrences(of: "ms", with: " ")
            let parts = cleaned.split(separator: " ", omittingEmptySubsequences: true)
            for token in parts.reversed() {
                if let v = Double(token) { return v }
            }
        }
        return nil
    }

    /// Pull the TTL number from a hop row. Hop rows start with a
    /// 2-char-padded TTL.
    private func parseHopTTL(_ line: String) -> Int? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        let firstToken = trimmed.split(separator: " ", omittingEmptySubsequences: true).first
        return firstToken.flatMap { Int($0) }
    }

    /// Parse the "X.X / Y.Y / Z.Z ms" tail of a hop row into per-probe
    /// values (`nil` for `*`).
    private func parseHopProbes(_ line: String) -> [Double?]? {
        // Find the trailing "ms" group; everything before that, after
        // the address column, is "x / y / z" (or "* / x / y").
        guard let msRange = line.range(of: " ms", options: .backwards) else { return nil }
        let prefix = String(line[..<msRange.lowerBound])

        // Walk back through "/", "*", numbers until we exit the probes block.
        let parts = prefix.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        var probes: [Double?] = []
        for token in parts.reversed() {
            if token == "/" { continue }
            if token == "*" { probes.append(nil); continue }
            if let v = Double(token) { probes.append(v); continue }
            // Hit a non-probe token — we walked into the address column.
            break
        }
        guard !probes.isEmpty else { return nil }
        return probes.reversed()
    }

    // MARK: - Headline + recommendation lookup

    private func summary(for headline: Verdict.Evidence, run: ScenarioRun) -> String {
        let target = run.scenario.displayName
        switch headline.label {
        case "target_unreachable":
            return "\(target) unreachable — every probe dropped."
        case "last_mile_loss":
            return "\(target) is slow; root cause looks like last-mile loss."
        case "tls_handshake_slow":
            return "\(target) reachable but the TLS handshake is dragging — origin or path latency."
        case "tls_chain_invalid":
            return "\(target) TLS chain is broken — clients will fail to connect."
        case "traceroute_jitter":
            return "\(target) reachable but a mid-path hop is queueing — likely upstream congestion."
        default:
            return "\(target): \(headline.detail)"
        }
    }

    private func recommendation(for label: String) -> String {
        switch label {
        case "target_unreachable":
            return "Check the host is online; try an alternate network path (4G, different Wi-Fi)."
        case "last_mile_loss":
            return "Switch to a wired or 4G/5G connection; if it persists, contact your ISP."
        case "tls_handshake_slow":
            return "Origin server or upstream peering is the bottleneck — try a different egress (proxy / VPN exit) before escalating."
        case "tls_chain_invalid":
            return "Don't ship traffic until cert chain is repaired; check origin and any intermediates."
        case "traceroute_jitter":
            return "Mid-path queueing (often ISP egress) — try a different upstream / contact ISP about peering."
        default:
            return "—"
        }
    }
}
