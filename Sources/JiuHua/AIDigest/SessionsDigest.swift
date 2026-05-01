import Foundation

/// Cross-platform session-aggregate digest used as the LLM system
/// message on Mac and (post-W1) iOS Explorer. Produces a single text
/// blob that ranks the most recent active + closed sessions, top
/// destinations and apps, and a per-process aggregation block with
/// reconnect-cadence detection.
///
/// Pure function over `SessionSummary` — no UI, no SwiftUI, no
/// network. Mac and iOS construct the input array from their own
/// session model and feed the resulting string into the LLM message
/// stream verbatim.
public enum SessionsDigest {

    public struct Limits: Sendable {
        /// Maximum number of currently-open sessions to include in the
        /// "Active sessions" table.
        public var activeRows: Int
        /// Maximum number of recently-closed sessions to include.
        public var historyRows: Int
        /// Maximum number of top-by-count destinations to include.
        public var topDestinations: Int
        /// Maximum number of top-by-count apps to include.
        public var topApps: Int
        /// Maximum number of processes to expand into per-process
        /// blocks.
        public var perProcessRows: Int

        public init(activeRows: Int = 8,
                    historyRows: Int = 12,
                    topDestinations: Int = 10,
                    topApps: Int = 8,
                    perProcessRows: Int = 6) {
            self.activeRows = activeRows
            self.historyRows = historyRows
            self.topDestinations = topDestinations
            self.topApps = topApps
            self.perProcessRows = perProcessRows
        }

        public static let `default` = Limits()
    }

    /// Build the digest. Returns `""` when there's nothing to report
    /// — caller should suppress the system message in that case
    /// rather than tell the LLM "no data".
    public static func build(active: [SessionSummary],
                             history: [SessionSummary],
                             limits: Limits = .default,
                             now: Date = Date()) -> String {
        guard !active.isEmpty || !history.isEmpty else { return "" }

        var lines: [String] = []
        lines.append("# Latch live state (UTC: \(isoTimestamp(now)))")
        lines.append("active=\(active.count) closed=\(history.count)")
        lines.append("")

        if !active.isEmpty {
            lines.append("## Active sessions (most-recent-first, top \(limits.activeRows))")
            lines.append("dom | route | proto | up/s | down/s | bytes_up | bytes_down | app | src")
            for s in active.prefix(limits.activeRows) {
                lines.append(formatRow(s, includeDuration: false))
            }
            lines.append("")
        }

        if !history.isEmpty {
            lines.append("## Recently-closed sessions (top \(limits.historyRows))")
            lines.append("dom | route | proto | bytes_up | bytes_down | dur_s | reason | app | src")
            for s in history.prefix(limits.historyRows) {
                lines.append(formatRow(s, includeDuration: true))
            }
            lines.append("")
        }

        let pool = active + history

        let topDomains = topCounts(pool, by: { $0.domain ?? $0.ip ?? "" })
        if !topDomains.isEmpty {
            lines.append("## Top destinations")
            for (key, n) in topDomains.prefix(limits.topDestinations) where !key.isEmpty {
                lines.append("\(n)× \(key)")
            }
            lines.append("")
        }

        let topProcs = topCounts(pool, by: { $0.processName ?? "" }).filter { !$0.0.isEmpty }
        if !topProcs.isEmpty {
            lines.append("## Top apps")
            for (key, n) in topProcs.prefix(limits.topApps) {
                lines.append("\(n)× \(key)")
            }
            lines.append("")
        }

        let perProcess = makePerProcessBlock(active: active,
                                             history: history,
                                             limit: limits.perProcessRows)
        if !perProcess.isEmpty {
            lines.append(contentsOf: perProcess)
        }

        lines.append("End of live state. Reference these rows directly when answering — don't say you have no data.")
        return lines.joined(separator: "\n")
    }

    // MARK: - Per-process aggregation

    /// Per-process aggregation block as a single string, ready to
    /// concatenate into a larger context (iOS Explorer's
    /// `buildFullContext` calls this to extend the running/history
    /// sections it builds itself). Returns "" when no process
    /// attribution data is available.
    public static func perProcessSection(
        active: [SessionSummary],
        history: [SessionSummary],
        limit: Int = Limits.default.perProcessRows
    ) -> String {
        let lines = makePerProcessBlock(active: active, history: history, limit: limit)
        return lines.isEmpty ? "" : lines.joined(separator: "\n")
    }

    /// Top-N processes by total bytes, each expanded into a 5–7 line
    /// block. Surfaces protocol-level "polling, not link" patterns
    /// (cadence detection) the LLM couldn't infer from raw byte
    /// counts alone.
    static func makePerProcessBlock(active: [SessionSummary],
                                    history: [SessionSummary],
                                    limit: Int) -> [String] {
        let all = active + history
        let withProc = all.filter { ($0.processName ?? "").isEmpty == false }
        guard !withProc.isEmpty else { return [] }

        let grouped = Dictionary(grouping: withProc) { $0.processName ?? "" }
        let ranked = grouped.map { (name, sessions) -> (String, [SessionSummary], Int64) in
            let total = sessions.reduce(Int64(0)) { $0 + $1.bytesUp + $1.bytesDown }
            return (name, sessions, total)
        }
        .sorted { $0.2 > $1.2 }
        .prefix(limit)

        var out: [String] = ["## Per-process activity (top \(limit) by bytes)"]
        for (name, sessions, _) in ranked {
            out.append(contentsOf: formatProcessBlock(name: name, sessions: sessions))
        }
        out.append("")
        return out
    }

    /// One process's block — kept tight (5–7 lines) so the per-process
    /// section fits comfortably in the system message without blowing
    /// the context budget on a long-tail tab session.
    static func formatProcessBlock(name: String, sessions: [SessionSummary]) -> [String] {
        let activeCount = sessions.filter(\.isActive).count
        let closedCount = sessions.count - activeCount
        let bytesUp = sessions.reduce(Int64(0)) { $0 + $1.bytesUp }
        let bytesDown = sessions.reduce(Int64(0)) { $0 + $1.bytesDown }
        let ratio = bytesDown > 0 ? Double(bytesUp) / Double(bytesDown) : 0
        let failed = sessions.filter { s in
            guard let r = s.closedReason else { return false }
            return r != "completed"
        }.count

        let topDests = Dictionary(grouping: sessions) { $0.domain ?? $0.ip ?? "" }
            .filter { !$0.key.isEmpty }
            .sorted { $0.value.count > $1.value.count }
            .prefix(5)
            .map { "\($0.key)×\($0.value.count)" }
            .joined(separator: ", ")

        let routes = Dictionary(grouping: sessions) { $0.proxy ?? "—" }
            .map { "\($0.key)×\($0.value.count)" }
            .sorted()
            .joined(separator: ", ")

        let liveSpeeds = sessions.compactMap { s -> (Double, Double)? in
            guard s.isActive else { return nil }
            return (s.currentSpeedUpBPS ?? 0, s.currentSpeedDownBPS ?? 0)
        }
        let liveUp = liveSpeeds.reduce(0.0) { $0 + $1.0 }
        let liveDown = liveSpeeds.reduce(0.0) { $0 + $1.1 }

        let cadence = reconnectCadence(sessions: sessions)

        var lines: [String] = []
        lines.append("### \(name)")
        lines.append("  sessions: active=\(activeCount) closed=\(closedCount) failed=\(failed)")
        lines.append("  bytes: ↑\(formatBytes(bytesUp)) ↓\(formatBytes(bytesDown))"
                     + (bytesDown > 0 ? " (up:down \(String(format: "%.1f", ratio)))" : ""))
        if liveUp > 0 || liveDown > 0 {
            lines.append("  live speed: ↑\(formatBytes(Int64(liveUp)))/s ↓\(formatBytes(Int64(liveDown)))/s")
        }
        if !topDests.isEmpty {
            lines.append("  destinations: \(topDests)")
        }
        if !routes.isEmpty {
            lines.append("  route: \(routes)")
        }
        if let cadence {
            lines.append("  cadence: \(cadence)")
        }
        return lines
    }

    /// Detect "every ~N seconds a new connection" patterns by looking
    /// at the spacing between session.startedAt timestamps. Surfaces
    /// polling-style apps (e.g. ThinkOrSwim's 31s reconnect) so the
    /// LLM can answer "为什么慢" with "polling cadence, not link RTT".
    /// Returns nil when fewer than 3 sessions or spacing is irregular
    /// (CV ≥ 0.3 or average gap ≥ 5 minutes — that's user-driven
    /// activity, not a protocol cadence).
    public static func reconnectCadence(sessions: [SessionSummary]) -> String? {
        let starts = sessions.compactMap { $0.startedAt }.sorted()
        guard starts.count >= 3 else { return nil }
        var gaps: [Double] = []
        for i in 1..<starts.count {
            gaps.append(starts[i].timeIntervalSince(starts[i - 1]))
        }
        let avg = gaps.reduce(0, +) / Double(gaps.count)
        guard avg > 0.5 else { return nil }
        let variance = gaps.reduce(0.0) { $0 + pow($1 - avg, 2) } / Double(gaps.count)
        let stdDev = sqrt(variance)
        let cv = stdDev / avg
        guard cv < 0.3, avg < 300 else { return nil }
        return "new session every ~\(Int(avg))s (\(starts.count) samples, σ=\(String(format: "%.1f", stdDev))s)"
    }

    // MARK: - Helpers

    static func formatRow(_ s: SessionSummary, includeDuration: Bool) -> String {
        let dom = truncate(s.domain ?? s.ip ?? "—", to: 40)
        let route = s.proxy ?? "—"
        let proto = s.transport ?? "—"
        let app = s.processName ?? "—"
        let src = (s.clientIP != nil && s.clientPort != nil)
            ? "\(s.clientIP!):\(s.clientPort!)"
            : "—"
        if includeDuration {
            let dur = s.durationSeconds.map { String(format: "%.1f", $0) } ?? "—"
            let reason = s.closedReason ?? (s.didSucceed ? "ok" : "fail")
            return "\(dom) | \(route) | \(proto) | \(s.bytesUp) | \(s.bytesDown) | \(dur) | \(reason) | \(app) | \(src)"
        } else {
            let upBPS = s.currentSpeedUpBPS.map { Int($0) }.map(String.init) ?? "—"
            let dnBPS = s.currentSpeedDownBPS.map { Int($0) }.map(String.init) ?? "—"
            return "\(dom) | \(route) | \(proto) | \(upBPS) | \(dnBPS) | \(s.bytesUp) | \(s.bytesDown) | \(app) | \(src)"
        }
    }

    static func truncate(_ s: String, to max: Int) -> String {
        s.count <= max ? s : String(s.prefix(max - 1)) + "…"
    }

    static func topCounts(_ pool: [SessionSummary],
                          by key: (SessionSummary) -> String) -> [(String, Int)] {
        var counts: [String: Int] = [:]
        for s in pool {
            counts[key(s), default: 0] += 1
        }
        return counts.sorted { $0.value > $1.value }.map { ($0.key, $0.value) }
    }

    static func formatBytes(_ n: Int64) -> String {
        let kb = 1024.0
        let mb = kb * 1024
        let gb = mb * 1024
        let v = Double(n)
        if v >= gb { return String(format: "%.1fGB", v / gb) }
        if v >= mb { return String(format: "%.1fMB", v / mb) }
        if v >= kb { return String(format: "%.1fKB", v / kb) }
        return "\(n)B"
    }

    static func isoTimestamp(_ now: Date) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f.string(from: now)
    }
}
