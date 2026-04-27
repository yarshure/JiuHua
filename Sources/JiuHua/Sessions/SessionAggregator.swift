import Foundation

/// Stateless folder from `[EventLogEntry]` → `[SessionSummary]`. The
/// session-only branches lifted out of iOS `LogListView.rebuildIndexes`
/// so Mac AppKit, tvOS, and any future surface can reuse the same
/// per-session rollup. iOS still owns the broader domain/IP/proxy
/// aggregation inline (it's coupled to its on-disk export schema and
/// not worth lifting yet).
public enum SessionAggregator {

    /// Build a `[sessionID: SessionSummary]` map from a flat event
    /// stream. Caller decides ordering for display (typically by
    /// most-recent close, or by open time descending).
    public static func aggregate(entries: [EventLogEntry]) -> [String: SessionSummary] {
        var sessions: [String: SessionSummary] = [:]
        // Per-session previous-tick state for instantaneous speed
        // calculation. Reset on each aggregate() call (which is fine
        // for the typical use — the model re-runs aggregate over the
        // whole entries buffer on each rebuild, so the prevTick map
        // gets rebuilt from scratch and ends up holding the second-
        // to-last tick of each in-flight session).
        var prevTick: [String: (up: Int64, down: Int64, dur: Double)] = [:]

        // Reuse one parser across all entries — ISO8601DateFormatter
        // is heavy to construct but cheap to call in a loop.
        let isoParser: ISO8601DateFormatter = {
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            return f
        }()

        for entry in entries {
            let meta = entry.metadata

            switch entry.event {

            case "session.open":
                // Nobel writes sessionID at the top level of the entry,
                // not in metadata; iOS Everest path historically used
                // meta["session_id"]. Accept both.
                let sessionID = entry.sessionID ?? meta["session_id"] ?? ""
                guard !sessionID.isEmpty else { continue }
                var s = sessions[sessionID] ?? SessionSummary(sessionID: sessionID)
                s.transport = meta["transport"] ?? s.transport
                s.ip = meta["remote_ip"] ?? meta["destination_address"] ?? s.ip
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                // Preserve the wall-clock arrival time of session.open
                // — primary sort key for the dashboard tables, so row
                // order is stable regardless of which order the
                // aggregator visits entries.
                if s.startedAt == nil { s.startedAt = isoParser.date(from: entry.ts) }
                if s.domain == nil, let domains = meta["domains"], !domains.isEmpty {
                    s.domain = firstDomain(domains)
                }
                if s.proxy == nil, let decision = meta["decision"], !decision.isEmpty {
                    s.proxy = proxyName(from: decision)
                }
                // Source endpoint of the inbound dial (Nobel listener path).
                if let cip = meta["client_ip"], !cip.isEmpty { s.clientIP = cip }
                if let cport = meta["client_port"], let n = UInt16(cport) {
                    s.clientPort = n
                }
                // Mac-only process attribution (libproc lookup keyed
                // on client_port). Absent on iOS/tvOS or when the
                // resolver couldn't find a matching socket fd.
                if let pp = meta["process_path"], !pp.isEmpty { s.processPath = pp }
                if let pn = meta["process_name"], !pn.isEmpty { s.processName = pn }
                if let bid = meta["bundle_id"], !bid.isEmpty { s.bundleID = bid }
                sessions[sessionID] = s

            case "bridge.session.linked":
                guard let everestID = meta["everest_session_id"] else { continue }
                var s = sessions[everestID] ?? SessionSummary(sessionID: everestID)
                s.proxy = meta["proxy"] ?? s.proxy
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                sessions[everestID] = s

            case "nobel.route.resolved":
                guard let sessionID = entry.sessionID ?? meta["session_id"] else { continue }
                var s = sessions[sessionID] ?? SessionSummary(sessionID: sessionID)
                s.proxy = proxyName(from: meta["decision"])
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                if let host = meta["resolved_hostname"] ?? meta["destination_address"] {
                    s.domain = trimmedDomain(host)
                }
                sessions[sessionID] = s

            case "nobel.outbound.connected":
                guard let sessionID = entry.sessionID ?? meta["session_id"] else { continue }
                var s = sessions[sessionID] ?? SessionSummary(sessionID: sessionID)
                if let ms = Double(meta["connect_latency_ms"] ?? "") { s.connectLatencyMS = ms }
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                sessions[sessionID] = s

            case "nobel.outbound.first_byte":
                guard let sessionID = entry.sessionID ?? meta["session_id"] else { continue }
                var s = sessions[sessionID] ?? SessionSummary(sessionID: sessionID)
                if let ms = Double(meta["first_byte_latency_ms"] ?? "") { s.firstByteLatencyMS = ms }
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                sessions[sessionID] = s

            case "nobel.session.close":
                guard let sessionID = entry.sessionID ?? meta["session_id"] else { continue }
                var s = sessions[sessionID] ?? SessionSummary(sessionID: sessionID)
                s.didSucceed = true
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                if let up = Int64(meta["bytes_outbound"] ?? "") { s.bytesUp = max(s.bytesUp, up) }
                if let down = Int64(meta["bytes_inbound"] ?? "") { s.bytesDown = max(s.bytesDown, down) }
                if let ms = Double(meta["duration_ms"] ?? "") { s.durationSeconds = ms / 1000.0 }
                if let reason = meta["reason"], !reason.isEmpty { s.closedReason = reason }
                sessions[sessionID] = s

            case "nobel.session.error", "nobel.session.timeout":
                guard let sessionID = entry.sessionID ?? meta["session_id"] else { continue }
                var s = sessions[sessionID] ?? SessionSummary(sessionID: sessionID)
                s.didSucceed = false
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                if let up = Int64(meta["bytes_outbound"] ?? "") { s.bytesUp = max(s.bytesUp, up) }
                if let down = Int64(meta["bytes_inbound"] ?? "") { s.bytesDown = max(s.bytesDown, down) }
                if let reason = meta["reason"], !reason.isEmpty { s.closedReason = reason }
                sessions[sessionID] = s

            case "session.close", "session.tick":
                // Everest's packet-driven path. tick = cumulative snapshot,
                // close = final rollup. Bytes are cumulative — take max so
                // late ticks never lose data if close is truncated.
                let sessionID = entry.sessionID
                    ?? meta["session_id"]
                    ?? everestTupleKey(meta)
                guard let sessionID, !sessionID.isEmpty else { continue }
                var s = sessions[sessionID] ?? SessionSummary(sessionID: sessionID)
                s.vpnSessionStartedAt = entry.vpnSessionStartedAt ?? s.vpnSessionStartedAt
                if let t = meta["transport"], !t.isEmpty { s.transport = t }
                if let ip = meta["remote_ip"], !ip.isEmpty { s.ip = ip }
                if s.domain == nil, let domains = meta["domains"] {
                    s.domain = firstDomain(domains)
                }
                let cumUp = Int64(meta["total_up_bytes"] ?? "") ?? s.bytesUp
                let cumDown = Int64(meta["total_down_bytes"] ?? "") ?? s.bytesDown
                let cumDur = Double(meta["duration_seconds"] ?? "")
                if cumUp > s.bytesUp { s.bytesUp = cumUp }
                if cumDown > s.bytesDown { s.bytesDown = cumDown }
                if s.proxy == nil, let decision = meta["decision"], !decision.isEmpty {
                    s.proxy = proxyName(from: decision)
                }
                switch entry.event {
                case "session.tick":
                    // Instantaneous speed from delta against last
                    // tick. `duration_seconds` is cumulative, so
                    // `cur.dur - prev.dur` is the exact tick
                    // interval.
                    if let dur = cumDur, let prev = prevTick[sessionID] {
                        let dt = dur - prev.dur
                        if dt > 0 {
                            s.currentSpeedUpBPS = max(0, Double(cumUp - prev.up)) / dt
                            s.currentSpeedDownBPS = max(0, Double(cumDown - prev.down)) / dt
                        }
                    }
                    if let dur = cumDur {
                        prevTick[sessionID] = (cumUp, cumDown, dur)
                    }
                    // NB: do NOT set durationSeconds on tick — that's
                    // the "session is closed" signal that drives the
                    // Active vs History split (`isActive` checks
                    // durationSeconds == nil).
                case "session.close":
                    if let dur = cumDur, dur > 0 {
                        s.durationSeconds = dur
                        // Final speed = average over the whole flow.
                        s.currentSpeedUpBPS = Double(cumUp) / dur
                        s.currentSpeedDownBPS = Double(cumDown) / dur
                    }
                    if let reason = meta["reason"], !reason.isEmpty {
                        s.closedReason = reason
                    }
                    let failureKeywords = ["error", "timeout", "reset", "refused"]
                    let lc = (meta["reason"] ?? "").lowercased()
                    s.didSucceed = !failureKeywords.contains(where: lc.contains)
                    prevTick[sessionID] = nil
                default:
                    break
                }
                sessions[sessionID] = s

            default:
                break
            }
        }

        return sessions
    }

    /// Sort helper: newest-started first. Uses the per-session
    /// `startedAt` (parsed from `session.open`'s `ts` by the
    /// aggregator) as a stable, monotonically-increasing key —
    /// previously the sort fell back to `vpnSessionStartedAt` which
    /// is identical for every session within a single tunnel
    /// uptime, making the row order non-deterministic during high
    /// traffic. Sessions missing `startedAt` (malformed timestamp)
    /// fall to the bottom in arbitrary order, but that's a no-op in
    /// practice since both Nobel and Everest emit ISO8601 ts.
    public static func sortedByRecency(_ sessions: [SessionSummary]) -> [SessionSummary] {
        sessions.sorted { lhs, rhs in
            switch (lhs.startedAt, rhs.startedAt) {
            case let (l?, r?):
                return l > r
            case (.some, .none):
                return true
            case (.none, .some):
                return false
            case (.none, .none):
                // Tie-break on sessionID so the order is at least
                // deterministic across runs.
                return lhs.sessionID > rhs.sessionID
            }
        }
    }

    // MARK: - Private helpers (kept fileprivate to avoid colliding with
    // iOS's `String.trimmedDomain` extension).

    private static func trimmedDomain(_ raw: String) -> String {
        raw.trimmingCharacters(in: CharacterSet(charactersIn: ". ").union(.whitespacesAndNewlines))
            .lowercased()
    }

    private static func firstDomain(_ commaList: String) -> String? {
        let parts = commaList.split(separator: ",").map {
            trimmedDomain(String($0))
        }.filter { !$0.isEmpty }
        return parts.first
    }

    private static func proxyName(from decision: String?) -> String {
        guard let decision, !decision.isEmpty else { return "direct" }
        if decision == "direct" { return "direct" }
        if decision == "reject" { return "reject" }
        if decision.hasPrefix("proxy:") {
            return String(decision.dropFirst("proxy:".count))
        }
        if decision.hasPrefix("inspect:") {
            return String(decision.dropFirst("inspect:".count))
        }
        return decision
    }

    private static func everestTupleKey(_ meta: [String: String]) -> String? {
        // Everest's session.* don't always populate top-level sessionID;
        // mirror iOS's tuple fallback so old logs still aggregate.
        let tup = [
            meta["transport"] ?? "",
            meta["family"] ?? "",
            meta["remote_ip"] ?? "",
            meta["remote_port"] ?? "",
            meta["local_port"] ?? ""
        ].joined(separator: ":")
        return tup.count > 3 ? tup : nil
    }
}
