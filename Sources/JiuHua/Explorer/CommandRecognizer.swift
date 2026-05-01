import Foundation

/// Cross-platform recognizer for the engine-routed subset of the
/// Explorer chat commands. iOS Explorer (`NobelProxyLogsModel`) and
/// Mac AI tab (`AITabView`) both call this to decide whether a typed
/// chat query short-circuits the LLM and dispatches to
/// `ExplorerEngine` instead.
///
/// Stateful commands (`active` / `sessions` / `rm` / `mlx`) are *not*
/// covered here — those touch in-process state (per-platform
/// SessionAggregator, RunningEventLog, MLXService) and stay
/// platform-side until W1.3.
public enum CommandRecognizer {

    /// Normalised command + spinner UI string. The caller (platform
    /// chat surface) renders the spinner immediately and then runs
    /// `ExplorerEngine.execute(command.input)`, replacing the
    /// placeholder with the result on completion.
    public struct EngineCommand: Sendable, Equatable {
        public let input: String
        public let spinner: String

        public init(input: String, spinner: String) {
            self.input = input
            self.spinner = spinner
        }
    }

    /// Returns an `EngineCommand` if `trimmed` matches one of the
    /// engine-routed verbs, else nil. Recognition is case-insensitive
    /// against the lowercase form. The verb table here mirrors the
    /// iOS Explorer's `localCommandResponse` engine branches.
    public static func recognizeEngineCommand(_ trimmed: String) -> EngineCommand? {
        let lower = trimmed.lowercased()

        // ls / container — group container listing.
        if lower == "ls" || lower == "container"
            || lower == "group container path ls" || lower == "group container ls" {
            return EngineCommand(input: "ls", spinner: "📂 ls group container…")
        }

        // nc / probe / handshake — outbound NWConnection probe.
        // `probe` is a legacy alias kept for muscle memory.
        if lower == "nc" || lower == "probe" || lower == "handshake" {
            return EngineCommand(input: "nc 1.1.1.1 80", spinner: "🔌 nc …")
        }
        if lower.hasPrefix("nc ") {
            return EngineCommand(input: trimmed, spinner: "🔌 \(trimmed)…")
        }
        if lower.hasPrefix("probe ") {
            let rest = String(trimmed.dropFirst("probe ".count))
            return EngineCommand(input: "nc " + rest, spinner: "🔌 nc \(rest)…")
        }

        // ICMP ping / traceroute / TLS / nslook — JiuHua engine routes
        // each. ping/traceroute test the physical link; tls tests the
        // tunnel; the diff is the DNS-poison signal.
        if lower == "ping" || lower.hasPrefix("ping ") {
            return EngineCommand(input: trimmed, spinner: "📡 \(trimmed)…")
        }
        if lower == "traceroute" || lower == "trace" || lower == "tracert" || lower == "路由跟踪"
            || lower.hasPrefix("traceroute ") || lower.hasPrefix("trace ") || lower.hasPrefix("tracert ") {
            return EngineCommand(input: trimmed, spinner: "🛰 \(trimmed)…")
        }
        if lower == "tls" || lower.hasPrefix("tls ") {
            return EngineCommand(input: trimmed, spinner: "🔐 \(trimmed)…")
        }
        if lower == "nslook" || lower == "nslookup"
            || lower.hasPrefix("nslook ") || lower.hasPrefix("nslookup ") {
            return EngineCommand(input: trimmed, spinner: "🔎 \(trimmed)…")
        }

        // scenario — Latch Lite path-intelligence entry. Bundles
        // ping/traceroute/tls/nc into a named probe set.
        if lower == "scenario" || lower == "scn"
            || lower == "scenario list" || lower == "scenario history"
            || lower.hasPrefix("scenario ") || lower.hasPrefix("scn ") {
            return EngineCommand(input: trimmed, spinner: "🧭 \(trimmed)…")
        }

        // edge / egress / exit / ip — "who does the internet think you
        // are?" via URLSession.
        if lower == "edge" || lower == "egress" || lower == "exit"
            || lower == "ip" || lower == "出口" {
            return EngineCommand(input: "edge", spinner: "🌐 edge…")
        }

        // net / connectivity / 204 — generate-204 reachability check.
        if lower == "net" || lower == "net check"
            || lower == "connectivity" || lower == "204" || lower == "网络" {
            return EngineCommand(input: "net", spinner: "🌐 net check…")
        }

        // route — JiuHua's RouteTable sysctl reader (variants for v4 /
        // v6 / default-only).
        if lower == "route" || lower == "routes" || lower == "路由" {
            return EngineCommand(input: "route", spinner: "📋 route…")
        }
        if lower == "route ipv4" || lower == "route 4" || lower == "route v4" {
            return EngineCommand(input: "route ipv4", spinner: "📋 route ipv4…")
        }
        if lower == "route ipv6" || lower == "route 6" || lower == "route v6" {
            return EngineCommand(input: "route ipv6", spinner: "📋 route ipv6…")
        }
        if lower == "route default" || lower == "route gw" || lower == "default route" {
            return EngineCommand(input: "route default", spinner: "📋 route default…")
        }

        return nil
    }
}
