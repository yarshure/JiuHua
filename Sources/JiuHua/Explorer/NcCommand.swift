#if canImport(Network)
import Foundation

/// `nc <host> <port> [-u] [-t] [-4|-6] ["payload"]`
/// The client-side subset of netcat — absorbs the legacy `probe` role
/// (TCP handshake), adds UDP, TLS, IPv4/IPv6 forcing, optional send
/// line. `NWConnection` respects NEProxySettings so VPN-on probes
/// exercise the tunnel path.
struct NcCommand: ExplorerCommand {
    let names: [String] = ["nc", "probe", "handshake"]
    let help: String = "outbound probe — nc [-u] [-t] [-4|-6] <host> <port>"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let parsed = parseArgs(args)
        guard let p = parsed else {
            return CommandResult(
                header: "nc · ✗ usage: nc [-u] [-t] [-4|-6] <host> <port> [\"send-line\"]",
                sections: [.init(title: "Examples", lines: [
                    "nc 1.1.1.1 80                TCP, no TLS",
                    "nc 8.8.8.8 853 -t            TLS (DNS-over-TLS)",
                    "nc -u 8.8.8.8 53             UDP",
                    "nc 1.1.1.1 80 \"GET / HTTP/1.0\\r\\nHost: 1.1.1.1\\r\\n\"    send then read"
                ])]
            )
        }

        let vpnUp = await host.vpnIsConnected

        let result = await NetConnect.probe(
            host: p.host,
            port: p.port,
            transport: p.udp ? .udp : .tcp,
            tls: p.tls ? .on : .off,
            family: p.family,
            sendLine: p.sendLine
        )

        return CommandResult(
            header: formatHeader(result: result, vpnUp: vpnUp),
            sections: formatSections(result: result, vpnUp: vpnUp)
        )
    }

    // MARK: parser

    struct Parsed {
        let host: String
        let port: UInt16
        let udp: Bool
        let tls: Bool
        let family: NetConnect.Family
        let sendLine: String?
    }

    func parseArgs(_ args: String) -> Parsed? {
        // Split by whitespace, but preserve anything inside "..."
        // as a single token. One quoted string max (the send line).
        let tokens = tokenize(args)
        guard !tokens.isEmpty else { return nil }

        var udp = false
        var tls = false
        var family: NetConnect.Family = .auto
        var positional: [String] = []
        for tok in tokens {
            switch tok {
            case "-u": udp = true
            case "-t": tls = true
            case "-4": family = .v4
            case "-6": family = .v6
            default: positional.append(tok)
            }
        }

        guard positional.count >= 2 else { return nil }
        let host = positional[0]
        guard let port = UInt16(positional[1]) else { return nil }
        let sendLine: String? = positional.count > 2 ? unescape(positional[2]) : nil
        return Parsed(host: host, port: port, udp: udp, tls: tls, family: family, sendLine: sendLine)
    }

    private func tokenize(_ s: String) -> [String] {
        var out: [String] = []
        var current = ""
        var inQuotes = false
        for ch in s {
            if ch == "\"" { inQuotes.toggle(); continue }
            if !inQuotes, ch.isWhitespace {
                if !current.isEmpty { out.append(current); current = "" }
                continue
            }
            current.append(ch)
        }
        if !current.isEmpty { out.append(current) }
        return out
    }

    /// Interpret "\r", "\n" etc. in send-line payloads so users can
    /// say `nc 1.1.1.1 80 "GET / HTTP/1.0\r\nHost: 1.1.1.1\r\n"` and
    /// get real CRLFs on the wire.
    private func unescape(_ s: String) -> String {
        var out = ""
        var i = s.startIndex
        while i < s.endIndex {
            let ch = s[i]
            if ch == "\\", s.index(after: i) < s.endIndex {
                let next = s[s.index(after: i)]
                switch next {
                case "n": out.append("\n"); i = s.index(i, offsetBy: 2); continue
                case "r": out.append("\r"); i = s.index(i, offsetBy: 2); continue
                case "t": out.append("\t"); i = s.index(i, offsetBy: 2); continue
                case "\\": out.append("\\"); i = s.index(i, offsetBy: 2); continue
                default: break
                }
            }
            out.append(ch)
            i = s.index(after: i)
        }
        return out
    }

    // MARK: render

    private func formatHeader(result: NetConnect.Result, vpnUp: Bool) -> String {
        let transport = (result.transport == .tcp ? "TCP" : "UDP") + (result.tls ? "+TLS" : "")
        if let err = result.error {
            return "nc \(transport) → \(result.host):\(result.port) · ✗ \(err)"
        }
        let connect = result.connectMs.map { String(format: "%.1fms", $0) } ?? "—"
        let ttfb = result.firstByteMs.map { String(format: " · ttfb %.1fms", $0) } ?? ""
        let path = vpnUp ? "via tunnel" : "direct"
        return "nc \(transport) \(result.host):\(result.port) · connect \(connect)\(ttfb) · \(result.bytesReceived)B · \(path)"
    }

    private func formatSections(result: NetConnect.Result, vpnUp: Bool) -> [CommandSection] {
        var sections: [CommandSection] = []
        if let err = result.error {
            sections.append(.init(title: "Error", lines: [err]))
        }

        var timing: [String] = [
            "transport     \(result.transport.rawValue)\(result.tls ? " + TLS" : "")",
            "family        \(result.family.rawValue)"
        ]
        if let r = result.resolved { timing.append("resolved      \(r)") }
        if let c = result.connectMs { timing.append(String(format: "connect       %.1f ms", c)) }
        if let f = result.firstByteMs { timing.append(String(format: "first byte    %.1f ms", f)) }
        timing.append("sent          \(result.sent) B")
        timing.append("received      \(result.bytesReceived) B")
        sections.append(.init(title: "Timing", lines: timing))

        if let preview = result.preview, !preview.isEmpty {
            let truncated = preview.count > 160 ? preview.prefix(160) + "…" : preview.prefix(160)
            // Split on newlines for rendering.
            let lines = String(truncated).split(separator: "\n").map(String.init)
            sections.append(.init(title: "Preview", lines: lines.isEmpty ? ["(empty)"] : lines))
        }

        if vpnUp {
            sections.append(.init(title: "Note", lines: [
                "VPN 开启 — NWConnection 走代理（TCP → CONNECT / UDP → utun），测的是隧道链路。"
            ]))
        }
        return sections
    }
}

#endif // canImport(Network)
