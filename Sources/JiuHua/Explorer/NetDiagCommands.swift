#if canImport(Network)
import Foundation

// Net diagnostic commands — ping / traceroute / tls / net / edge.
// Each wraps an existing JiuHua primitive and renders its result into
// CommandSections. Same logic both callers (app chat + remote shell)
// execute, same output shape, just different presentation.

struct PingCommand: ExplorerCommand {
    let names: [String] = ["ping"]
    let help: String = "ICMP echo — ping <host> [count]"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let (target, count) = parseArgs(args, defaultTarget: "1.1.1.1")
        let vpnUp = await host.vpnIsConnected

        let summary = await ICMPProbe.ping(host: target, count: count)
        let header = formatHeader(summary: summary, vpnUp: vpnUp)
        return CommandResult(
            header: header,
            sections: formatSections(summary: summary, vpnUp: vpnUp)
        )
    }

    private func parseArgs(_ args: String, defaultTarget: String) -> (String, Int) {
        let parts = args.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        let target = parts.first ?? defaultTarget
        let count = (parts.count > 1 ? Int(parts[1]) : nil) ?? 4
        return (target, max(1, min(count, 16)))
    }

    private func formatHeader(summary: ICMPProbe.PingSummary, vpnUp: Bool) -> String {
        if let err = summary.error {
            return "ping → \(summary.host) · ✗ \(err)"
        }
        let host = summary.resolved.map { "\(summary.host) (\($0))" } ?? summary.host
        let recv = "\(summary.received)/\(summary.sent)"
        let rtt = summary.avgMs.map { String(format: "avg %.1fms", $0) } ?? "—"
        // Note: VPN-on ICMP still goes out the physical iface (NE
        // sockets don't loop through their own utun), so labeling
        // is "direct"/"via NE" — describing process context, not
        // tunnel traversal.
        let path = vpnUp ? "via NE" : "direct"
        return "ping \(host) · \(recv) · \(rtt) · \(path)"
    }

    private func formatSections(summary: ICMPProbe.PingSummary, vpnUp: Bool) -> [CommandSection] {
        if let err = summary.error {
            return [.init(title: "Error", lines: [err])]
        }
        let lines: [String] = [
            "sent       \(summary.sent)",
            "received   \(summary.received)",
            String(format: "loss       %.0f%%", summary.lossPct),
            summary.minMs.map { String(format: "rtt min    %.2f ms", $0) } ?? "rtt min    —",
            summary.avgMs.map { String(format: "rtt avg    %.2f ms", $0) } ?? "rtt avg    —",
            summary.maxMs.map { String(format: "rtt max    %.2f ms", $0) } ?? "rtt max    —"
        ]
        var sections: [CommandSection] = [.init(title: "Summary", lines: lines)]
        if vpnUp {
            sections.append(.init(title: "Note", lines: [
                "VPN 开启 — ICMP 走 NE 进程上下文，测的是物理链路（非隧道）。"
            ]))
        }
        return sections
    }
}

struct TracerouteCommand: ExplorerCommand {
    let names: [String] = ["traceroute", "trace", "tracert", "路由跟踪"]
    let help: String = "TTL sweep — traceroute <host> [maxTTL]"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let parts = args.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        let target = parts.first ?? "1.1.1.1"
        let maxTTL = (parts.count > 1 ? Int(parts[1]) : nil) ?? 20
        let vpnUp = await host.vpnIsConnected

        let summary = await Traceroute.run(host: target, maxTTL: max(1, min(maxTTL, 30)))
        return CommandResult(
            header: formatHeader(summary: summary, vpnUp: vpnUp),
            sections: formatSections(summary: summary, vpnUp: vpnUp)
        )
    }

    private func formatHeader(summary: Traceroute.TraceSummary, vpnUp: Bool) -> String {
        if let err = summary.error {
            return "traceroute → \(summary.host) · ✗ \(err)"
        }
        let host = summary.resolved.map { "\(summary.host) (\($0))" } ?? summary.host
        let reach = summary.reachedTarget ? "reached" : "incomplete"
        let path = vpnUp ? "via NE" : "direct"
        return "traceroute \(host) · \(summary.hops.count) hops · \(reach) · \(path)"
    }

    private func formatSections(summary: Traceroute.TraceSummary, vpnUp: Bool) -> [CommandSection] {
        if let err = summary.error {
            return [.init(title: "Error", lines: [err])]
        }
        let rows = summary.hops.map { hop -> String in
            let ttl = String(format: "%2d", hop.ttl)
            let src = hop.probes.compactMap(\.src).first ?? "*"
            let rtts = hop.probes.map { p -> String in
                p.rttMs.map { String(format: "%.1f", $0) } ?? "*"
            }.joined(separator: " / ")
            return "\(ttl)  \(src.padding(toLength: 24, withPad: " ", startingAt: 0))  \(rtts) ms"
        }
        var sections: [CommandSection] = [
            .init(title: "Hops", lines: rows.isEmpty ? ["(no hops)"] : rows)
        ]
        if vpnUp {
            sections.append(.init(title: "Note", lines: [
                "VPN 开启 — ICMP 走 NE 进程上下文，测的是物理链路（非隧道）。"
            ]))
        }
        return sections
    }
}

struct TLSCommand: ExplorerCommand {
    let names: [String] = ["tls"]
    let help: String = "TLS handshake inspector — tls <host>[:port]"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let (target, port) = parseArgs(args, defaultHost: "api.github.com", defaultPort: 443)
        let vpnUp = await host.vpnIsConnected

        let report = await TLSInspect.inspect(host: target, port: port)
        return CommandResult(
            header: formatHeader(report: report, vpnUp: vpnUp),
            sections: formatSections(report: report, vpnUp: vpnUp)
        )
    }

    private func parseArgs(_ args: String, defaultHost: String, defaultPort: UInt16) -> (String, UInt16) {
        let normalized = args.replacingOccurrences(of: ":", with: " ")
        let parts = normalized.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        let target = parts.first ?? defaultHost
        let port = (parts.count > 1 ? UInt16(parts[1]) : nil) ?? defaultPort
        return (target, port)
    }

    private func formatHeader(report: TLSInspect.Report, vpnUp: Bool) -> String {
        if let err = report.error {
            return "tls → \(report.host):\(report.port) · ✗ \(err)"
        }
        let trust = report.trusted ? "✓ trusted" : "⚠ untrusted"
        let version = report.tlsVersion ?? "?"
        let alpn = report.alpnPicked.map { " · alpn \($0)" } ?? ""
        let path = vpnUp ? "via tunnel" : "direct"
        return "tls \(report.host):\(report.port) · \(version) · \(trust)\(alpn) · \(path)"
    }

    private func formatSections(report: TLSInspect.Report, vpnUp: Bool) -> [CommandSection] {
        var sections: [CommandSection] = []
        if let err = report.error {
            sections.append(.init(title: "Error", lines: [err]))
        }

        var handshake: [String] = [
            "sni           \(report.sni)",
            "alpn offered  \(report.alpnOffered.isEmpty ? "—" : report.alpnOffered.joined(separator: ", "))",
            "alpn picked   \(report.alpnPicked ?? "—")",
            "version       \(report.tlsVersion ?? "—")",
            "cipher        \(report.cipher ?? "—")"
        ]
        if let resolved = report.resolved { handshake.append("resolved      \(resolved)") }
        if let c = report.connectMs { handshake.append(String(format: "connect       %.1f ms", c)) }
        if let t = report.tlsHandshakeMs { handshake.append(String(format: "tls handshake %.1f ms", t)) }
        sections.append(.init(title: "Handshake", lines: handshake))

        sections.append(.init(title: "Trust", lines: [
            "system trust  \(report.trusted ? "✓ OK" : "✗ rejected")",
            report.trustError.map { "reason        \($0)" } ?? "reason        —"
        ]))

        if report.chain.isEmpty {
            sections.append(.init(title: "Cert chain", lines: ["(empty — handshake didn't reach cert exchange)"]))
        } else {
            let dateFmt = DateFormatter()
            dateFmt.dateFormat = "yyyy-MM-dd"
            dateFmt.timeZone = TimeZone(secondsFromGMT: 0)

            var lines: [String] = ["depth=\(report.chain.count)"]
            for (i, c) in report.chain.enumerated() {
                let cn = c.commonName ?? c.summary ?? "?"
                let notAfter = c.notAfter.map(dateFmt.string(from:)) ?? "—"
                lines.append("[\(i)] \(cn)   exp=\(notAfter)")
                if !c.sans.isEmpty {
                    let shown = c.sans.prefix(6).joined(separator: ", ")
                    let more = c.sans.count > 6 ? " (+\(c.sans.count - 6) more)" : ""
                    lines.append("    SANs: \(shown)\(more)")
                }
            }
            sections.append(.init(title: "Cert chain", lines: lines))
        }

        if vpnUp {
            sections.append(.init(title: "Note", lines: [
                "VPN 开启 — NWConnection 走代理 CONNECT，handshake 走的是隧道 TLS 链路。"
            ]))
        }
        return sections
    }
}

struct NetCheckCommand: ExplorerCommand {
    let names: [String] = ["net", "net check", "connectivity", "204", "网络"]
    let help: String = "generate_204 reachability probe"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let start = Date()
        var req = URLRequest(url: URL(string: "http://www.gstatic.com/generate_204")!)
        req.timeoutInterval = 10
        let statusCode: Int
        do {
            let (_, resp) = try await URLSession.shared.data(for: req)
            statusCode = (resp as? HTTPURLResponse)?.statusCode ?? 0
        } catch {
            return CommandResult(
                header: "net check · ✗ \(error.localizedDescription)",
                sections: [.init(title: "Error", lines: [error.localizedDescription])]
            )
        }
        let elapsed = Int(Date().timeIntervalSince(start) * 1000)
        let statusLine = statusCode == 204 ? "✓ 204 No Content" : "✗ \(statusCode)"
        return CommandResult(
            header: "net check @ \(String(format: "%05d", elapsed))ms",
            sections: [
                .init(title: "Status", lines: [statusLine]),
                .init(title: "RTT", lines: ["\(elapsed)ms"])
            ]
        )
    }
}

struct EdgeCommand: ExplorerCommand {
    let names: [String] = ["edge", "egress", "exit", "ip", "出口"]
    let help: String = "who does the internet think you are?"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        var req = URLRequest(url: URL(string: "https://ifconfig.co/json")!)
        req.timeoutInterval = 10
        let start = Date()
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            let elapsed = Int(Date().timeIntervalSince(start) * 1000)
            guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return CommandResult(
                    header: "edge · ✗ bad JSON",
                    sections: [.init(title: "Response", lines: [String(data: data, encoding: .utf8)?.prefix(200).description ?? "(unreadable)"])]
                )
            }
            let ip = json["ip"] as? String ?? "?"
            let city = json["city"] as? String ?? ""
            let region = json["region_name"] as? String ?? ""
            let country = json["country"] as? String ?? ""
            let asn = json["asn_org"] as? String ?? json["asn"] as? String ?? "?"
            let tz = json["time_zone"] as? String ?? "?"
            let loc = [city, region, country].filter { !$0.isEmpty }.joined(separator: " / ")
            return CommandResult(
                header: "edge @ \(elapsed)ms · \(ip)",
                sections: [.init(title: "Identity", lines: [
                    "ip         \(ip)",
                    "location   \(loc.isEmpty ? "—" : loc)",
                    "asn        \(asn)",
                    "timezone   \(tz)",
                    "probed in  \(elapsed)ms"
                ])]
            )
        } catch {
            return CommandResult(
                header: "edge · ✗ \(error.localizedDescription)",
                sections: [.init(title: "Error", lines: [error.localizedDescription])]
            )
        }
    }
}

#endif // canImport(Network)
