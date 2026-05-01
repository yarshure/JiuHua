#if canImport(Network)
import Foundation

/// `nslook <host> [-s <server>] [-4|-6|-any]` — DNS resolution.
/// Without `-s` uses the system resolver (whatever the NE sees,
/// which on iOS in CN is often the ISP's poisoned DNS). With `-s`
/// sends a raw UDP DNS query to the chosen resolver and parses the
/// wire format directly. The diff between the two is the evidence
/// of DNS poisoning that Latch Lite's RuleExplainer keys off.
struct NslookCommand: ExplorerCommand {
    let names: [String] = ["nslook", "nslookup", "dns lookup"]
    let help: String = "DNS lookup — nslook <host> [-s <server>] [-4|-6|-any]"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let parsed = parseArgs(args)
        guard let p = parsed, !p.host.isEmpty else {
            return CommandResult(
                header: "nslook · ✗ usage: nslook <host> [-s <server>] [-4|-6|-any]",
                sections: [.init(title: "Examples", lines: [
                    "nslook google.com               系统 resolver",
                    "nslook google.com -s 1.1.1.1    显式问 Cloudflare",
                    "nslook google.com -s 8.8.8.8 -4 仅 A 记录",
                    "nslook example.org -s 1.1.1.1 -6 仅 AAAA"
                ])]
            )
        }

        let result: DNSLookup.Result
        if let server = p.server {
            result = await DNSLookup.resolveVia(host: p.host, server: server, type: p.type)
        } else {
            result = await DNSLookup.systemResolve(host: p.host, type: p.type)
        }

        return CommandResult(
            header: formatHeader(result: result),
            sections: formatSections(result: result)
        )
    }

    // MARK: parser

    struct Parsed {
        let host: String
        let server: String?
        let type: DNSLookup.QueryType
    }

    func parseArgs(_ args: String) -> Parsed? {
        let toks = args.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        var host: String?
        var server: String?
        var type: DNSLookup.QueryType = .any
        var i = 0
        while i < toks.count {
            let t = toks[i]
            switch t {
            case "-s":
                guard i + 1 < toks.count else { return nil }
                server = toks[i + 1]; i += 2
            case "-4": type = .a; i += 1
            case "-6": type = .aaaa; i += 1
            case "-any", "--any": type = .any; i += 1
            default:
                if host == nil { host = t }
                i += 1
            }
        }
        guard let h = host else { return nil }
        return Parsed(host: h, server: server, type: type)
    }

    // MARK: render

    private func formatHeader(result: DNSLookup.Result) -> String {
        if let err = result.error, result.records.isEmpty {
            let where_ = result.server.map { "@\($0)" } ?? "@system"
            return "nslook \(result.host) \(where_) · ✗ \(err)"
        }
        let where_ = result.server.map { "@\($0)" } ?? "@system"
        let count = result.records.count
        let dur = String(format: "%.1fms", result.elapsedMs)
        return "nslook \(result.host) \(where_) · \(count) record\(count == 1 ? "" : "s") · \(dur)"
    }

    private func formatSections(result: DNSLookup.Result) -> [CommandSection] {
        var sections: [CommandSection] = []

        var meta: [String] = [
            "host          \(result.host)",
            "resolver      \(result.server ?? "system (getaddrinfo)")",
            "query type    \(result.queryType)",
            "elapsed       \(String(format: "%.1f", result.elapsedMs)) ms"
        ]
        if let rc = result.rcode { meta.append("rcode         \(rc)") }
        sections.append(.init(title: "Query", lines: meta))

        if result.records.isEmpty {
            sections.append(.init(title: "Records", lines: [result.error ?? "(none)"]))
        } else {
            let rows = result.records.map { rec -> String in
                let typeCol = rec.type.padding(toLength: 6, withPad: " ", startingAt: 0)
                let valueCol = rec.value.padding(toLength: 40, withPad: " ", startingAt: 0)
                let ttl = rec.ttl.map { "ttl \($0)s" } ?? "ttl —"
                return "\(typeCol)  \(valueCol)  \(ttl)"
            }
            sections.append(.init(title: "Records (\(result.records.count))", lines: rows))
        }

        // Hint when system resolver returned non-empty but the user
        // is in a poisoned-DNS context — printable when the IP looks
        // off. We don't classify "off" here (RuleExplainer's job);
        // just flag that an explicit-resolver compare is one command
        // away.
        if result.server == nil, !result.records.isEmpty {
            sections.append(.init(title: "Tip", lines: [
                "比较 `nslook \(result.host) -s 1.1.1.1` —— 不一致 = DNS 污染证据"
            ]))
        }
        return sections
    }
}

#endif // canImport(Network)
