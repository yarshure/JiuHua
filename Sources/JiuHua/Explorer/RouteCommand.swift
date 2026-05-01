#if canImport(Network)
import Foundation

struct RouteCommand: ExplorerCommand {
    let names: [String] = ["route", "routes", "路由"]
    let help: String = "kernel routing table — route [ipv4|ipv6|default]"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let lower = args.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let mode: Mode
        switch lower {
        case "", "all": mode = .all
        case "ipv4", "4", "v4": mode = .ipv4
        case "ipv6", "6", "v6": mode = .ipv6
        case "default", "gw", "default route": mode = .defaultOnly
        default: mode = .all
        }

        let v4 = mode == .ipv6 ? [] : RouteTable.dump(family: .inet, defaultOnly: mode == .defaultOnly)
        let v6 = mode == .ipv4 ? [] : RouteTable.dump(family: .inet6, defaultOnly: mode == .defaultOnly)

        var sections: [CommandSection] = []
        if !v4.isEmpty {
            sections.append(.init(title: "IPv4 (\(v4.count))", lines: formatRows(v4)))
        }
        if !v6.isEmpty {
            sections.append(.init(title: "IPv6 (\(v6.count))", lines: formatRows(v6)))
        }
        if sections.isEmpty {
            sections.append(.init(title: "Routes", lines: ["(no entries)"]))
        }

        let total = v4.count + v6.count
        return CommandResult(
            header: "route · \(total) entr\(total == 1 ? "y" : "ies")",
            sections: sections
        )
    }

    private func formatRows(_ entries: [RouteTable.Entry]) -> [String] {
        var rows: [String] = [
            "Destination              Gateway             Flags    Iface"
        ]
        for e in entries {
            let dest = e.destinationPretty.padding(toLength: 24, withPad: " ", startingAt: 0)
            let gw = e.gateway.padding(toLength: 20, withPad: " ", startingAt: 0)
            let flags = e.flagsLabel.padding(toLength: 8, withPad: " ", startingAt: 0)
            rows.append("\(dest) \(gw) \(flags) \(e.interfaceName)")
        }
        return rows
    }

    private enum Mode { case all, ipv4, ipv6, defaultOnly }
}

#endif // canImport(Network)
