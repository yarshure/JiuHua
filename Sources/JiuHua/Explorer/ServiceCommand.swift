import Foundation

/// `service` chat / shell command — flips the local proxy listener
/// on / off, or reports its current state. Designed for cross-machine
/// remote control via `ShellListener`: a paired Mac authenticates
/// with the listener on a remote machine, sends `service start`, and
/// the remote Mac brings its proxy up — no physical access, no SSH.
///
/// Sub-commands:
/// - `service` / `service status` → snapshot (running, uptime, endpoint)
/// - `service start`               → idempotent start
/// - `service stop`                → idempotent stop
///
/// Hosts that don't run a service (CLI, share-extension, scripts)
/// expose `serviceController == nil`; the command then prints
/// "service not controllable in this context" instead of failing
/// hard. Same shape every other ExplorerCommand uses.
public struct ServiceCommand: ExplorerCommand {
    public let names = ["service"]
    public let help = "control / inspect the local listener: status / start / stop"

    public init() {}

    public func run(args: String, host: ExplorerHost) async -> CommandResult {
        let sub = args.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        guard let controller = await host.serviceController else {
            return CommandResult(
                header: "service: not controllable in this context",
                sections: [.init(title: "Hint", lines: [
                    "This host doesn't expose a service controller.",
                    "Typical reasons: CLI run, test harness, share extension.",
                    "On Mac: launch LatchMac.app; on iOS: use VPNManager.toggle()."
                ])]
            )
        }

        switch sub {
        case "status", "":
            let s = await controller.status
            return statusResult(s)
        case "start":
            do {
                try await controller.start()
                let s = await controller.status
                return statusResult(s, prefix: "started")
            } catch {
                return CommandResult(
                    header: "service: start failed",
                    sections: [.init(title: "Error", lines: [String(describing: error)])]
                )
            }
        case "stop":
            do {
                try await controller.stop()
                let s = await controller.status
                return statusResult(s, prefix: "stopped")
            } catch {
                return CommandResult(
                    header: "service: stop failed",
                    sections: [.init(title: "Error", lines: [String(describing: error)])]
                )
            }
        default:
            return CommandResult(
                header: "service: unknown sub-command '\(sub)'",
                sections: [.init(title: "Usage", lines: [
                    "service                — print status",
                    "service status         — same",
                    "service start          — bring listener up",
                    "service stop           — tear listener down",
                ])]
            )
        }
    }

    private func statusResult(_ s: ServiceStatus, prefix: String? = nil) -> CommandResult {
        let runState = s.isRunning ? "running" : "idle"
        let header = prefix.map { "service: \($0) → \(runState)" } ?? "service: \(runState)"

        var lines: [String] = []
        lines.append("running:  \(s.isRunning)")
        if let startedAt = s.startedAt {
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime]
            lines.append("started:  \(f.string(from: startedAt))")
            let elapsed = Int(Date().timeIntervalSince(startedAt))
            lines.append("uptime:   \(formatUptime(seconds: elapsed))")
        }
        if let endpoint = s.endpoint {
            lines.append("endpoint: \(endpoint)")
        }
        return CommandResult(
            header: header,
            sections: [.init(title: "Status", lines: lines)]
        )
    }

    private func formatUptime(seconds: Int) -> String {
        if seconds < 60 { return "\(seconds)s" }
        if seconds < 3600 { return "\(seconds / 60)m \(seconds % 60)s" }
        let h = seconds / 3600
        let m = (seconds % 3600) / 60
        return "\(h)h \(m)m"
    }
}
