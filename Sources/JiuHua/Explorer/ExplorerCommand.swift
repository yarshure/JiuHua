import Foundation

/// A single Explorer command. Matchable by name(s); runs async on
/// the engine's executor; returns a `CommandResult` the caller renders.
///
/// Commands are stateless — any state they need lives in the
/// `ExplorerHost` they receive. That keeps the engine safely
/// concurrency-shareable between a chat-dispatcher Task and a
/// ShellListener accepting connections in parallel.
public protocol ExplorerCommand: Sendable {
    /// Lowercase tokens this command matches. Exact-match or
    /// prefix-match-with-space; first-match wins.
    var names: [String] { get }

    /// One-line summary shown by `help`. Aim for <= 70 chars.
    var help: String { get }

    /// Run the command. `args` is whatever followed the matched
    /// name, trimmed.
    func run(args: String, host: ExplorerHost) async -> CommandResult
}

/// Dispatcher — matches input to a command and runs it. Thread-safe
/// because state is immutable after init.
public final class ExplorerEngine: @unchecked Sendable {
    private let host: ExplorerHost
    private let commands: [ExplorerCommand]

    public init(host: ExplorerHost, commands: [ExplorerCommand] = BuiltinCommands.all) {
        self.host = host
        self.commands = commands + [HelpCommand(allCommands: commands)]
    }

    /// Look up `input` against the registered commands. Returns nil
    /// if no match (caller decides whether to fall through to LLM
    /// dispatch, "unknown command" message, etc.).
    public func execute(_ input: String) async -> CommandResult? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let lower = trimmed.lowercased()

        for command in commands {
            for name in command.names {
                if lower == name {
                    return await command.run(args: "", host: host)
                }
                let prefix = name + " "
                if lower.hasPrefix(prefix) {
                    let args = String(trimmed.dropFirst(prefix.count))
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    return await command.run(args: args, host: host)
                }
            }
        }
        return nil
    }

    /// Used by HelpCommand and by the shell listener to print a
    /// table of contents.
    public func commandIndex() -> [(names: [String], help: String)] {
        commands.map { ($0.names, $0.help) }
    }
}

// MARK: - Help

struct HelpCommand: ExplorerCommand {
    let names: [String] = ["help", "?", "帮助"]
    let help: String = "list every command"
    let allCommands: [ExplorerCommand]

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        let rows = allCommands.map { cmd -> String in
            let names = cmd.names.joined(separator: " / ")
            let padded = names.padding(toLength: 32, withPad: " ", startingAt: 0)
            return "\(padded)  \(cmd.help)"
        }
        return CommandResult(
            header: "Explorer commands (\(allCommands.count))",
            sections: [.init(title: "Commands", lines: rows + [
                "help / ?                          this list"
            ])]
        )
    }
}

// MARK: - Registry

public enum BuiltinCommands {
    /// Full registered set, including `scenario` (which dispatches
    /// recursively into a sibling engine). Used by everyday callers
    /// — chat dispatch, ShellListener, CLI.
    public static var all: [ExplorerCommand] {
        allWithoutScenario + [ScenarioCommand()]
    }

    /// Same as `all` minus `ScenarioCommand`. `ScenarioRunner`
    /// constructs its inner engine with this slice so a step inside
    /// a scenario can never invoke another scenario (preventing
    /// stack-blowing recursion).
    ///
    /// Network-touching commands (ping / traceroute / tls / nc /
    /// nslook / net / edge / route) are gated behind
    /// `canImport(Network)` because their implementations rely on
    /// `Network.framework` / `Security` / Darwin sysctl. On
    /// Linux/Windows/Android we expose only the always-portable
    /// commands (`ls`, `mock`); the rest land as those platforms get
    /// NIO/POSIX implementations.
    public static var allWithoutScenario: [ExplorerCommand] {
        let portable: [ExplorerCommand] = [
            LsCommand(),
            MockCommand(),
            ServiceCommand(),
        ]
        #if canImport(Network)
        let networkBound: [ExplorerCommand] = [
            PingCommand(),
            TracerouteCommand(),
            TLSCommand(),
            NcCommand(),
            NslookCommand(),
            NetCheckCommand(),
            EdgeCommand(),
            RouteCommand(),
        ]
        return networkBound + portable
        #else
        return portable
        #endif
    }
}
