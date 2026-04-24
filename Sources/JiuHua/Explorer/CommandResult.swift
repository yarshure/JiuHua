import Foundation

/// One rendered block of command output — title plus N lines.
public struct CommandSection: Sendable, Codable {
    public let title: String
    public let lines: [String]

    public init(title: String, lines: [String]) {
        self.title = title
        self.lines = lines
    }
}

/// The output of running an `ExplorerCommand`. Callers render into
/// whatever surface they own — chat bubbles for the iOS app, plain
/// ASCII for the remote shell.
public struct CommandResult: Sendable, Codable {
    /// One-line summary. Callers may prefix emoji badges when they
    /// render into a fancy UI; the remote shell strips those.
    public let header: String

    /// Structured detail, rendered section-by-section.
    public let sections: [CommandSection]

    /// True if this represents a command-level failure (unknown
    /// command, bad args, transient I/O error). Distinct from a
    /// command that ran successfully but returned negative signal
    /// (e.g., "VPN is down" — that's an ok result).
    public let isError: Bool

    public init(header: String, sections: [CommandSection] = [], isError: Bool = false) {
        self.header = header
        self.sections = sections
        self.isError = isError
    }

    public static func error(_ msg: String) -> CommandResult {
        CommandResult(header: msg, sections: [], isError: true)
    }
}

// MARK: - Plain-text renderer (used by the shell listener)

public extension CommandResult {
    /// Render for a line-based terminal. One blank line between the
    /// header and the first section, a blank between sections, a
    /// trailing blank to separate from the next prompt.
    func asPlainText() -> String {
        var lines: [String] = [header]
        for section in sections {
            lines.append("")
            lines.append(section.title)
            for row in section.lines {
                lines.append("  " + row)
            }
        }
        lines.append("")
        return lines.joined(separator: "\n")
    }
}
